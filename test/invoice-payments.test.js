const test = require('node:test');
const assert = require('node:assert');
const p = require('../invoice-payments.js');

const TODAY = '2026-12-04';

test('segnare pagata senza data: vale oggi', () => {
    assert.deepStrictEqual(p.parseInput({ paid: true }, TODAY), { paid: true, paid_date: TODAY });
});

test('segnare pagata con la data del bonifico', () => {
    assert.deepStrictEqual(p.parseInput({ paid: true, paid_date: '2026-11-20' }, TODAY), { paid: true, paid_date: '2026-11-20' });
});

test('togliere la spunta cancella anche la data', () => {
    assert.deepStrictEqual(p.parseInput({ paid: false, paid_date: '2026-11-20' }, TODAY), { paid: false, paid_date: null });
});

test('richieste sbagliate: niente spunta', () => {
    for (const body of [{}, { paid: 'sì' }, { paid: 1 }, { paid: true, paid_date: '20/11/2026' },
        { paid: true, paid_date: '2026-02-30' }, { paid: true, paid_date: '2026-12-05' }, null]) {
        assert.ok(p.parseInput(body, TODAY).error, JSON.stringify(body));
    }
});

// Finto database per setPaid: una fattura sola.
function oneInvoiceDb(row, { compliance = true } = {}) {
    const calls = [];
    return {
        calls,
        async query(sql, params) {
            const q = sql.replace(/\s+/g, ' ').trim();
            calls.push({ sql: q, params });
            if (/FROM companies WHERE id/.test(q)) return { rows: [{ compliance_enabled: compliance }] };
            if (/^SELECT \* FROM invoices/.test(q)) return { rows: row ? [Object.assign({}, row)] : [] };
            if (/^UPDATE invoices/.test(q)) return { rows: [Object.assign({}, row, { paid: params[0], paid_date: params[1] })] };
            if (/^INSERT INTO audit_log/.test(q)) return { rows: [{ id: 1 }] };
            return { rows: [] };
        }
    };
}
const find = (db, re) => db.calls.filter(c => re.test(c.sql));

test('la spunta si salva e finisce nello storico', async () => {
    const db = oneInvoiceDb({ id: 5, company_id: 14, paid: false, paid_date: null });
    const row = await p.setPaid(db, { id: 5, userId: 1, paid: true, paid_date: '2026-12-01' });
    assert.strictEqual(row.paid, true);
    assert.strictEqual(row.paid_date, '2026-12-01');
    const log = find(db, /^INSERT INTO audit_log/);
    assert.strictEqual(log.length, 1);
    assert.strictEqual(JSON.parse(log[0].params[6]).paid, false);
    assert.strictEqual(JSON.parse(log[0].params[7]).paid, true);
});

test('Scaling (conformità spenta): la spunta si salva senza storico', async () => {
    const db = oneInvoiceDb({ id: 5, company_id: 13, paid: false, paid_date: null }, { compliance: false });
    await p.setPaid(db, { id: 5, userId: 1, paid: true, paid_date: '2026-12-01' });
    assert.strictEqual(find(db, /^UPDATE invoices/).length, 1);
    assert.strictEqual(find(db, /^INSERT INTO audit_log/).length, 0);
});

test('spuntare due volte nello stesso modo non riscrive niente', async () => {
    const db = oneInvoiceDb({ id: 5, company_id: 14, paid: true, paid_date: new Date(2026, 11, 1) });
    const row = await p.setPaid(db, { id: 5, userId: 1, paid: true, paid_date: '2026-12-01' });
    assert.strictEqual(row.paid_date, '2026-12-01');
    assert.strictEqual(find(db, /^UPDATE invoices/).length, 0);
    assert.strictEqual(find(db, /^INSERT INTO audit_log/).length, 0);
});

test('ribadire «pagata» su una fattura saldata dallo storico non inventa la data', async () => {
    const db = oneInvoiceDb({ id: 5, company_id: 14, paid: true, paid_date: null });
    const row = await p.setPaid(db, { id: 5, userId: 1, paid: true, paid_date: '2026-12-04', dateGiven: false });
    assert.strictEqual(row.paid_date, null);
    assert.strictEqual(find(db, /^UPDATE invoices/).length, 0);
});

test('senza data esplicita non si sposta la data già scritta', async () => {
    const db = oneInvoiceDb({ id: 5, company_id: 14, paid: true, paid_date: '2026-11-10' });
    const row = await p.setPaid(db, { id: 5, userId: 1, paid: true, paid_date: '2026-12-04', dateGiven: false });
    assert.strictEqual(row.paid_date, '2026-11-10');
});

test('fattura cancellata o inesistente: null', async () => {
    assert.strictEqual(await p.setPaid(oneInvoiceDb(null), { id: 9, userId: 1, paid: true, paid_date: TODAY }), null);
});

test('la data del pagamento esce come giorno, senza fusi orari', () => {
    assert.strictEqual(p.present({ paid: true, paid_date: new Date(2026, 10, 3) }).paid_date, '2026-11-03');
    assert.strictEqual(p.present({ paid: false, paid_date: null }).paid_date, null);
});

// ----- Allineamento storico -----

test('i due clienti si riconoscono comunque siano scritti', () => {
    for (const name of ['Della Vittoria', 'della vittoria SRL', 'DellaVittoria', 'Studio Dèlla  Vittoria s.r.l.', 'Limitless', 'LIMITLESS LLC', 'Limit-Less Agency']) {
        assert.strictEqual(p.isFollowUpClient(name), true, name);
    }
    for (const name of ['Vittoria Rossi', 'Della Valle', 'Limit', '', null]) assert.strictEqual(p.isFollowUpClient(name), false, String(name));
});

const inv = (id, date, customer_name, extra = {}) => Object.assign({ id, company_id: 13, invoice_number: String(id), date, total: '100.00', currency: 'EUR', customer_name }, extra);

test('storico: saldate quelle prima di novembre, tranne ottobre di della Vittoria e Limitless', () => {
    const out = p.planBackfill([
        inv(1, '2026-09-30', 'Della Vittoria'),
        inv(2, '2026-10-01', 'Della Vittoria'),
        inv(3, '2026-10-31', 'Limitless LLC'),
        inv(4, '2026-10-15', 'Altro Cliente'),
        inv(5, '2026-11-01', 'Altro Cliente'),
        inv(6, '2026-12-02', 'Limitless LLC'),
        inv(7, '2025-03-10', 'Limitless LLC'),
    ]);
    assert.deepStrictEqual(out.paidIds, [1, 4, 7]);
    assert.deepStrictEqual(out.unpaid.map(i => i.id), [2, 3, 5, 6]);
    assert.deepStrictEqual(out.missing, []);
});

test('storico: se un nome non si trova a ottobre, tutto ottobre resta da spuntare', () => {
    const out = p.planBackfill([
        inv(1, '2026-09-30', 'Altro'),
        inv(2, '2026-10-03', 'Della Vittoria'),
        inv(3, '2026-10-04', 'Altro'),
        inv(4, '2026-10-05', 'Limitles'),
    ]);
    assert.deepStrictEqual(out.missing, ['Limitless']);
    assert.deepStrictEqual(out.paidIds, [1]);
    assert.deepStrictEqual(out.unpaid.map(i => i.id), [2, 3, 4]);
});

test('il resoconto elenca le fatture lasciate non pagate e il totale per cliente e valuta', () => {
    const lines = p.report(p.planBackfill([
        inv(2, '2026-10-01', 'Della Vittoria', { total: '1500.00' }),
        inv(3, '2026-10-31', 'Limitless', { total: '2000.00' }),
        inv(6, '2026-11-02', 'Limitless', { total: '1000.00' }),
        inv(8, '2026-11-03', 'Limitless', { total: '50.00', currency: 'USD' }),
    ])).join('\n');
    assert.match(lines, /n\. 2 .*2026-10-01.*Della Vittoria.*1500\.00 EUR/);
    assert.match(lines, /Totale Limitless \(azienda 13\): 3000\.00 EUR, 50\.00 USD/);
    assert.match(lines, /Totale Della Vittoria \(azienda 13\): 1500\.00 EUR/);
    assert.match(lines, /ottobre di della Vittoria e Limitless: 3500\.00 EUR/);
});

// Finto database per l'allineamento, con la tabella data_fixes e le transazioni.
function backfillPool(invoices, { compliance = { 13: false, 14: true } } = {}) {
    const state = { fixes: new Set(), invoices: invoices.map(i => Object.assign({ paid: false, paid_date: null }, i)), audit: [], calls: [] };
    const client = {
        release() {},
        async query(sql, params) {
            const q = sql.replace(/\s+/g, ' ').trim();
            state.calls.push(q);
            if (/^INSERT INTO data_fixes/.test(q)) {
                if (state.fixes.has(params[0])) return { rows: [] };
                state.fixes.add(params[0]);
                return { rows: [{ key: params[0] }] };
            }
            if (/FROM companies WHERE id/.test(q)) return { rows: [{ compliance_enabled: compliance[params[0]] }] };
            if (/^SELECT i\.id/.test(q)) return { rows: state.invoices.filter(i => !i.paid) };
            if (/^UPDATE invoices SET paid = TRUE/.test(q)) {
                const row = state.invoices.find(i => i.id === params[0]);
                row.paid = true;
                return { rows: [Object.assign({}, row)] };
            }
            if (/^INSERT INTO audit_log/.test(q)) { state.audit.push(params); return { rows: [{ id: 1 }] }; }
            return { rows: [] };
        }
    };
    return { state, connect: async () => client, query: client.query };
}

test('l\'allineamento gira una volta sola e non sovrascrive le spunte successive', async () => {
    const pool = backfillPool([
        inv(1, '2026-09-30', 'Altro'),
        inv(2, '2026-10-03', 'Della Vittoria'),
        inv(3, '2026-10-04', 'Limitless', { company_id: 14 }),
        inv(4, '2026-08-01', 'Altro', { company_id: 14 }),
    ]);
    const first = await p.runBackfill(pool);
    assert.strictEqual(first.applied, true);
    assert.strictEqual(first.paid, 2);
    assert.deepStrictEqual(pool.state.invoices.map(i => i.paid), [true, false, false, true]);
    // Storico solo dove la conformità è accesa (14), non su Scaling (13).
    assert.strictEqual(pool.state.audit.length, 1);
    assert.strictEqual(pool.state.audit[0][0], 14);
    assert.strictEqual(pool.state.audit[0][2], 'system:storico-pagamenti');

    pool.state.invoices[0].paid = false; // Federico toglie una spunta
    const again = await p.runBackfill(pool);
    assert.strictEqual(again.applied, false);
    assert.strictEqual(pool.state.invoices[0].paid, false);
});

test('se qualcosa va storto si annulla tutto e si riproverà', async () => {
    const pool = backfillPool([inv(1, '2026-09-30', 'Altro')]);
    const client = await pool.connect();
    const real = client.query;
    client.query = async (sql, params) => {
        if (/UPDATE invoices SET paid = TRUE/.test(sql)) throw new Error('boom');
        return real(sql, params);
    };
    await assert.rejects(p.runBackfill(pool), /boom/);
    assert.ok(pool.state.calls.includes('ROLLBACK'));
    assert.ok(!pool.state.calls.includes('COMMIT'));
});
