const test = require('node:test');
const assert = require('node:assert');
const r = require('../invoice-reminders.js');

test('togliere un cliente: per sempre o solo per un mese', () => {
    assert.deepStrictEqual(r.parseSkip({ customer_id: 7 }), { customer_id: 7, month: null });
    assert.deepStrictEqual(r.parseSkip({ customer_id: '7', month: '' }), { customer_id: 7, month: null });
    assert.deepStrictEqual(r.parseSkip({ customer_id: 7, month: '2026-12' }), { customer_id: 7, month: '2026-12' });
});

test('richieste sbagliate: niente da togliere', () => {
    for (const body of [null, {}, { customer_id: 0 }, { customer_id: -3 }, { customer_id: 'abc' }, { customer_id: 1.5 },
        { customer_id: 7, month: '2026-13' }, { customer_id: 7, month: '12/2026' }, { customer_id: 7, month: '2026-1' }]) {
        assert.ok(r.parseSkip(body).error, JSON.stringify(body));
    }
});

// Finto database: clienti per azienda, righe dei tolti, storico.
function fakeDb({ compliance = true, customers = { 1: 13, 2: 13, 9: 14 } } = {}) {
    const rows = [];
    const auditRows = [];
    let nextId = 1;
    const db = {
        rows, auditRows,
        async query(sql, p) {
            const q = sql.replace(/\s+/g, ' ').trim();
            if (/FROM companies WHERE id/.test(q)) return { rows: [{ compliance_enabled: compliance }] };
            if (/^SELECT id FROM customers/.test(q)) return { rows: customers[p[0]] === p[1] ? [{ id: p[0] }] : [] };
            if (/^INSERT INTO invoice_reminder_skips/.test(q)) {
                if (rows.some(x => x.company_id === p[0] && x.customer_id === p[1] && (x.month || '*') === (p[2] || '*'))) return { rows: [] };
                const row = { id: nextId++, company_id: p[0], customer_id: p[1], month: p[2], created_at: '2026-12-07T10:00:00Z' };
                rows.push(row);
                return { rows: [Object.assign({}, row)] };
            }
            if (/^SELECT id, company_id, customer_id, month, created_at FROM invoice_reminder_skips WHERE company_id = \$1 AND customer_id/.test(q)) {
                return { rows: rows.filter(x => x.company_id === p[0] && x.customer_id === p[1] && (x.month || '*') === (p[2] || '*')) };
            }
            if (/^SELECT id, company_id, customer_id, month, created_at FROM invoice_reminder_skips WHERE company_id = \$1 AND \(month IS NULL/.test(q)) {
                return { rows: rows.filter(x => x.company_id === p[0] && (x.month === null || x.month >= p[1])) };
            }
            if (/^DELETE FROM invoice_reminder_skips/.test(q)) {
                const i = rows.findIndex(x => x.id === p[0] && x.company_id === p[1]);
                return { rows: i < 0 ? [] : rows.splice(i, 1) };
            }
            if (/^INSERT INTO audit_log/.test(q)) { auditRows.push({ entity: p[3], action: p[5], company_id: p[0] }); return { rows: [{ id: auditRows.length }] }; }
            throw new Error('query inattesa: ' + q);
        }
    };
    return db;
}

test('togliere un cliente lo scrive nello storico (conformità accesa)', async () => {
    const db = fakeDb();
    const row = await r.add(db, { companyId: 13, userId: 1, customerId: 1, month: null });
    assert.strictEqual(row.customer_id, 1);
    assert.deepStrictEqual(db.auditRows, [{ entity: 'reminder_skip', action: 'create', company_id: 13 }]);
});

test('togliere due volte lo stesso cliente: una riga sola, uno storico solo', async () => {
    const db = fakeDb();
    const a = await r.add(db, { companyId: 13, userId: 1, customerId: 1, month: '2026-12' });
    const b = await r.add(db, { companyId: 13, userId: 1, customerId: 1, month: '2026-12' });
    assert.strictEqual(a.id, b.id);
    assert.strictEqual(db.rows.length, 1);
    assert.strictEqual(db.auditRows.length, 1);
    // «Solo dicembre» e «sempre» sono due cose diverse
    await r.add(db, { companyId: 13, userId: 1, customerId: 1, month: null });
    assert.strictEqual(db.rows.length, 2);
});

test('il cliente di un\'altra azienda non si tocca', async () => {
    const db = fakeDb();
    assert.strictEqual(await r.add(db, { companyId: 13, userId: 1, customerId: 9, month: null }), null);
    assert.strictEqual(db.rows.length, 0);
    assert.strictEqual(db.auditRows.length, 0);
});

test('rimettere: solo nella sua azienda, e finisce nello storico', async () => {
    const db = fakeDb();
    const row = await r.add(db, { companyId: 13, userId: 1, customerId: 2, month: null });
    assert.strictEqual(await r.remove(db, { companyId: 14, userId: 1, id: row.id }), null);
    assert.strictEqual(db.rows.length, 1);
    const gone = await r.remove(db, { companyId: 13, userId: 1, id: row.id });
    assert.strictEqual(gone.id, row.id);
    assert.strictEqual(db.rows.length, 0);
    assert.deepStrictEqual(db.auditRows.map(a => a.action), ['create', 'delete']);
});

test('conformità spenta (Scaling): si toglie e si rimette, senza storico', async () => {
    const db = fakeDb({ compliance: false });
    const row = await r.add(db, { companyId: 13, userId: 1, customerId: 1, month: null });
    await r.remove(db, { companyId: 13, userId: 1, id: row.id });
    assert.strictEqual(db.auditRows.length, 0);
});

test('la lista: «sempre» e i mesi da qui in avanti, mai i mesi passati', async () => {
    const db = fakeDb();
    db.rows.push({ id: 50, company_id: 13, customer_id: 1, month: '2026-11', created_at: '' },
        { id: 51, company_id: 13, customer_id: 1, month: '2026-12', created_at: '' },
        { id: 52, company_id: 13, customer_id: 2, month: null, created_at: '' },
        { id: 53, company_id: 14, customer_id: 9, month: null, created_at: '' });
    assert.deepStrictEqual((await r.list(db, 13, '2026-12')).map(x => x.id), [51, 52]);
    assert.deepStrictEqual((await r.list(db, 14, '2026-12')).map(x => x.id), [53]);
});
