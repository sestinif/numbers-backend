const test = require('node:test');
const assert = require('node:assert');
const L = require('../wise-ledger');

const rateFn = async (cur, day, base) => ({ rate: cur === 'EUR' && base === 'USD' ? 1.1 : 0.9, date: day === 'latest' ? '2026-10-30' : day });

test('anno fiscale: 31 dicembre e anno spezzato', () => {
    assert.deepStrictEqual(L.fiscalYearRange('12-31', 2026), { year: 2026, start: '2026-01-01', end: '2026-12-31' });
    assert.deepStrictEqual(L.fiscalYearRange('06-30', 2026), { year: 2026, start: '2025-07-01', end: '2026-06-30' });
    assert.strictEqual(L.fiscalYearOf('2026-07-01', '06-30'), 2027);
    assert.strictEqual(L.fiscalYearOf('2026-06-30', '06-30'), 2026);
    assert.strictEqual(L.fiscalYearOf('2026-12-31', '12-31'), 2026);
    // fine febbraio: negli anni non bisestili il 29 diventa 28
    assert.strictEqual(L.fiscalYearEnd('02-29', 2027), '2027-02-28');
    assert.deepStrictEqual(L.fiscalYearRange('02-29', 2028), { year: 2028, start: '2027-03-01', end: '2028-02-29' });
    assert.strictEqual(L.currentFiscalYear('12-31', new Date('2026-10-30T10:00:00Z')), 2026);
});

test('il cambio vero di Wise batte la BCE; senza conversione si usa la BCE; nella moneta base niente cambio', async () => {
    const conv = { date: '2026-03-06T09:00:00Z', amount: 100, currency: 'EUR', exchange: { from: { value: 100, currency: 'EUR' }, to: { value: 108.2, currency: 'USD' } } };
    assert.deepStrictEqual(await L.baseFor(conv, 'USD', rateFn), { base_amount: 108.2, fx_rate: 1.082, fx_rate_date: '2026-03-06', fx_source: 'wise' });
    // verso opposto (la riga è dal lato del dollaro): il tasso resta «1 valuta del conto = x base»
    const rev = { date: '2026-03-06T09:00:00Z', amount: 108.2, currency: 'EUR', exchange: { from: { value: 108.2, currency: 'EUR' }, to: { value: 100, currency: 'USD' } } };
    assert.strictEqual((await L.baseFor(rev, 'USD', rateFn)).base_amount, 100);
    const plain = { date: '2026-03-07T09:00:00Z', amount: 200, currency: 'EUR', exchange: null };
    const ecb = await L.baseFor(plain, 'USD', rateFn, new Date('2026-10-30'));
    assert.strictEqual(ecb.base_amount, 220);
    assert.strictEqual(ecb.fx_rate, 1.1);
    assert.match(ecb.fx_source, /ECB/);
    const usd = await L.baseFor({ date: '2026-03-07T09:00:00Z', amount: 50, currency: 'USD', exchange: null }, 'USD', rateFn);
    assert.deepStrictEqual(usd, { base_amount: 50, fx_rate: null, fx_rate_date: null, fx_source: null });
    // conto già in dollari ma riga di conversione: l'importo resta, il cambio vero di Wise si salva
    const inUsd = { date: '2026-05-03T10:00:00Z', amount: 108.2, currency: 'USD', exchange: { from: { value: 100, currency: 'EUR' }, to: { value: 108.2, currency: 'USD' } } };
    assert.deepStrictEqual(await L.baseFor(inUsd, 'USD', rateFn), { base_amount: 108.2, fx_rate: 1.082, fx_rate_date: '2026-05-03', fx_source: 'wise' });
    await assert.rejects(() => L.baseFor(plain, 'USD', async () => { throw new Error('giù'); }, new Date('2026-10-30')));
});

const mv = (o) => ({ id: 1, day: '2026-03-02', direction: 'in', amount: 100, currency: 'USD', kind: 'bonifico', counterparty: 'Federico Sestini', class: null, base_amount: 100, ...o });

test('«Proprietario» sul nome: entrata = conferimento, uscita = distribuzione; mai su conversioni e commissioni', () => {
    const names = new Set([L.normName('Federico  SESTINI')]);
    assert.deepStrictEqual(L.effectiveClass(mv({}), names), { key: 'owner_contribution', source: 'owner_name' });
    assert.deepStrictEqual(L.effectiveClass(mv({ direction: 'out' }), names), { key: 'owner_distribution', source: 'owner_name' });
    assert.strictEqual(L.effectiveClass(mv({ kind: 'conversione' }), names).key, null);
    assert.strictEqual(L.effectiveClass(mv({ kind: 'commissione', direction: 'out' }), names).key, null);
    assert.strictEqual(L.effectiveClass(mv({ counterparty: 'Cliente Srl' }), names).key, null, 'gli altri restano non classificati');
    assert.deepStrictEqual(L.effectiveClass(mv({ class: 'loan_from_owner' }), names), { key: 'loan_from_owner', source: 'manual' });
});

test('una classificazione a mano deve avere senso: verso giusto, mai col proprietario per conversioni e commissioni', () => {
    assert.strictEqual(L.classifyProblem(mv({}), 'client_income'), null);
    assert.match(L.classifyProblem(mv({ direction: 'out' }), 'client_income'), /entrate/);
    assert.match(L.classifyProblem(mv({}), 'owner_distribution'), /uscite/);
    assert.match(L.classifyProblem(mv({ kind: 'conversione' }), 'owner_contribution'), /conversioni e le commissioni/);
    assert.match(L.classifyProblem(mv({ kind: 'commissione', direction: 'out' }), 'loan_repayment'), /conversioni e le commissioni/);
    assert.strictEqual(L.classifyProblem(mv({ kind: 'conversione' }), 'own_conversion'), null);
    assert.strictEqual(L.classifyProblem(mv({}), null), null);
    assert.match(L.classifyProblem(mv({}), 'boh'), /sconosciuto/);
});

test('il registro: totali per tipo in moneta base, righe con cambio e fonte, controllo del prestito', () => {
    const row = (id, key, dir, amount, extra = {}) => ({ id, day: '2026-04-01', amount, currency: 'USD', base_amount: amount, fx_rate: null, fx_rate_date: null, fx_source: null,
        counterparty: 'Federico Sestini', reference: '', effective: { key, source: 'manual' }, direction: dir, ...extra });
    const rows = [
        row(1, 'owner_contribution', 'in', 5000),
        row(2, 'owner_contribution', 'in', 108.2, { currency: 'EUR', amount: 100, fx_rate: 1.082, fx_rate_date: '2026-04-01', fx_source: 'wise' }),
        row(3, 'owner_distribution', 'out', 800),
        row(4, 'loan_from_owner', 'in', 1000),
        row(5, 'loan_repayment', 'out', 300),
        row(6, 'client_income', 'in', 9999),
        row(7, null, 'in', 77),
    ].map(r => ({ ...r, effective: r.effective.key ? r.effective : { key: null, source: null } }));
    const reg = L.buildRegister(rows, { opening_balance: '2000', closing_balance: '2700', interest: '40' }, 'USD', L.fiscalYearRange('12-31', 2026));
    assert.strictEqual(reg.totals.contributions, 5108.2);
    assert.strictEqual(reg.totals.distributions, 800);
    assert.strictEqual(reg.totals.loans_received, 1000);
    assert.strictEqual(reg.totals.loans_repaid, 300);
    assert.deepStrictEqual([reg.totals.loan_opening_balance, reg.totals.loan_closing_balance, reg.totals.loan_interest], [2000, 2700, 40]);
    assert.deepStrictEqual(reg.loan_check, { expected_closing: 2700, difference: 0 });
    assert.strictEqual(reg.contributions.length, 2);
    assert.deepStrictEqual([reg.contributions[1].original_amount, reg.contributions[1].original_currency, reg.contributions[1].fx_rate, reg.contributions[1].fx_source], [100, 'EUR', 1.082, 'wise']);
    assert.strictEqual(reg.from, '2026-01-01');
    const none = L.buildRegister([], null, 'USD', L.fiscalYearRange('12-31', 2026));
    assert.strictEqual(none.totals.contributions, 0);
    assert.strictEqual(none.loan_check.expected_closing, null);
});

test('gli importi dei saldi: virgola ok, testo no, vuoto = non inserito', () => {
    assert.deepStrictEqual(L.cleanMoney('1.234,5'.replace('.', '')), { value: 1234.5 });
    assert.deepStrictEqual(L.cleanMoney(''), { value: null });
    assert.deepStrictEqual(L.cleanMoney(null), { value: null });
    assert.ok(L.cleanMoney('abc').error);
});

test('la sincronizzazione non rompe se Wise rifiuta: messaggio in italiano e niente token', async () => {
    const { WiseError } = require('../wise');
    const client = { balances: async () => { throw new WiseError('Wise non riconosce il token: è sbagliato, scaduto o cancellato.', 401); } };
    const db = { query: async () => ({ rows: [] }) };
    const out = await L.sync(db, client, 14, 'USD', rateFn);
    assert.strictEqual(out.added, 0);
    assert.match(out.error, /token/);
    const boom = await L.sync(db, { balances: async () => { throw new Error('Bearer abc123 rotto'); } }, 14, 'USD', rateFn);
    assert.ok(!boom.error.includes('abc123'));
});
