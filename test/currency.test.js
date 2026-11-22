const test = require('node:test');
const assert = require('node:assert');
const C = require('../currency.js');
const R = require('../recurring.js');

const NOW = new Date(Date.UTC(2026, 9, 24));
// Finto cambio: 1 USD = 0.89 EUR, e si ricorda per che giorno è stato chiesto.
function fakeRate() {
    const asked = [];
    const fn = async (cur, day) => { asked.push([cur, day]); return { rate: 0.89, date: day }; };
    fn.asked = asked;
    return fn;
}

test('normalizeCurrency accetta solo euro e dollari', () => {
    assert.strictEqual(C.normalizeCurrency('usd'), 'USD');
    assert.strictEqual(C.normalizeCurrency('EUR'), 'EUR');
    assert.strictEqual(C.normalizeCurrency('GBP'), 'EUR');
    assert.strictEqual(C.normalizeCurrency(undefined), 'EUR');
    assert.strictEqual(C.normalizeCurrency(null, 'USD'), 'USD');
});

test('una spesa in euro resta com\'è, senza cifra originale', async () => {
    const rate = fakeRate();
    assert.deepStrictEqual(await C.toEurAmount('30', 'EUR', '2026-10-10', rate, NOW), { eur: 30, original: null, currency: 'EUR' });
    assert.strictEqual(rate.asked.length, 0);
});

test('una spesa in dollari si converte al cambio del suo giorno', async () => {
    const rate = fakeRate();
    assert.deepStrictEqual(await C.toEurAmount('30', 'USD', '2026-10-10', rate, NOW), { eur: 26.7, original: 30, currency: 'USD' });
    assert.deepStrictEqual(rate.asked, [['USD', '2026-10-10']]);
});

test('con la data nel futuro si usa il cambio di adesso', async () => {
    const rate = fakeRate();
    await C.toEurAmount(10, 'USD', '2026-11-15', rate, NOW);
    assert.deepStrictEqual(rate.asked, [['USD', 'latest']]);
});

test('se il cambio non arriva la spesa non si salva con una cifra sbagliata', async () => {
    await assert.rejects(C.toEurAmount(10, 'USD', '2026-10-10', async () => { throw new Error('down'); }, NOW));
});

function fakePool() {
    const calls = [];
    return {
        calls,
        async query(sql, params) {
            calls.push({ sql: sql.replace(/\s+/g, ' ').trim(), params });
            if (/FROM recurring_rules/.test(sql)) return { rows: [{
                id: 9, company_id: 1, name: 'Higgsfield', amount: '29.00', category: 'Software', frequency: 'monthly',
                day_of_month: 5, start_period: '2026-10', end_period: null, active: true, account: 'Mercury', cost_type: 'fixed', currency: 'USD'
            }] };
            return { rows: [], rowCount: 1 };
        }
    };
}

test('una regola in dollari genera la voce in euro e tiene i dollari scritti', async () => {
    const pool = fakePool();
    await R.materialize(pool, 1, NOW, fakeRate());
    const ins = pool.calls.find(c => /INSERT INTO expenses/.test(c.sql));
    assert.ok(ins, 'la voce di ottobre nasce');
    const p = ins.params;
    assert.strictEqual(p[2], 25.81);          // amount in euro: 29 × 0.89
    assert.strictEqual(p[11], 'USD');         // currency
    assert.strictEqual(p[12], 29);            // amount_original
});

test('senza cambio la voce in dollari aspetta, non nasce sbagliata', async () => {
    const pool = fakePool();
    await R.materialize(pool, 1, NOW, async () => { throw new Error('down'); });
    assert.strictEqual(pool.calls.filter(c => /INSERT INTO expenses/.test(c.sql)).length, 0);
});

// --- moneta base dell'azienda (Scaling in EUR, Oakstone in USD) ---
// Finto cambio che sa in che direzione va: 1 USD = 0.9 EUR, 1 EUR = 1.1 USD.
function dirRate() {
    const asked = [];
    const fn = async (cur, day, to) => { asked.push([cur, day, to]); return { rate: cur === 'USD' ? 0.9 : 1.1, date: '2026-10-09' }; };
    fn.asked = asked;
    return fn;
}

test('base EUR: una cifra in euro resta com\'è, senza cambio', async () => {
    const rate = dirRate();
    assert.deepStrictEqual(await C.toBaseAmount('30', 'EUR', '2026-10-10', 'EUR', rate, NOW),
        { amount: 30, original: null, currency: 'EUR', fx_rate: null, fx_rate_date: null, fx_source: null });
    assert.strictEqual(rate.asked.length, 0);
});

test('base EUR: i dollari danno gli stessi euro di toEurAmount e il cambio si salva', async () => {
    const rate = dirRate();
    const m = await C.toBaseAmount('30', 'USD', '2026-10-10', 'EUR', rate, NOW);
    assert.strictEqual(m.amount, 27);
    assert.strictEqual(m.original, 30);
    assert.strictEqual(m.currency, 'USD');
    assert.strictEqual(m.fx_rate, 0.9);
    assert.strictEqual(m.fx_rate_date, '2026-10-09');
    assert.strictEqual(m.fx_source, C.FX_SOURCE);
    assert.deepStrictEqual(rate.asked, [['USD', '2026-10-10', 'EUR']]);
    const old = await C.toEurAmount('30', 'USD', '2026-10-10', async () => ({ rate: 0.9 }), NOW);
    assert.strictEqual(old.eur, m.amount);
});

test('base USD: i dollari restano com\'è, gli euro si convertono in dollari', async () => {
    const rate = dirRate();
    assert.strictEqual((await C.toBaseAmount(100, 'USD', '2026-10-10', 'USD', rate, NOW)).original, null);
    assert.strictEqual(rate.asked.length, 0);
    const m = await C.toBaseAmount(100, 'EUR', '2026-10-10', 'USD', rate, NOW);
    assert.deepStrictEqual([m.amount, m.original, m.currency, m.fx_rate], [110, 100, 'EUR', 1.1]);
    assert.deepStrictEqual(rate.asked, [['EUR', '2026-10-10', 'USD']]);
});

test('senza valuta la cifra è nella moneta base; data futura = cambio di adesso', async () => {
    const rate = dirRate();
    assert.strictEqual((await C.toBaseAmount(10, undefined, '2026-10-10', 'USD', rate, NOW)).currency, 'USD');
    await C.toBaseAmount(10, 'EUR', '2026-11-30', 'USD', rate, NOW);
    assert.deepStrictEqual(rate.asked, [['EUR', 'latest', 'USD']]);
});

test('se il cambio non arriva non si salva una cifra sbagliata', async () => {
    await assert.rejects(C.toBaseAmount(10, 'EUR', '2026-10-10', 'USD', async () => { throw new Error('down'); }, NOW));
});

test('una regola in euro di un\'azienda in dollari genera la voce in dollari col cambio salvato', async () => {
    const calls = [];
    const pool = {
        calls,
        async query(sql, params) {
            calls.push({ sql: sql.replace(/\s+/g, ' ').trim(), params });
            if (/FROM companies/.test(sql)) return { rows: [{ base_currency: 'USD' }] };
            if (/FROM recurring_rules/.test(sql)) return { rows: [{
                id: 3, company_id: 14, name: 'Notion', amount: '10.00', category: 'Software', frequency: 'monthly',
                day_of_month: 5, start_period: '2026-10', end_period: null, active: true, account: null, cost_type: 'fixed', currency: 'EUR'
            }] };
            return { rows: [], rowCount: 1 };
        }
    };
    const rate = async (cur, day, to) => ({ rate: cur === 'EUR' && to === 'USD' ? 1.1 : 0, date: '2026-10-05' });
    await R.materialize(pool, 14, NOW, rate);
    const ins = calls.find(c => /INSERT INTO expenses/.test(c.sql));
    const p = ins.params;
    assert.strictEqual(p[2], 11);             // amount in dollari: 10 × 1.1
    assert.strictEqual(p[11], 'EUR');         // currency scritta
    assert.strictEqual(p[12], 10);            // amount_original
    assert.deepStrictEqual(p.slice(13), [1.1, '2026-10-05', C.FX_SOURCE]);
});

test('una regola in dollari di un\'azienda in dollari non chiede nessun cambio', async () => {
    let asked = 0;
    const pool = {
        async query(sql) {
            if (/FROM companies/.test(sql)) return { rows: [{ base_currency: 'USD' }] };
            if (/FROM recurring_rules/.test(sql)) return { rows: [{
                id: 4, company_id: 14, name: 'Vercel', amount: '20.00', frequency: 'monthly', day_of_month: 1,
                start_period: '2026-10', end_period: null, active: true, cost_type: 'fixed', currency: 'USD'
            }] };
            return { rows: [], rowCount: 1 };
        }
    };
    await R.materialize(pool, 14, NOW, async () => { asked++; return { rate: 1 }; });
    assert.strictEqual(asked, 0);
});
