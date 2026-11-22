const test = require('node:test');
const assert = require('node:assert');
const T = require('../tax-profile.js');

test('l\'EIN si scrive NN-NNNNNNN e accetta anche le nove cifre di fila', () => {
    assert.deepStrictEqual(T.cleanEin('12-3456789'), { value: '12-3456789' });
    assert.deepStrictEqual(T.cleanEin(' 123456789 '), { value: '12-3456789' });
    assert.deepStrictEqual(T.cleanEin(''), { value: null });
    assert.ok(T.cleanEin('12-345').error);
    assert.ok(T.cleanEin('ab-cdefghi').error);
});

test('la fine dell\'anno fiscale è mese-giorno, di base 12-31', () => {
    assert.deepStrictEqual(T.cleanFiscalYearEnd(''), { value: '12-31' });
    assert.deepStrictEqual(T.cleanFiscalYearEnd('06-30'), { value: '06-30' });
    assert.deepStrictEqual(T.cleanFiscalYearEnd('02-29'), { value: '02-29' });
    assert.ok(T.cleanFiscalYearEnd('02-30').error);
    assert.ok(T.cleanFiscalYearEnd('13-01').error);
    assert.ok(T.cleanFiscalYearEnd('dicembre').error);
});

test('l\'ID di riferimento è alfanumerico, al massimo 50', () => {
    assert.deepStrictEqual(T.cleanReferenceId('ABC123'), { value: 'ABC123' });
    assert.deepStrictEqual(T.cleanReferenceId('  '), { value: null });
    assert.ok(T.cleanReferenceId('ab cd').error);
    assert.ok(T.cleanReferenceId('ab-cd').error);
    assert.ok(T.cleanReferenceId('x'.repeat(51)).error);
    assert.deepStrictEqual(T.cleanReferenceId('x'.repeat(50)), { value: 'x'.repeat(50) });
});

test('la quota di possesso va da 0 a 100 e di base è 100', () => {
    assert.deepStrictEqual(T.cleanPercent(''), { value: 100 });
    assert.deepStrictEqual(T.cleanPercent('50,5'), { value: 50.5 });
    assert.ok(T.cleanPercent(101).error);
    assert.ok(T.cleanPercent(-1).error);
    assert.ok(T.cleanPercent('boh').error);
});

test('clean tiene i campi che non arrivano e segnala quelli sbagliati', () => {
    const before = Object.assign({}, T.DEFAULTS, { legal_name: 'Oakstone Thirteen LLC', ein: '12-3456789' });
    const ok = T.clean({ state_of_formation: 'wy', owner_name: ' Federico ' }, before);
    assert.deepStrictEqual(ok.errors, []);
    assert.strictEqual(ok.values.legal_name, 'Oakstone Thirteen LLC');
    assert.strictEqual(ok.values.ein, '12-3456789');
    assert.strictEqual(ok.values.state_of_formation, 'WY');
    assert.strictEqual(ok.values.owner_name, 'Federico');
    assert.strictEqual(ok.values.ownership_percent, 100);
    assert.strictEqual(ok.values.fiscal_year_end, '12-31');

    const bad = T.clean({ ein: '1', formation_date: '2025-02-31', business_activity_code: '12' }, before);
    assert.strictEqual(bad.errors.length, 3);
    assert.strictEqual(bad.values.ein, '12-3456789', 'un campo sbagliato non cancella quello di prima');
});

test('l\'ID di riferimento già scritto cambia solo con conferma esplicita', () => {
    const before = Object.assign({}, T.DEFAULTS, { reference_id: 'REF2025' });
    const same = T.clean({ reference_id: 'REF2025' }, before);
    assert.deepStrictEqual(same.errors, []);
    const changed = T.clean({ reference_id: 'REF2026' }, before);
    assert.strictEqual(changed.errors.length, 1);
    assert.strictEqual(changed.values.reference_id, 'REF2025');
    const confirmed = T.clean({ reference_id: 'REF2026', confirm_reference_id_change: true }, before);
    assert.deepStrictEqual(confirmed.errors, []);
    assert.strictEqual(confirmed.values.reference_id, 'REF2026');
    // la prima volta non serve conferma
    assert.deepStrictEqual(T.clean({ reference_id: 'NEW1' }, T.DEFAULTS).errors, []);
});

test('prefill parte dal nome e dall\'EIN già scritto in tax_id, senza inventare', () => {
    assert.strictEqual(T.prefill({ name: 'Oakstone Thirteen LLC', tax_id: '12-3456789' }).ein, '12-3456789');
    assert.strictEqual(T.prefill({ name: 'Scaling Catalyst', tax_id: 'IT0123' }).ein, null);
    assert.strictEqual(T.prefill({ name: 'X' }).ownership_percent, 100);
    assert.strictEqual(T.prefill({ name: 'X' }).fiscal_year_end, '12-31');
});

test('present legge la data di costituzione col giorno locale', () => {
    const row = Object.assign({}, T.DEFAULTS, { formation_date: new Date(2025, 2, 15), ownership_percent: '100.00' });
    const out = T.present(row);
    assert.strictEqual(out.formation_date, '2025-03-15');
    assert.strictEqual(out.ownership_percent, 100);
});

test('save fa un\'unica scrittura per azienda (upsert su company_id)', async () => {
    const calls = [];
    const db = { async query(sql, params) { calls.push({ sql, params }); return { rows: [{}] }; } };
    await T.save(db, 14, 1, T.clean({ ein: '12-3456789' }, T.DEFAULTS).values);
    assert.strictEqual(calls.length, 1);
    assert.match(calls[0].sql, /ON CONFLICT \(company_id\) DO UPDATE/);
    assert.strictEqual(calls[0].params[0], 14);
    assert.strictEqual(calls[0].params[1], 1);
});
