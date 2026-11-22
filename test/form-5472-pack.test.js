const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const P = require('../form-5472-pack.js');
const L = require('../wise-ledger.js');

const company = { id: 14, name: 'Oakstone Thirteen LLC', tax_id: null, base_currency: 'USD' };
const fullProfile = {
    legal_name: 'Oakstone Thirteen LLC', ein: '12-3456789', state_of_formation: 'WY', formation_date: '2026-02-10', fiscal_year_end: '12-31',
    business_activity: 'Marketing consulting', business_activity_code: '541613',
    address_line1: '30 N Gould St', address_line2: 'Ste 100', city: 'Sheridan', state: 'WY', postal_code: '82801', country: 'US',
    owner_name: 'Federico Sestini', owner_address: 'Via Roma 1, 40100 Bologna, Italy', owner_country: 'Italy', owner_ftin: 'SSTFRC80A01A944X',
    reference_id: 'OAK13', ownership_percent: 100,
};
const mv = (o) => ({
    id: 1, day: '2026-03-02', direction: 'in', amount: 100, currency: 'USD', kind: 'bonifico', counterparty: 'Federico Sestini', reference: '',
    base_currency: 'USD', base_amount: 100, fx_rate: null, fx_rate_date: null, fx_source: null, class: null,
    effective: { key: 'owner_contribution', source: 'owner_name' }, ...o,
});
const items = [
    mv({ id: 1, amount: 5000, base_amount: 5000 }),
    mv({ id: 2, day: '2026-04-01', direction: 'out', amount: 800, base_amount: 800, effective: { key: 'owner_distribution', source: 'owner_name' } }),
    mv({ id: 3, day: '2026-05-10', amount: 200, currency: 'EUR', base_amount: 220, fx_rate: 1.1, fx_rate_date: '2026-05-10', fx_source: 'ECB via Frankfurter' }),
    mv({ id: 4, day: '2026-06-02', amount: 1000, base_amount: 1000, class: 'loan_from_owner', effective: { key: 'loan_from_owner', source: 'manual' } }),
    mv({ id: 5, day: '2026-03-14', counterparty: 'Hosting Inc', direction: 'out', amount: 99, base_amount: 99, effective: { key: 'expense', source: 'manual' } }),
];
const build = (o = {}) => P.buildPack(Object.assign({ company, profile: fullProfile, items, total: items.length, loan: null, base: 'USD', year: 2026, fye: '12-31', now: new Date('2026-10-30T10:00:00Z') }, o));
const part = (pack, id) => pack.parts.find(p => p.id === id);
const val = (p, label) => p.fields.find(f => f.label === label).value;
const check = (pack, key) => pack.checks.find(c => c.key === key);

test('l\'ordine delle sezioni segue il modulo: intestazione 1120, parti I-IV, poi i cambi', () => {
    assert.deepStrictEqual(build().parts.map(p => p.id), ['pro-forma-1120', 'part-1', 'part-2', 'part-3', 'part-4', 'fx']);
});

test('dati della LLC e del proprietario, campo per campo, con le date all\'americana', () => {
    const pack = build();
    const h = part(pack, 'pro-forma-1120');
    assert.strictEqual(val(h, 'Name'), 'Oakstone Thirteen LLC');
    assert.strictEqual(val(h, 'Employer identification number (EIN)'), '12-3456789');
    assert.strictEqual(val(h, 'Number, street, and room or suite no.'), '30 N Gould St, Ste 100');
    assert.strictEqual(val(h, 'City or town, state, and ZIP code'), 'Sheridan, WY 82801');
    assert.strictEqual(val(h, 'Date incorporated (MM/DD/YYYY)'), '02/10/2026');
    assert.strictEqual(val(h, 'Tax year beginning (MM/DD/YYYY)'), '02/10/2026', 'nel primo anno si parte dalla costituzione');
    assert.strictEqual(val(h, 'Tax year ending (MM/DD/YYYY)'), '12/31/2026');
    assert.match(val(h, 'Initial return'), /^Sì/);
    const p2 = part(pack, 'part-2');
    assert.strictEqual(val(p2, 'Name'), 'Federico Sestini');
    assert.strictEqual(val(p2, 'Foreign taxpayer identification number (FTIN)'), 'SSTFRC80A01A944X');
    assert.strictEqual(val(p2, 'Ownership percentage'), '100%');
    assert.strictEqual(val(part(pack, 'part-1'), 'Reference ID number'), 'OAK13');
});

test('Initial return: sì nel primo anno, no dopo, non lo so senza data; la data si ricava dall\'anno fiscale spezzato', () => {
    assert.strictEqual(build().initial_return.value, true);
    const y2 = build({ year: 2027 });
    assert.strictEqual(y2.initial_return.value, false);
    assert.strictEqual(val(part(y2, 'pro-forma-1120'), 'Tax year beginning (MM/DD/YYYY)'), '01/01/2027');
    assert.strictEqual(val(part(y2, 'pro-forma-1120'), 'Initial return'), 'No — non spuntare');
    const none = build({ profile: Object.assign({}, fullProfile, { formation_date: null }) });
    assert.strictEqual(none.initial_return.value, null);
    assert.strictEqual(val(part(none, 'pro-forma-1120'), 'Initial return'), null);
    // costituita a luglio con anno fiscale che finisce il 30/06: il primo anno finisce il 30/06 dell'anno dopo
    const split = build({ fye: '06-30', year: 2027, profile: Object.assign({}, fullProfile, { formation_date: '2026-08-15', fiscal_year_end: '06-30' }) });
    assert.strictEqual(split.initial_return.value, true);
    assert.strictEqual(split.period.end, '2027-06-30');
});

test('totali e dettaglio col proprietario: versamenti, prelievi, prestiti; le spese non entrano', () => {
    const p4 = part(build(), 'part-4');
    assert.strictEqual(val(p4, 'Conferimenti di capitale ricevuti (contributions) — totale USD'), '5220.00');
    assert.strictEqual(val(p4, 'Distribuzioni pagate al proprietario (distributions) — totale USD'), '800.00');
    assert.strictEqual(val(p4, 'Prestiti ricevuti dal proprietario — totale USD'), '1000.00');
    const contrib = p4.tables.find(t => t.id === 'contributions');
    assert.strictEqual(contrib.rows.length, 2);
    assert.strictEqual(contrib.total, 5220);
    const eur = contrib.rows.find(r => r.original_currency === 'EUR');
    assert.deepStrictEqual([eur.original_amount, eur.fx_rate, eur.fx_rate_date, eur.amount_base, eur.fx_source_label], [200, 1.1, '2026-05-10', 220, 'BCE (via Frankfurter)']);
    assert.ok(!JSON.stringify(p4).includes('Hosting Inc'), 'una spesa non è un\'operazione col proprietario');
});

test('tabella dei cambi: solo le conversioni, con fonte; i movimenti già in dollari non hanno cambio', () => {
    const fx = part(build(), 'fx');
    assert.strictEqual(fx.tables[0].rows.length, 1);
    assert.deepStrictEqual(fx.tables[0].rows[0], { currency: 'EUR', fx_rate: 1.1, fx_rate_date: '2026-05-10', fx_source: 'ECB via Frankfurter', fx_source_label: 'BCE (via Frankfurter)', movements: 1, original_total: 200, base_total: 220 });
    assert.match(fx.intro, /3 movimenti erano già in USD/);
    const noFx = part(build({ items: [] , total: 0}), 'fx');
    assert.deepStrictEqual(noFx.tables, []);
    assert.strictEqual(P.fxTable([['x', [{ original_currency: 'EUR', fx_rate: 1.08, fx_rate_date: '2026-01-02', fx_source: 'wise', original_amount: 10, amount_base: 10.8 }]]]).rows[0].fx_source_label, 'Wise (cambio reale della conversione)');
});

test('controlli: tutto a posto = pronto; mancanze = errori ben visibili', () => {
    const ok = build({ items: items.slice(0, 2), total: 2 });
    assert.strictEqual(ok.readiness.ready, true);
    assert.strictEqual(ok.readiness.errors, 0);

    const empty = build({ profile: { legal_name: 'Oakstone Thirteen LLC', country: 'US', ownership_percent: 100 }, items: [], total: 0 });
    assert.strictEqual(empty.readiness.ready, false);
    for (const k of ['ein', 'formation_date', 'owner_name', 'owner_address', 'owner_country', 'state_of_formation', 'address']) {
        assert.strictEqual(check(empty, k).level, 'error', k);
        assert.strictEqual(check(empty, k).fix, 'tax-profile', k);
    }
    assert.strictEqual(check(empty, 'owner_ftin').level, 'warning');
    assert.strictEqual(check(empty, 'has_movements').level, 'warning');

    const unclass = build({ items: items.concat([mv({ id: 9, effective: { key: null, source: null } })]), total: 6 });
    assert.strictEqual(check(unclass, 'unclassified').level, 'error');
    assert.match(check(unclass, 'unclassified').detail, /^1 movimenti/);
    assert.strictEqual(check(unclass, 'unclassified').fix, 'wise-ledger');
    assert.strictEqual(unclass.readiness.ready, false);
});

test('controlli: data di costituzione dopo l\'anno scelto, quota sotto il 25%, prestiti che non quadrano, azienda senza profilo salvato', () => {
    const early = build({ year: 2025 });
    assert.strictEqual(check(early, 'formation_after_year').level, 'error');
    assert.strictEqual(early.initial_return.value, false);
    assert.strictEqual(check(build({ profile: Object.assign({}, fullProfile, { ownership_percent: 10 }) }), 'ownership').level, 'warning');
    const bad = build({ loan: { opening_balance: 0, closing_balance: 500, interest: 0 } });
    assert.strictEqual(check(bad, 'loan_check').level, 'warning');
    assert.match(check(bad, 'loan_check').detail, /500/);
    assert.strictEqual(check(build({ loan: null }), 'loan_balances').level, 'warning', 'prestiti senza saldi');
    const fresh = build({ profile: null, items: [], total: 0 });
    assert.strictEqual(check(fresh, 'profile_saved').level, 'warning');
    assert.strictEqual(fresh.profile_exists, false);
    assert.strictEqual(check(build({ items, total: 1500 }), 'truncated').level, 'error');
});

test('scadenza di norma: 15 del quarto mese dopo la fine dell\'anno', () => {
    assert.strictEqual(build().due_date, '2027-04-15');
    assert.strictEqual(P.dueDate('2027-06-30'), '2027-10-15');
    assert.strictEqual(P.usDate('2026-03-05'), '03/05/2026');
    assert.strictEqual(P.usDate(null), null);
});

// ===== packFor / yearsFor col finto database: le query sono sempre per l'azienda chiesta =====
function fakeDb({ profile = null, rows = [], loan = null, owners = ['federico sestini'] } = {}) {
    const calls = [];
    return {
        calls,
        async query(sql, params) {
            const q = sql.replace(/\s+/g, ' ').trim();
            calls.push({ sql: q, params });
            if (/FROM company_tax_profile/.test(q)) return { rows: profile ? [profile] : [] };
            if (/FROM wise_owner_names/.test(q)) return { rows: owners.map(n => ({ id: 1, name: n, name_key: L.normName(n) })) };
            if (/FROM wise_movements m/.test(q)) return { rows };
            if (/FROM owner_loan_balances/.test(q)) return { rows: loan ? [loan] : [] };
            if (/SELECT DISTINCT day FROM wise_movements/.test(q)) return { rows: rows.map(r => ({ day: r.day })) };
            return { rows: [] };
        },
    };
}
const dbRow = (o) => ({ id: 1, day: '2026-03-02', occurred_at: '2026-03-02T10:00:00Z', direction: 'in', amount: '100.00', currency: 'USD', fee: '0', kind: 'bonifico', counterparty: 'Federico Sestini', reference: '', running_balance: null, base_currency: 'USD', base_amount: '100.00', fx_rate: null, fx_rate_date: null, fx_source: null, class: null, ...o });

test('packFor legge profilo, movimenti e saldi di quell\'azienda e riconosce il nome «Proprietario»', async () => {
    const db = fakeDb({ profile: Object.assign({ company_id: 14 }, fullProfile, { formation_date: '2026-02-10' }), rows: [dbRow({ amount: '5000.00', base_amount: '5000.00' }), dbRow({ id: 2, counterparty: 'Sconosciuto', amount: '9.00', base_amount: '9.00' })] });
    const pack = await P.packFor(db, company, 2026, new Date('2026-10-30'));
    assert.strictEqual(val(part(pack, 'part-4'), 'Conferimenti di capitale ricevuti (contributions) — totale USD'), '5000.00');
    assert.strictEqual(check(pack, 'unclassified').level, 'error', 'il movimento da uno sconosciuto resta da classificare');
    assert.ok(db.calls.filter(c => c.params && c.params.length).every(c => c.params[0] === 14), 'ogni query porta l\'id dell\'azienda');
    assert.ok(db.calls.every(c => !/company_id = \$1/.test(c.sql) || c.params[0] === 14));
});

test('yearsFor offre anche l\'anno di costituzione e quello in corso', async () => {
    const db = fakeDb({ profile: Object.assign({ company_id: 14 }, fullProfile, { formation_date: '2024-05-01' }), rows: [dbRow({ day: '2025-07-01' })] });
    const y = await P.yearsFor(db, company, new Date('2026-10-30'));
    assert.deepStrictEqual(y.years, [2026, 2025, 2024]);
    assert.strictEqual(y.current_year, 2026);
});

test('la rotta usa la stessa guardia delle rotte Wise (azienda dell\'utente + conformità accesa → altrimenti 404)', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', 'server.js'), 'utf8');
    const i = src.indexOf("app.get('/api/companies/:companyId/form-5472-pack'");
    assert.ok(i > 0, 'rotta presente');
    const body = src.slice(i, i + 700);
    assert.match(body, /await ledgerCompany\(req, res\)/);
    assert.match(body, /if \(!company\) return;/);
    const guard = src.slice(src.indexOf('async function ledgerCompany'), src.indexOf('async function fiscalYearEndOf'));
    assert.match(guard, /ownCompanyRow\(req\.params\.companyId, req\.user\.id\)/);
    assert.match(guard, /!company\.compliance_enabled\) \{ res\.status\(404\)/);
});
