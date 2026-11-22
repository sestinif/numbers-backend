// Numbers — «Pacchetto 5472»: tutti i dati dell'anno fiscale per compilare a mano il Form 5472
// e il Form 1120 pro forma di una LLC a socio unico straniero («Foreign-owned U.S. DE»).
//
// Non compila nessun PDF: mette in fila, campo per campo, quello che va ricopiato. I dati vengono da
// company_tax_profile (tax-profile.js) e dal registro Wise (wise-ledger.js), mai da altre aziende.
// `buildPack` è una funzione pura (si prova senza database); `packFor` legge dal database e la chiama.
//
// Forma della risposta: un elenco di `parts` (intestazione 1120, Parti I, II, III, IV del 5472, cambi),
// ognuna con `fields` (etichetta/valore) e `tables`. La stessa forma serve alla pagina, alla stampa e al CSV.
// Le righe del modulo cambiano da un anno all'altro: le etichette sono i nomi dei campi, non i numeri di riga.

const wiseLedger = require('./wise-ledger');
const taxProfile = require('./tax-profile');

const round2 = n => Math.round(n * 100) / 100;
const blank = v => v == null || String(v).trim() === '';

// 2026-03-15 -> 03/15/2026 (come si scrive sui moduli IRS)
function usDate(iso) {
    const m = /^(\d{4})-(\d{2})-(\d{2})/.exec(String(iso || ''));
    return m ? `${m[2]}/${m[3]}/${m[1]}` : null;
}

// «Di norma» il 15 del quarto mese dopo la fine dell'anno fiscale (1120 e 5472 hanno la stessa scadenza). Con proroga si sposta.
function dueDate(periodEnd) {
    const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(periodEnd || '');
    if (!m) return null;
    const d = new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1 + 4, 15));
    return d.toISOString().slice(0, 10);
}

function sourceLabel(src) {
    if (!src) return null;
    if (src === 'wise') return 'Wise (cambio reale della conversione)';
    if (/ECB/i.test(src)) return 'BCE (via Frankfurter)';
    return src;
}

function addressLines(p) {
    const stateZip = [p.state, p.postal_code].filter(x => !blank(x)).join(' ');
    return {
        street: [p.address_line1, p.address_line2].filter(x => !blank(x)).join(', ') || null,
        cityStateZip: [p.city, stateZip].filter(x => !blank(x)).join(', ') || null,
        country: p.country || null,
    };
}

function field(label, value, extra) {
    const v = blank(value) ? null : String(value);
    return Object.assign({ label, value: v, missing: v == null }, extra || {});
}

// I cambi davvero usati dai movimenti col proprietario, raggruppati (valuta, cambio, giorno, fonte).
function fxTable(rowsByKind) {
    const groups = new Map();
    let noFx = 0;
    for (const [kind, rows] of rowsByKind) {
        for (const r of rows) {
            if (r.fx_rate == null) { noFx++; continue; }
            const key = [r.original_currency, r.fx_rate, r.fx_rate_date, r.fx_source].join('|');
            const g = groups.get(key) || { currency: r.original_currency, fx_rate: r.fx_rate, fx_rate_date: r.fx_rate_date, fx_source: r.fx_source, fx_source_label: sourceLabel(r.fx_source), movements: 0, original_total: 0, base_total: 0, kinds: new Set() };
            g.movements++; g.original_total += r.original_amount; g.base_total += r.amount_base; g.kinds.add(kind);
            groups.set(key, g);
        }
    }
    const rows = [...groups.values()].map(g => ({
        currency: g.currency, fx_rate: g.fx_rate, fx_rate_date: g.fx_rate_date, fx_source: g.fx_source, fx_source_label: g.fx_source_label,
        movements: g.movements, original_total: round2(g.original_total), base_total: round2(g.base_total),
    })).sort((a, b) => String(a.fx_rate_date).localeCompare(String(b.fx_rate_date)));
    return { rows, without_fx: noFx };
}

const TX_COLUMNS = (base) => [
    { key: 'date', label: 'Data', kind: 'date' },
    { key: 'counterparty', label: 'Controparte', kind: 'text' },
    { key: 'reference', label: 'Riferimento', kind: 'text' },
    { key: 'original_amount', label: 'Importo originale', kind: 'money' },
    { key: 'original_currency', label: 'Valuta', kind: 'text' },
    { key: 'fx_rate', label: 'Cambio', kind: 'rate' },
    { key: 'fx_rate_date', label: 'Data del cambio', kind: 'date' },
    { key: 'fx_source_label', label: 'Fonte del cambio', kind: 'text' },
    { key: 'amount_base', label: `Importo ${base}`, kind: 'money' },
];

function txRows(list) {
    return list.map(r => Object.assign({}, r, { fx_source_label: sourceLabel(r.fx_source) }));
}

// pack = tutto quello che serve, già letto: { company, profile (riga o null), exists, items, total, loan, base, year, fye, now }
function buildPack({ company, profile, items, total, loan, base, year, fye, now = new Date() }) {
    const prof = Object.assign({}, taxProfile.DEFAULTS, taxProfile.prefill(company), profile || {});
    const range = wiseLedger.fiscalYearRange(fye, year);
    const register = wiseLedger.buildRegister(items, loan, base, range);
    const unclassified = items.filter(r => !r.effective || !r.effective.key);
    const formation = prof.formation_date || null;

    // «Initial return»: sì nel primo anno fiscale (quello in cui cade la data di costituzione).
    let initial = { value: null, reason: 'Manca la data di costituzione: non posso dire se è il primo anno.' };
    let periodStart = range.start;
    if (formation) {
        const fy = wiseLedger.fiscalYearOf(formation, fye);
        if (fy === year) { initial = { value: true, reason: `Primo anno fiscale: la LLC è stata costituita il ${usDate(formation)}.` }; if (formation > periodStart) periodStart = formation; }
        else if (fy < year) initial = { value: false, reason: `Non è il primo anno: la LLC esiste dal ${usDate(formation)} (primo anno fiscale ${fy}).` };
        else initial = { value: false, reason: `La LLC è stata costituita il ${usDate(formation)}, dopo la fine di questo anno fiscale.` };
    }

    // ===== Controlli di completezza =====
    const checks = [];
    const add = (key, ok, level, label, detail, fix) => checks.push({ key, ok: !!ok, level: ok ? 'ok' : level, label, detail: ok ? null : detail, fix: ok ? null : fix || null });
    add('profile_saved', !!profile, 'warning', 'Dati fiscali salvati', 'I dati fiscali di questa azienda non sono mai stati salvati: nome ed EIN che vedi vengono da Numbers. Apri i dati fiscali e salvali.', 'tax-profile');
    add('legal_name', !blank(prof.legal_name), 'error', 'Nome legale della LLC', 'Manca il nome legale: scrivilo nei dati fiscali.', 'tax-profile');
    add('ein', !blank(prof.ein), 'error', 'EIN', 'Manca l\'EIN: senza non si può compilare nessuno dei due moduli.', 'tax-profile');
    add('formation_date', !blank(formation), 'error', 'Data di costituzione', 'Manca la data di costituzione: serve per la spunta «Initial return» e per la data di inizio dell\'anno. Correggila nei dati fiscali.', 'tax-profile');
    if (formation) add('formation_after_year', wiseLedger.fiscalYearOf(formation, fye) <= year, 'error', 'Anno dopo la costituzione', `La data di costituzione (${usDate(formation)}) è dopo la fine di questo anno fiscale: o la data è sbagliata o l'anno scelto non vale per questa LLC.`, 'tax-profile');
    add('state_of_formation', !blank(prof.state_of_formation), 'error', 'Stato di costituzione', 'Manca lo stato di costituzione (WY, DE, NM…).', 'tax-profile');
    const addr = addressLines(prof);
    add('address', !!(addr.street && addr.cityStateZip), 'error', 'Indirizzo della LLC', 'L\'indirizzo è incompleto: servono via, città, stato e CAP.', 'tax-profile');
    add('business_activity', !blank(prof.business_activity) && !blank(prof.business_activity_code), 'warning', 'Attività e codice attività', 'Mancano l\'attività principale o il suo codice a 6 cifre (NAICS).', 'tax-profile');
    add('owner_name', !blank(prof.owner_name), 'error', 'Proprietario: nome', 'Manca il nome del proprietario estero.', 'tax-profile');
    add('owner_address', !blank(prof.owner_address), 'error', 'Proprietario: indirizzo', 'Manca l\'indirizzo del proprietario.', 'tax-profile');
    add('owner_country', !blank(prof.owner_country), 'error', 'Proprietario: paese', 'Manca il paese del proprietario (cittadinanza e residenza fiscale).', 'tax-profile');
    add('owner_ftin', !blank(prof.owner_ftin), 'warning', 'Proprietario: codice fiscale estero (FTIN)', 'Manca il codice fiscale estero del proprietario. Se il suo paese non ne rilascia, il modulo prevede di dirlo: scrivi la nota nei dati fiscali.', 'tax-profile');
    add('ownership', Number(prof.ownership_percent) >= 25, 'warning', 'Quota del proprietario (almeno 25%)', 'La quota è sotto il 25%: il Form 5472 riguarda chi possiede almeno il 25%. Controlla la quota nei dati fiscali.', 'tax-profile');
    add('unclassified', unclassified.length === 0, 'error', 'Movimenti Wise classificati',
        `${unclassified.length} movimenti di quest'anno non hanno ancora un tipo nel registro Wise: finché non li classifichi i totali col proprietario possono essere incompleti.`, 'wise-ledger');
    add('truncated', total <= items.length, 'error', 'Tutti i movimenti letti', `L'anno ha ${total} movimenti ma qui ne ho letti ${items.length}: i totali sarebbero parziali.`, 'wise-ledger');
    add('has_movements', total > 0, 'warning', 'Movimenti nel registro Wise', 'Nel registro Wise non c\'è nessun movimento in quest\'anno. Se il conto non era ancora attivo va bene (i totali sono zero); altrimenti sincronizza Wise.', 'wise-ledger');
    const loanDiff = register.loan_check.difference;
    const hasLoanFlow = register.totals.loans_received !== 0 || register.totals.loans_repaid !== 0;
    add('loan_balances', !hasLoanFlow || (register.totals.loan_opening_balance != null && register.totals.loan_closing_balance != null), 'warning', 'Saldi dei prestiti del proprietario', 'Ci sono prestiti dal/al proprietario ma mancano il saldo iniziale o finale: scrivili nella pagina Wise.', 'wise-ledger');
    add('loan_check', loanDiff == null || loanDiff === 0, 'warning', 'Quadratura dei prestiti', `Saldo iniziale + presi − restituiti non fa il saldo finale: differenza di ${loanDiff} ${base} (gli interessi si contano a parte).`, 'wise-ledger');

    const errors = checks.filter(c => c.level === 'error').length;
    const warnings = checks.filter(c => c.level === 'warning').length;

    // ===== Parti =====
    const rowsByKind = [['contributions', register.contributions], ['distributions', register.distributions], ['loans_received', register.loans_received], ['loans_repaid', register.loans_repaid]];
    const fx = fxTable(rowsByKind);
    const dueIso = dueDate(range.end);
    const checkbox = v => v === true ? 'Sì — spunta «Initial return»' : v === false ? 'No — non spuntare' : null;

    const parts = [];
    parts.push({
        id: 'pro-forma-1120', form: '1120', title: 'Form 1120 pro forma — intestazione',
        intro: 'Si compila solo l\'intestazione, con la dicitura «Foreign-owned U.S. DE» in alto, e si allega il Form 5472.',
        fields: [
            field('Name', prof.legal_name || company.name),
            field('Employer identification number (EIN)', prof.ein),
            field('Number, street, and room or suite no.', addr.street),
            field('City or town, state, and ZIP code', addr.cityStateZip),
            field('Country', addr.country),
            field('Date incorporated (MM/DD/YYYY)', usDate(formation)),
            field('State of incorporation', prof.state_of_formation),
            field('Tax year beginning (MM/DD/YYYY)', usDate(periodStart)),
            field('Tax year ending (MM/DD/YYYY)', usDate(range.end)),
            field('Initial return', checkbox(initial.value), { hint: initial.reason }),
            field('Scadenza di norma (MM/DD/YYYY)', usDate(dueIso), { manual: true, hint: 'Il 15 del quarto mese dopo la fine dell\'anno fiscale, salvo proroga. Verificala sulle istruzioni IRS dell\'anno.' }),
        ], tables: [],
    });
    parts.push({
        id: 'part-1', form: '5472', title: 'Parte I — Reporting corporation (la LLC)',
        fields: [
            field('Name of reporting corporation', prof.legal_name || company.name),
            field('EIN', prof.ein),
            field('Address — street', addr.street),
            field('Address — city, state, ZIP', addr.cityStateZip),
            field('Country', addr.country),
            field('Principal business activity', prof.business_activity),
            field('Principal business activity code (6 cifre)', prof.business_activity_code),
            field('Country of incorporation', addr.country === 'US' || blank(addr.country) ? 'United States' : addr.country),
            field('State of incorporation', prof.state_of_formation),
            field('Reference ID number', prof.reference_id, { hint: 'Lo stesso ogni anno. È facoltativo: se non lo hai usato mai, lascia vuoto.', optional: true }),
            field('Total assets (fine anno)', null, { manual: true, hint: 'Numbers non lo tiene: va preso dal saldo del conto a fine anno più eventuali altre attività.' }),
            field('Total number of Forms 5472 filed', null, { manual: true, hint: 'Un modulo per ogni parte correlata estera: con un solo proprietario di solito è 1.' }),
        ], tables: [],
    });
    parts.push({
        id: 'part-2', form: '5472', title: 'Parte II — 25% foreign shareholder (il proprietario)',
        fields: [
            field('Name', prof.owner_name),
            field('Address', prof.owner_address),
            field('Country of citizenship / organization / tax residence', prof.owner_country),
            field('Foreign taxpayer identification number (FTIN)', prof.owner_ftin),
            field('Ownership percentage', blank(prof.ownership_percent) ? null : `${Number(prof.ownership_percent)}%`),
        ], tables: [],
    });
    parts.push({
        id: 'part-3', form: '5472', title: 'Parte III — Related party (parte correlata)',
        intro: 'Con un solo proprietario estero la parte correlata è lo stesso proprietario della Parte II.',
        fields: [
            field('Name', prof.owner_name),
            field('Address', prof.owner_address),
            field('Country of citizenship / organization / tax residence', prof.owner_country),
            field('Foreign taxpayer identification number (FTIN)', prof.owner_ftin),
        ], tables: [],
    });
    const t = register.totals;
    parts.push({
        id: 'part-4', form: '5472', title: `Parte IV — Operazioni monetarie col proprietario (in ${base})`,
        intro: 'Totali dell\'anno e dettaglio. In quale riga del modulo vadano i conferimenti e le distribuzioni lo dicono le istruzioni IRS dell\'anno: qui trovi le cifre pronte. Se ci sono stati pagamenti con altre società dello stesso proprietario, sono anch\'esse parti correlate: Numbers non le distingue, controllale a mano.',
        fields: [
            field(`Conferimenti di capitale ricevuti (contributions) — totale ${base}`, t.contributions.toFixed(2)),
            field(`Distribuzioni pagate al proprietario (distributions) — totale ${base}`, t.distributions.toFixed(2)),
            field(`Prestiti ricevuti dal proprietario — totale ${base}`, t.loans_received.toFixed(2)),
            field(`Prestiti restituiti al proprietario — totale ${base}`, t.loans_repaid.toFixed(2)),
            field(`Prestiti: saldo iniziale ${base}`, t.loan_opening_balance == null ? null : t.loan_opening_balance.toFixed(2), { optional: !hasLoanFlow }),
            field(`Prestiti: saldo finale ${base}`, t.loan_closing_balance == null ? null : t.loan_closing_balance.toFixed(2), { optional: !hasLoanFlow }),
            field(`Interessi sui prestiti ${base}`, t.loan_interest == null ? null : t.loan_interest.toFixed(2), { optional: true }),
        ],
        tables: [
            { id: 'contributions', title: 'Conferimenti (versamenti in LLC)', columns: TX_COLUMNS(base), rows: txRows(register.contributions), total: t.contributions },
            { id: 'distributions', title: 'Distribuzioni (prelievi)', columns: TX_COLUMNS(base), rows: txRows(register.distributions), total: t.distributions },
            { id: 'loans_received', title: 'Prestiti ricevuti dal proprietario', columns: TX_COLUMNS(base), rows: txRows(register.loans_received), total: t.loans_received },
            { id: 'loans_repaid', title: 'Prestiti restituiti al proprietario', columns: TX_COLUMNS(base), rows: txRows(register.loans_repaid), total: t.loans_repaid },
        ],
    });
    parts.push({
        id: 'fx', form: null, title: 'Cambi usati e fonte',
        intro: fx.rows.length
            ? `Cambi applicati ai movimenti sopra. ${fx.without_fx ? `${fx.without_fx} movimenti erano già in ${base}: nessun cambio.` : ''}`.trim()
            : `Nessun cambio: ${fx.without_fx ? `tutti i ${fx.without_fx} movimenti erano già in ${base}` : 'nessun movimento col proprietario in quest\'anno'}.`,
        fields: [],
        tables: fx.rows.length ? [{
            id: 'fx', title: 'Tabella dei cambi',
            columns: [
                { key: 'currency', label: 'Valuta', kind: 'text' },
                { key: 'fx_rate', label: `Cambio (1 valuta = x ${base})`, kind: 'rate' },
                { key: 'fx_rate_date', label: 'Data del cambio', kind: 'date' },
                { key: 'fx_source_label', label: 'Fonte', kind: 'text' },
                { key: 'movements', label: 'Movimenti', kind: 'int' },
                { key: 'original_total', label: 'Totale originale', kind: 'money' },
                { key: 'base_total', label: `Totale ${base}`, kind: 'money' },
            ],
            rows: fx.rows,
        }] : [],
    });

    return {
        company: { id: company.id, name: company.name },
        fiscal_year: year, fiscal_year_end: fye, base_currency: base,
        period: { start: periodStart, end: range.end, full_year_start: range.start },
        due_date: dueIso,
        initial_return: initial,
        readiness: { ready: errors === 0, errors, warnings },
        checks,
        profile_exists: !!profile,
        parts,
        generated_at: now.toISOString(),
    };
}

// Legge dal database (solo di questa azienda) e costruisce il pacchetto. L'azienda e la conformità li ha già controllati la rotta.
async function packFor(db, company, year, now = new Date()) {
    const row = await taxProfile.get(db, company.id);
    const profile = row ? taxProfile.present(row) : null;
    const fye = (profile && profile.fiscal_year_end) || '12-31';
    const base = company.base_currency || 'USD';
    const range = wiseLedger.fiscalYearRange(fye, year);
    const { total, items } = await wiseLedger.listMovements(db, company.id, { range });
    const loan = (await db.query('SELECT * FROM owner_loan_balances WHERE company_id = $1 AND fiscal_year = $2', [company.id, year])).rows[0] || null;
    return buildPack({ company, profile, items, total, loan, base, year, fye, now });
}

// Gli anni da offrire nella tendina: l'anno di costituzione, quelli con movimenti, l'anno in corso.
async function yearsFor(db, company, now = new Date()) {
    const row = await taxProfile.get(db, company.id);
    const profile = row ? taxProfile.present(row) : null;
    const fye = (profile && profile.fiscal_year_end) || '12-31';
    const years = new Set(await wiseLedger.fiscalYears(db, company.id, fye, now));
    if (profile && profile.formation_date) years.add(wiseLedger.fiscalYearOf(profile.formation_date, fye));
    return { fiscal_year_end: fye, current_year: wiseLedger.currentFiscalYear(fye, now), years: [...years].sort((a, b) => b - a) };
}

module.exports = { buildPack, packFor, yearsFor, usDate, dueDate, sourceLabel, fxTable };
