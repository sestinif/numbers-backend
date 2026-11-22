// Numbers — anagrafica fiscale dell'azienda (una riga per azienda).
//
// Serve al Form 5472 con il pro forma 1120 di una single-member LLC posseduta da un non residente:
// dati della LLC (EIN, stato e data di costituzione, fine anno fiscale, attività) e del proprietario
// estero (nome, indirizzo, paese, codice fiscale estero, ID di riferimento, quota).
// L'EIN qui ha il suo campo; companies.tax_id resta com'è.

const FIELDS = [
    'legal_name', 'ein', 'state_of_formation', 'formation_date', 'fiscal_year_end',
    'business_activity', 'business_activity_code',
    'address_line1', 'address_line2', 'city', 'state', 'postal_code', 'country',
    'owner_name', 'owner_address', 'owner_country', 'owner_ftin', 'reference_id', 'ownership_percent'
];

const DEFAULTS = {
    legal_name: null, ein: null, state_of_formation: null, formation_date: null, fiscal_year_end: '12-31',
    business_activity: null, business_activity_code: null,
    address_line1: null, address_line2: null, city: null, state: null, postal_code: null, country: 'US',
    owner_name: null, owner_address: null, owner_country: null, owner_ftin: null, reference_id: null, ownership_percent: 100
};

async function ensureTable(db) {
    await db.query(`
        CREATE TABLE IF NOT EXISTS company_tax_profile (
            id SERIAL PRIMARY KEY,
            company_id INTEGER NOT NULL UNIQUE REFERENCES companies(id) ON DELETE CASCADE,
            legal_name VARCHAR(255),
            ein VARCHAR(10),
            state_of_formation VARCHAR(2),
            formation_date DATE,
            fiscal_year_end VARCHAR(5) NOT NULL DEFAULT '12-31',
            business_activity VARCHAR(200),
            business_activity_code VARCHAR(6),
            address_line1 VARCHAR(200),
            address_line2 VARCHAR(200),
            city VARCHAR(100),
            state VARCHAR(50),
            postal_code VARCHAR(20),
            country VARCHAR(60) DEFAULT 'US',
            owner_name VARCHAR(255),
            owner_address TEXT,
            owner_country VARCHAR(60),
            owner_ftin VARCHAR(50),
            reference_id VARCHAR(50),
            ownership_percent DECIMAL(5, 2) NOT NULL DEFAULT 100,
            updated_by INTEGER,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )`);
}

function text(value, max) {
    const v = String(value == null ? '' : value).trim();
    return v ? v.slice(0, max) : null;
}

function isRealDate(iso) {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(iso)) return false;
    const d = new Date(iso + 'T00:00:00Z');
    return !isNaN(d) && d.toISOString().slice(0, 10) === iso;
}

// EIN americano: 9 cifre, scritte NN-NNNNNNN. Accetta anche senza trattino.
function cleanEin(value) {
    const v = String(value == null ? '' : value).trim();
    if (!v) return { value: null };
    const m = v.match(/^(\d{2})-?(\d{7})$/);
    return m ? { value: `${m[1]}-${m[2]}` } : { error: 'L\'EIN ha 9 cifre, nel formato 12-3456789.' };
}

// MM-DD, con febbraio a 29 giorni al massimo (anno bisestile di riferimento).
function cleanFiscalYearEnd(value) {
    const v = String(value == null ? '' : value).trim();
    if (!v) return { value: '12-31' };
    const m = v.match(/^(\d{2})-(\d{2})$/);
    if (m && isRealDate(`2000-${m[1]}-${m[2]}`)) return { value: v };
    return { error: 'La fine dell\'anno fiscale va scritta mese-giorno, per esempio 12-31.' };
}

// ID di riferimento del Form 5472: lettere e numeri, al massimo 50 caratteri, uguale in tutti gli anni.
function cleanReferenceId(value) {
    const v = String(value == null ? '' : value).trim();
    if (!v) return { value: null };
    return /^[A-Za-z0-9]{1,50}$/.test(v) ? { value: v } : { error: 'L\'ID di riferimento è fatto di lettere e numeri, al massimo 50.' };
}

function cleanPercent(value) {
    if (value === '' || value == null) return { value: 100 };
    const n = Number(String(value).replace(',', '.'));
    if (!Number.isFinite(n) || n < 0 || n > 100) return { error: 'La quota di possesso va da 0 a 100.' };
    return { value: Math.round(n * 100) / 100 };
}

// Mette in ordine il corpo di una richiesta. I campi che non arrivano restano quelli di prima.
// Ritorna { values, errors } con tutti i campi (nuovi o vecchi).
function clean(body, existing) {
    const base = Object.assign({}, DEFAULTS, existing || {});
    const b = body || {};
    const values = {};
    const errors = [];
    const has = k => Object.prototype.hasOwnProperty.call(b, k) && b[k] !== undefined;
    const take = (key, fn) => {
        if (!has(key)) { values[key] = base[key]; return; }
        const r = fn(b[key]);
        if (r && r.error) { errors.push(r.error); values[key] = base[key]; } else values[key] = r ? r.value : null;
    };
    const plain = max => v => ({ value: text(v, max) });

    take('legal_name', plain(255));
    take('ein', cleanEin);
    take('state_of_formation', v => {
        const t = text(v, 2);
        return t == null ? { value: null } : /^[A-Za-z]{2}$/.test(t) ? { value: t.toUpperCase() } : { error: 'Lo stato di costituzione è la sigla di due lettere (WY, DE, NM…).' };
    });
    take('formation_date', v => {
        const t = text(v, 10);
        return t == null ? { value: null } : isRealDate(t) ? { value: t } : { error: 'La data di costituzione non è valida (AAAA-MM-GG).' };
    });
    take('fiscal_year_end', cleanFiscalYearEnd);
    take('business_activity', plain(200));
    take('business_activity_code', v => {
        const t = text(v, 6);
        return t == null ? { value: null } : /^\d{6}$/.test(t) ? { value: t } : { error: 'Il codice dell\'attività ha 6 cifre.' };
    });
    take('address_line1', plain(200));
    take('address_line2', plain(200));
    take('city', plain(100));
    take('state', plain(50));
    take('postal_code', plain(20));
    take('country', v => ({ value: text(v, 60) || 'US' }));
    take('owner_name', plain(255));
    take('owner_address', plain(500));
    take('owner_country', plain(60));
    take('owner_ftin', plain(50));
    take('reference_id', cleanReferenceId);
    take('ownership_percent', cleanPercent);

    // Costante negli anni: una volta scritto, cambiarlo richiede una conferma esplicita.
    const prevRef = existing && existing.reference_id;
    if (prevRef && has('reference_id') && values.reference_id !== prevRef && b.confirm_reference_id_change !== true) {
        errors.push('L\'ID di riferimento deve restare lo stesso ogni anno: per cambiarlo conferma esplicitamente.');
        values.reference_id = prevRef;
    }
    return { values, errors };
}

// Il driver legge le colonne DATE come mezzanotte locale: il giorno si legge con i pezzi locali, non in UTC.
function dateOnly(v) {
    if (v instanceof Date) return `${v.getFullYear()}-${String(v.getMonth() + 1).padStart(2, '0')}-${String(v.getDate()).padStart(2, '0')}`;
    return v ? String(v).slice(0, 10) : null;
}

// Riga del database → oggetto per l'API (date come testo, quota come numero).
function present(row) {
    if (!row) return null;
    const out = {};
    for (const k of FIELDS) out[k] = row[k] === undefined ? DEFAULTS[k] : row[k];
    out.formation_date = dateOnly(out.formation_date);
    out.ownership_percent = out.ownership_percent == null ? 100 : Number(out.ownership_percent);
    out.updated_at = row.updated_at || null;
    return out;
}

async function get(db, companyId) {
    const r = await db.query(`SELECT * FROM company_tax_profile WHERE company_id = $1`, [companyId]);
    return r.rows[0] || null;
}

async function save(db, companyId, userId, values) {
    const cols = FIELDS;
    const params = [companyId, userId || null, ...cols.map(k => values[k])];
    const r = await db.query(
        `INSERT INTO company_tax_profile (company_id, updated_by, ${cols.join(', ')})
         VALUES ($1, $2, ${cols.map((_, i) => '$' + (i + 3)).join(', ')})
         ON CONFLICT (company_id) DO UPDATE SET
            updated_by = EXCLUDED.updated_by, updated_at = CURRENT_TIMESTAMP,
            ${cols.map(k => `${k} = EXCLUDED.${k}`).join(', ')}
         RETURNING *`,
        params
    );
    return r.rows[0];
}

// Quando l'azienda non ha ancora un profilo, la schermata parte da quello che Numbers sa già
// (nome, indirizzo, e l'EIN se in tax_id c'è scritto nel formato giusto). Non viene salvato.
function prefill(company) {
    const taxId = String((company && company.tax_id) || '').trim();
    const ein = cleanEin(taxId);
    return Object.assign({}, DEFAULTS, {
        legal_name: (company && company.name) || null,
        ein: ein.value || null
    });
}

module.exports = { FIELDS, DEFAULTS, ensureTable, clean, cleanEin, cleanFiscalYearEnd, cleanReferenceId, cleanPercent, present, get, save, prefill };
