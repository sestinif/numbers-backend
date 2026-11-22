// Numbers — registro dei movimenti del conto Wise e delle operazioni col proprietario.
//
// Perché: Oakstone Thirteen è una single-member LLC di un non residente. Il Form 5472 (con il pro forma 1120)
// chiede ogni anno le operazioni tra la LLC e il proprietario: conferimenti di capitale, distribuzioni, prestiti.
// Questo modulo legge TUTTI i movimenti del conto Wise dell'azienda, li tiene in un registro che non si
// modifica, e fa dire a Federico (una volta) quali sono col proprietario.
//
// Come è fatto:
//   - `wise_movements`: i movimenti letti da Wise. Solo INSERT: un trigger rifiuta UPDATE, DELETE e TRUNCATE,
//     come per audit_log. Non ha chiavi esterne, così nemmeno cancellare l'azienda li tocca.
//   - `wise_movement_class`: la classificazione di un movimento (l'unica cosa che cambia, con lo storico in audit_log).
//   - `wise_owner_names`: i nomi marcati «Proprietario». Entrata da lui = conferimento, uscita verso di lui = distribuzione.
//   - `owner_loan_balances`: saldo iniziale/finale e interessi dei prestiti del proprietario, per anno fiscale, a mano.
//
// Tutto è per azienda (company_id), niente si mescola tra aziende. Vale solo per le aziende con la conformità accesa.
// Gli importi del registro sono nella moneta base dell'azienda (USD per Oakstone), col cambio vero di Wise quando c'è
// una conversione, altrimenti il tasso BCE (stesso modo del pezzo 1: vedi currency.convertToBase).

const currency = require('./currency');

const CLASSES = {
    owner_contribution: { label: 'Conferimento del proprietario', direction: 'in', owner: true },
    owner_distribution: { label: 'Distribuzione al proprietario', direction: 'out', owner: true },
    loan_from_owner: { label: 'Prestito dal proprietario', direction: 'in', owner: true },
    loan_repayment: { label: 'Rimborso prestito al proprietario', direction: 'out', owner: true },
    client_income: { label: 'Entrata cliente', direction: 'in', owner: false },
    expense: { label: 'Spesa', direction: 'out', owner: false },
    wise_fee: { label: 'Commissione Wise', direction: 'out', owner: false },
    own_conversion: { label: 'Conversione tra i miei conti Wise', direction: null, owner: false },
};
const CLASS_KEYS = Object.keys(CLASSES);
const OWNER_CLASSES = CLASS_KEYS.filter(k => CLASSES[k].owner);
// Questi tipi di movimento non sono mai operazioni col proprietario.
const NEVER_OWNER_KINDS = ['conversione', 'commissione'];
const MAX_LIST = 1000;

// ===== Funzioni pure =====

const round2 = n => Math.round(n * 100) / 100;

function normName(value) {
    return String(value == null ? '' : value).normalize('NFD').replace(/[̀-ͯ]/g, '')
        .toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
}

function isIsoDay(v) { return typeof v === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(v); }

function addDays(day, n) {
    const d = new Date(day + 'T00:00:00Z');
    d.setUTCDate(d.getUTCDate() + n);
    return d.toISOString().slice(0, 10);
}

// Fine dell'anno fiscale `year` (l'anno in cui finisce) per una fine MM-DD. Il 29/02 negli anni non bisestili diventa 28/02.
function fiscalYearEnd(fye, year) {
    const m = /^(\d{2})-(\d{2})$/.exec(String(fye || '12-31'));
    let mm = m ? m[1] : '12', dd = m ? m[2] : '31';
    if (mm === '02' && dd === '29' && !(year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0))) dd = '28';
    return `${year}-${mm}-${dd}`;
}

// { start, end } (giorni inclusi) dell'anno fiscale che finisce nell'anno `year`.
function fiscalYearRange(fye, year) {
    const end = fiscalYearEnd(fye, year);
    return { year, start: addDays(fiscalYearEnd(fye, year - 1), 1), end };
}

// L'anno fiscale (l'anno in cui finisce) a cui appartiene un giorno.
function fiscalYearOf(day, fye) {
    const y = Number(day.slice(0, 4));
    return day <= fiscalYearEnd(fye, y) ? y : y + 1;
}

// L'anno fiscale in corso oggi.
function currentFiscalYear(fye, now = new Date()) {
    return fiscalYearOf(now.toISOString().slice(0, 10), fye);
}

// Gli importi in moneta base di un movimento: il cambio vero di Wise se la riga è una conversione tra la
// moneta del conto e quella base, anche se il conto è già in moneta base (il tasso è calcolato dalle due cifre,
// così non dipende dal verso in cui Wise lo scrive),
// altrimenti BCE via rateFn. Ritorna { base_amount, fx_rate, fx_rate_date, fx_source }.
async function baseFor(line, base, rateFn, now = new Date()) {
    const day = String(line.date || '').slice(0, 10);
    const ex = line.exchange;
    if (ex) {
        const baseSide = [ex.from, ex.to].find(s => s.currency === base);
        const otherSide = [ex.from, ex.to].find(s => s.currency !== base);
        if (baseSide && otherSide && otherSide.value > 0 && baseSide.value > 0 && (line.currency === base || line.currency === otherSide.currency)) {
            return {
                // sul lato della moneta base la cifra è già quella; sull'altro lato è quella che Wise ha dato in cambio
                base_amount: line.currency === base ? round2(line.amount) : round2(baseSide.value),
                fx_rate: Math.round((baseSide.value / otherSide.value) * 1e8) / 1e8,
                fx_rate_date: isIsoDay(day) ? day : null,
                fx_source: 'wise',
            };
        }
    }
    if (line.currency === base) return { base_amount: round2(line.amount), fx_rate: null, fx_rate_date: null, fx_source: null };
    const c = await currency.convertToBase(line.amount, line.currency, day, base, rateFn, now);
    return { base_amount: c.amount, fx_rate: c.fx_rate, fx_rate_date: c.fx_rate_date, fx_source: c.fx_source };
}

// La classificazione che vale per un movimento: quella scelta a mano, altrimenti «Proprietario» sul nome
// (entrata = conferimento, uscita = distribuzione; mai su conversioni e commissioni), altrimenti nessuna.
function effectiveClass(m, ownerNames) {
    if (m.class) return { key: m.class, source: 'manual' };
    if (!NEVER_OWNER_KINDS.includes(m.kind) && ownerNames.has(normName(m.counterparty))) {
        return { key: m.direction === 'in' ? 'owner_contribution' : 'owner_distribution', source: 'owner_name' };
    }
    return { key: null, source: null };
}

// Controlla una classificazione scelta a mano. Ritorna null se va bene, altrimenti il motivo (in italiano).
function classifyProblem(m, key) {
    if (key == null) return null;
    const c = CLASSES[key];
    if (!c) return 'Tipo di movimento sconosciuto.';
    if (c.direction && c.direction !== m.direction) {
        return c.direction === 'in' ? 'Questo tipo vale solo per le entrate.' : 'Questo tipo vale solo per le uscite.';
    }
    if (c.owner && NEVER_OWNER_KINDS.includes(m.kind)) {
        return 'Le conversioni e le commissioni non sono operazioni con il proprietario.';
    }
    return null;
}

// Il registro per le parti IV e V del Form 5472: righe e totali per tipo, in moneta base.
// `rows` = movimenti già con `effective` (come da publicRow); `loan` = riga di owner_loan_balances o null.
function buildRegister(rows, loan, base, range) {
    const pick = key => rows.filter(r => r.effective && r.effective.key === key).map(r => ({
        id: r.id, date: r.day, amount_base: r.base_amount, original_amount: r.amount, original_currency: r.currency,
        fx_rate: r.fx_rate, fx_rate_date: r.fx_rate_date, fx_source: r.fx_source,
        counterparty: r.counterparty, reference: r.reference, classified_by: r.effective.source,
    }));
    const sum = list => round2(list.reduce((s, r) => s + (r.amount_base || 0), 0));
    const contributions = pick('owner_contribution');
    const distributions = pick('owner_distribution');
    const loansReceived = pick('loan_from_owner');
    const loansRepaid = pick('loan_repayment');
    const opening = loan && loan.opening_balance != null ? Number(loan.opening_balance) : null;
    const closing = loan && loan.closing_balance != null ? Number(loan.closing_balance) : null;
    const interest = loan && loan.interest != null ? Number(loan.interest) : null;
    const received = sum(loansReceived), repaid = sum(loansRepaid);
    const expected = opening == null ? null : round2(opening + received - repaid);
    return {
        base_currency: base, fiscal_year: range.year, from: range.start, to: range.end,
        contributions, distributions, loans_received: loansReceived, loans_repaid: loansRepaid,
        totals: {
            contributions: sum(contributions), distributions: sum(distributions),
            loans_received: received, loans_repaid: repaid,
            loan_opening_balance: opening, loan_closing_balance: closing, loan_interest: interest,
        },
        // Controllo: saldo iniziale + presi - dati dovrebbe essere il saldo finale (gli interessi si dichiarano a parte).
        loan_check: { expected_closing: expected, difference: expected == null || closing == null ? null : round2(closing - expected) },
    };
}

function cleanMoney(v) {
    if (v === '' || v == null) return { value: null };
    const n = typeof v === 'number' ? v : parseFloat(String(v).replace(',', '.'));
    return Number.isFinite(n) && Math.abs(n) < 1e12 ? { value: round2(n) } : { error: 'Importo non valido.' };
}

// ===== Database =====

async function ensureTables(db) {
    await db.query(`
        CREATE TABLE IF NOT EXISTS wise_movements (
            id SERIAL PRIMARY KEY,
            company_id INTEGER NOT NULL,
            wise_id VARCHAR(120) NOT NULL,
            balance_id BIGINT,
            occurred_at TIMESTAMPTZ NOT NULL,
            day DATE NOT NULL,
            direction VARCHAR(3) NOT NULL,
            amount NUMERIC(16, 2) NOT NULL,
            currency VARCHAR(3) NOT NULL,
            fee NUMERIC(16, 2) NOT NULL DEFAULT 0,
            kind VARCHAR(20) NOT NULL,
            counterparty VARCHAR(255),
            reference VARCHAR(255),
            running_balance NUMERIC(16, 2),
            base_currency VARCHAR(3) NOT NULL,
            base_amount NUMERIC(16, 2) NOT NULL,
            fx_rate NUMERIC(18, 8),
            fx_rate_date DATE,
            fx_source VARCHAR(40),
            created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
        )`);
    await db.query(`CREATE UNIQUE INDEX IF NOT EXISTS idx_wise_movements_key ON wise_movements(company_id, wise_id)`);
    await db.query(`CREATE INDEX IF NOT EXISTS idx_wise_movements_day ON wise_movements(company_id, day DESC, id DESC)`);
    await db.query(`
        CREATE OR REPLACE FUNCTION numbers_wise_movements_immutable() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'wise_movements è di sola scrittura: i movimenti letti da Wise non si modificano né si cancellano';
        END;
        $$ LANGUAGE plpgsql`);
    await db.query(`DROP TRIGGER IF EXISTS wise_movements_read_only ON wise_movements`);
    await db.query(`CREATE TRIGGER wise_movements_read_only BEFORE UPDATE OR DELETE ON wise_movements
        FOR EACH ROW EXECUTE PROCEDURE numbers_wise_movements_immutable()`);
    await db.query(`DROP TRIGGER IF EXISTS wise_movements_no_truncate ON wise_movements`);
    await db.query(`CREATE TRIGGER wise_movements_no_truncate BEFORE TRUNCATE ON wise_movements
        FOR EACH STATEMENT EXECUTE PROCEDURE numbers_wise_movements_immutable()`);
    await db.query(`
        CREATE TABLE IF NOT EXISTS wise_movement_class (
            movement_id INTEGER PRIMARY KEY REFERENCES wise_movements(id),
            company_id INTEGER NOT NULL,
            class VARCHAR(30) NOT NULL,
            updated_by INTEGER,
            updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
        )`);
    await db.query(`
        CREATE TABLE IF NOT EXISTS wise_owner_names (
            id SERIAL PRIMARY KEY,
            company_id INTEGER NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
            name_key VARCHAR(255) NOT NULL,
            name VARCHAR(255) NOT NULL,
            created_by INTEGER,
            created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
            UNIQUE (company_id, name_key)
        )`);
    await db.query(`
        CREATE TABLE IF NOT EXISTS owner_loan_balances (
            id SERIAL PRIMARY KEY,
            company_id INTEGER NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
            fiscal_year INTEGER NOT NULL,
            opening_balance NUMERIC(16, 2),
            closing_balance NUMERIC(16, 2),
            interest NUMERIC(16, 2),
            updated_by INTEGER,
            updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
            UNIQUE (company_id, fiscal_year)
        )`);
}

const dayStr = v => (v instanceof Date
    ? `${v.getFullYear()}-${String(v.getMonth() + 1).padStart(2, '0')}-${String(v.getDate()).padStart(2, '0')}`
    : String(v || '').slice(0, 10));

// Riga per la pagina: numeri veri, giorni come testo, classificazione che vale.
function publicRow(r, ownerNames) {
    const m = {
        id: r.id, day: dayStr(r.day), occurred_at: r.occurred_at instanceof Date ? r.occurred_at.toISOString() : r.occurred_at,
        direction: r.direction, amount: Number(r.amount), currency: r.currency, fee: Number(r.fee), kind: r.kind,
        counterparty: r.counterparty || '', reference: r.reference || '',
        running_balance: r.running_balance == null ? null : Number(r.running_balance),
        base_currency: r.base_currency, base_amount: r.base_amount == null ? null : Number(r.base_amount),
        fx_rate: r.fx_rate == null ? null : Number(r.fx_rate), fx_rate_date: r.fx_rate_date ? dayStr(r.fx_rate_date) : null,
        fx_source: r.fx_source || null, class: r.class || null,
    };
    m.effective = effectiveClass(m, ownerNames);
    return m;
}

async function ownerNameSet(db, companyId) {
    const r = await db.query('SELECT id, name, name_key FROM wise_owner_names WHERE company_id = $1 ORDER BY name', [companyId]);
    return { rows: r.rows, set: new Set(r.rows.map(x => x.name_key)) };
}

const SELECT_MOVEMENT = `SELECT m.*, c.class FROM wise_movements m
    LEFT JOIN wise_movement_class c ON c.movement_id = m.id AND c.company_id = m.company_id`;

// I movimenti dell'azienda, i più recenti per primi. `range` ({start,end}) filtra per anno fiscale;
// `unclassified` tiene solo quelli senza tipo. Il filtro «non classificati» si applica dopo i nomi «Proprietario».
async function listMovements(db, companyId, { range, unclassified, limit = MAX_LIST, offset = 0 } = {}) {
    const names = await ownerNameSet(db, companyId);
    const args = [companyId];
    let where = 'm.company_id = $1';
    if (range) { args.push(range.start, range.end); where += ` AND m.day >= $${args.length - 1} AND m.day <= $${args.length}`; }
    const r = await db.query(`${SELECT_MOVEMENT} WHERE ${where} ORDER BY m.day DESC, m.id DESC`, args);
    let rows = r.rows.map(x => publicRow(x, names.set));
    if (unclassified) rows = rows.filter(x => !x.effective.key);
    const total = rows.length;
    const lim = Math.min(Math.max(parseInt(limit, 10) || MAX_LIST, 1), MAX_LIST);
    const off = Math.max(parseInt(offset, 10) || 0, 0);
    return { total, items: rows.slice(off, off + lim) };
}

async function getMovement(db, companyId, id, lock = false) {
    const r = await db.query(`${SELECT_MOVEMENT} WHERE m.company_id = $1 AND m.id = $2${lock ? ' FOR UPDATE OF m' : ''}`, [companyId, id]);
    return r.rows[0] || null;
}

// Gli anni fiscali in cui c'è almeno un movimento (più l'anno in corso), dal più recente.
async function fiscalYears(db, companyId, fye, now = new Date()) {
    const r = await db.query('SELECT DISTINCT day FROM wise_movements WHERE company_id = $1', [companyId]);
    const years = new Set(r.rows.map(x => fiscalYearOf(dayStr(x.day), fye)));
    years.add(currentFiscalYear(fye, now));
    return [...years].sort((a, b) => b - a);
}

async function registerFor(db, companyId, base, fye, year) {
    const range = fiscalYearRange(fye, year);
    const { items } = await listMovements(db, companyId, { range });
    const loan = (await db.query('SELECT * FROM owner_loan_balances WHERE company_id = $1 AND fiscal_year = $2', [companyId, year])).rows[0] || null;
    return buildRegister(items, loan, base, range);
}

async function lastMovementInfo(db, companyId) {
    const r = await db.query('SELECT COUNT(*)::int AS n, MAX(created_at) AS last FROM wise_movements WHERE company_id = $1', [companyId]);
    return { count: r.rows[0].n, last_imported_at: r.rows[0].last };
}

// Legge i movimenti di ogni saldo e registra quelli che non conosce. Idempotente: la chiave è (azienda, id Wise).
// Un movimento di cui non si riesce ad avere il cambio non si registra ora (si registra alla lettura dopo): il registro
// non si corregge, quindi non entra con una cifra mancante.
// Ritorna { added, skipped, error }; se Wise rifiuta la lettura, error dice perché in italiano e non si rompe niente.
async function sync(db, client, companyId, base, rateFn, now = new Date()) {
    const out = { added: 0, skipped: 0, error: null };
    try {
        const known = new Set((await db.query('SELECT wise_id FROM wise_movements WHERE company_id = $1', [companyId])).rows.map(r => r.wise_id));
        for (const balance of await client.balances()) {
            const lines = await client.movements(balance.id, balance.currency, now.toISOString());
            for (const line of lines) {
                if (known.has(line.wiseId)) continue;
                let fx;
                try { fx = await baseFor(line, base, rateFn, now); } catch (e) { out.skipped++; continue; }
                const ins = await db.query(
                    `INSERT INTO wise_movements (company_id, wise_id, balance_id, occurred_at, day, direction, amount, currency, fee, kind,
                                                 counterparty, reference, running_balance, base_currency, base_amount, fx_rate, fx_rate_date, fx_source)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)
                     ON CONFLICT (company_id, wise_id) DO NOTHING`,
                    [companyId, line.wiseId, line.balanceId, line.date, String(line.date).slice(0, 10), line.direction, line.amount, line.currency, line.fee, line.kind,
                     line.counterparty, line.reference, line.runningBalance, base, fx.base_amount, fx.fx_rate, fx.fx_rate_date, fx.fx_source]
                );
                known.add(line.wiseId);
                if (ins.rowCount > 0) out.added++;
            }
        }
    } catch (e) {
        out.error = e && e.name === 'WiseError' && e.message ? e.message : 'Non riesco a leggere i movimenti di Wise. Riprova tra poco.';
    }
    return out;
}

module.exports = {
    CLASSES, CLASS_KEYS, OWNER_CLASSES, NEVER_OWNER_KINDS, MAX_LIST,
    normName, fiscalYearEnd, fiscalYearRange, fiscalYearOf, currentFiscalYear, baseFor, effectiveClass, classifyProblem,
    buildRegister, cleanMoney,
    ensureTables, publicRow, ownerNameSet, listMovements, getMovement, fiscalYears, registerFor, lastMovementInfo, sync,
};
