// Spese ricorrenti fisse (abbonamenti/tool business): regole che si "materializzano"
// in voci di spesa vere, una per mese, finché la regola è attiva.
//
// Principio (concordato con Federico):
// - Ogni mese nasce una RIGA VERA in expenses, non un numero calcolato al volo.
// - Interrompere = mettere una fine (end_period). Da lì non nasce più nulla, ma le righe
//   dei mesi passati RESTANO (lo stop spegne il futuro, non tocca il passato).
// - Cambiare l'importo vale solo per i mesi NUOVI: i mesi già materializzati tengono il loro
//   importo (ON CONFLICT DO NOTHING non sovrascrive). Lo storico non si falsa mai.
//
// Le righe generate sono taggate auto_source = 'rule:<id>' + auto_period = 'YYYY-MM',
// quindi riusano l'indice unico esistente (company_id, auto_source, auto_period):
// una riga per regola per mese, zero doppioni.
//
// Conto e tipo (09/10/2026):
// - Ogni regola dice su che conto viene addebitata (account) e se è un costo fisso o variabile.
// - Una regola VARIABILE (es. Render, che non espone la fattura via API) genera la voce del mese
//   con l'importo della regola, che è una STIMA PRUDENTE scelta da Federico (per Render 30 €:
//   «almeno siamo sicuri che è sovrastimata»), e amount_confirmed = FALSE: resta «da confermare»
//   finché lui non la salva con la cifra della fattura. Confermare un mese NON cambia la stima
//   della regola: i mesi dopo nascono ancora dalla stima.

const { toBaseAmount, normalizeCurrency } = require('./currency');
const audit = require('./audit');

const MAX_MONTHS = 600; // paracadute anti-loop (50 anni)

function ym(year, month /* 1-12 */) {
    return `${year}-${String(month).padStart(2, '0')}`;
}

function currentPeriod(now = new Date()) {
    return ym(now.getUTCFullYear(), now.getUTCMonth() + 1);
}

function parsePeriod(p) {
    const [y, m] = p.split('-').map(Number);
    return { y, m };
}

// true se a <= b (confronto 'YYYY-MM' lessicografico, sicuro perché zero-padded)
function lte(a, b) { return a <= b; }

function clampDay(year, month /* 1-12 */, day) {
    const last = new Date(Date.UTC(year, month, 0)).getUTCDate();
    return Math.min(Math.max(day || 1, 1), last);
}

// 'fixed' | 'variable'. Qualsiasi altro valore ricade sul fallback.
function normalizeCostType(value, fallback = 'fixed') {
    const v = String(value == null ? '' : value).trim().toLowerCase();
    return v === 'fixed' || v === 'variable' ? v : fallback;
}

// Nome del conto: senza spazi ai lati, al massimo 120 caratteri, null se vuoto.
function cleanAccount(value) {
    const v = String(value == null ? '' : value).trim().slice(0, 120);
    return v || null;
}

// Il link dove controllare la fattura o il consumo (dashboard del fornitore). Solo https, niente spazi.
function cleanLink(value) {
    const v = String(value == null ? '' : value).trim();
    if (!v || v.length > 500 || /\s/.test(v)) return null;
    return /^https:\/\/[^/]+\.[^/]+/i.test(v) ? v : null;
}

// Cambio di conto in blocco: da quale conto (uno, «tutti», o «nessuno» = senza conto) a quale.
// Ritorna { error } o { from: { mode: 'all' | 'none' | 'name', name }, to }.
function planAccountMove(body) {
    const to = cleanAccount(body && body.to);
    if (!to) return { error: 'Scrivi su quale conto spostare.' };
    if (body && body.all === true) return { from: { mode: 'all', name: null }, to };
    const name = cleanAccount(body && body.from);
    if (!name) return { from: { mode: 'none', name: null }, to };
    if (name.toLowerCase() === to.toLowerCase()) return { error: 'Il conto di partenza e quello di arrivo sono lo stesso.' };
    return { from: { mode: 'name', name }, to };
}

// Dove si applica il cambio: condizione SQL (sulla colonna account) e parametri extra.
function accountMoveWhere(from, firstParam) {
    if (from.mode === 'all') return { sql: 'TRUE', params: [] };
    if (from.mode === 'none') return { sql: `(account IS NULL OR TRIM(account) = '')`, params: [] };
    return { sql: `LOWER(TRIM(account)) = LOWER($${firstParam})`, params: [from.name] };
}

function isoDate(year, month, day) {
    return `${ym(year, month)}-${String(clampDay(year, month, day)).padStart(2, '0')}`;
}

// Materializza le voci mancanti per tutte le regole attive dell'azienda.
// Idempotente: chiamabile a ogni apertura delle spese, crea solo ciò che manca.
// Una regola in dollari genera la voce in euro al cambio BCE del giorno (toEurRate di ai-costs);
// se il cambio non arriva, quel mese salta e si riprova alla prossima apertura.
async function materialize(pool, companyId, now = new Date(), toEurRate = null) {
    const cur = currentPeriod(now);
    // Moneta base dell'azienda: le voci nascono lì (Scaling in EUR, Oakstone in USD).
    const baseRow = await pool.query(`SELECT base_currency FROM companies WHERE id = $1`, [companyId]);
    const base = normalizeCurrency(baseRow.rows && baseRow.rows[0] && baseRow.rows[0].base_currency);
    const { rows: rules } = await pool.query(
        `SELECT * FROM recurring_rules WHERE company_id = $1 AND active = TRUE`,
        [companyId]
    );

    let created = 0;
    for (const rule of rules) {
        const start = rule.start_period;
        if (start > cur) continue; // parte nel futuro: ancora niente
        const stop = rule.end_period && rule.end_period < cur ? rule.end_period : cur; // fin dove arrivare
        const startM = parsePeriod(start);

        let { y, m } = startM;
        let guard = 0;
        while (lte(ym(y, m), stop) && guard++ < MAX_MONTHS) {
            const due = rule.frequency === 'yearly' ? (m === startM.m) : true;
            if (due) {
                const period = ym(y, m);
                const date = isoDate(y, m, rule.day_of_month);
                const notes = `Voce ricorrente "${rule.name}". Generata in automatico ogni mese. ` +
                    `Se interrompi la regola i mesi già segnati restano; se cambi l'importo vale solo per i mesi nuovi.`;
                const costType = normalizeCostType(rule.cost_type);
                const cur = normalizeCurrency(rule.currency, base);
                let money = { amount: rule.amount, original: null, currency: base, fx_rate: null, fx_rate_date: null, fx_source: null };
                if (cur !== base) {
                    if (!toEurRate) { m++; if (m > 12) { m = 1; y++; } continue; }
                    try { money = await toBaseAmount(rule.amount, cur, date, base, toEurRate, now); }
                    catch (e) { m++; if (m > 12) { m = 1; y++; } continue; }
                }
                const r = await pool.query(
                    `INSERT INTO expenses (company_id, description, amount, category, date, notes, auto_source, auto_period,
                                           account, cost_type, amount_confirmed, currency, amount_original,
                                           fx_rate, fx_rate_date, fx_source)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
                     ON CONFLICT (company_id, auto_source, auto_period) WHERE auto_source IS NOT NULL AND deleted_at IS NULL
                     DO NOTHING
                     RETURNING *`,
                    [companyId, rule.name, money.amount, rule.category || null, date, notes, `rule:${rule.id}`, period,
                     cleanAccount(rule.account), costType, costType !== 'variable', money.currency, money.original,
                     money.fx_rate, money.fx_rate_date, money.fx_source]
                );
                if (r.rows && r.rows[0]) {
                    try {
                        await audit.record(pool, { companyId, actor: 'system:recurring', entity: 'expense', entityId: r.rows[0].id, action: 'create', after: r.rows[0] });
                    } catch (e) { console.error('Audit voce ricorrente:', e.message); }
                }
                created += r.rowCount;
            }
            m++; if (m > 12) { m = 1; y++; }
        }
    }
    return created;
}

// Da chiamare dopo aver salvato una spesa. Se è la voce di una regola variabile la segna
// confermata: da lì in poi la cifra di quel mese è quella della fattura. La regola non cambia.
// Le altre voci (fisse, manuali, lette dalle API) non vengono toccate.
async function afterExpenseSaved(pool, expense) {
    const fromRule = /^rule:\d+$/.test(expense.auto_source || '');
    if (!fromRule || normalizeCostType(expense.cost_type) !== 'variable') return { confirmed: false };
    await pool.query(`UPDATE expenses SET amount_confirmed = TRUE WHERE id = $1`, [expense.id]);
    return { confirmed: true };
}

module.exports = { materialize, afterExpenseSaved, normalizeCostType, cleanAccount, cleanLink, planAccountMove, accountMoveWhere, currentPeriod, ym, clampDay };
