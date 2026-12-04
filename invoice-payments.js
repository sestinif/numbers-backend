// Numbers — fatture pagate (4/12/2026).
//
// Ogni fattura ha una spunta «Pagata» con la data in cui il bonifico è stato visto. Una fattura nuova nasce
// non pagata; la spunta si cambia solo da qui (modificare la fattura non la tocca).
// `paid_date` può mancare su una fattura pagata: sono quelle saldate d'ufficio dall'allineamento storico,
// di cui il giorno del bonifico non si sa e non si inventa.

const audit = require('./audit');

const FIX_KEY = 'fatture-pagate-storico-2026-12-04';
const ACTOR = 'system:storico-pagamenti';
const CUTOFF = '2026-11-01';                      // da qui in poi nasce tutto «non pagato»
const FOLLOW_UP_MONTH = '2026-10';                // il mese in cui due clienti restano da incassare
const FOLLOW_UP = [
    { label: 'della Vittoria', needle: 'dellavittoria' },
    { label: 'Limitless', needle: 'limitless' },
];

async function ensureColumns(db) {
    await db.query(`ALTER TABLE invoices ADD COLUMN IF NOT EXISTS paid BOOLEAN NOT NULL DEFAULT FALSE`);
    await db.query(`ALTER TABLE invoices ADD COLUMN IF NOT EXISTS paid_date DATE`);
}

// Giorno YYYY-MM-DD di una colonna DATE (il driver la legge come mezzanotte locale).
function dayOf(value) {
    if (value instanceof Date) return `${value.getFullYear()}-${String(value.getMonth() + 1).padStart(2, '0')}-${String(value.getDate()).padStart(2, '0')}`;
    return value ? String(value).slice(0, 10) : null;
}

// La riga come va alla pagina: la data del pagamento è un giorno, non un istante.
function present(row) {
    return row ? Object.assign({}, row, { paid_date: dayOf(row.paid_date) }) : row;
}

function isRealDay(s) {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(s)) return false;
    const d = new Date(s + 'T00:00:00Z');
    return !isNaN(d.getTime()) && d.toISOString().slice(0, 10) === s;
}

// Corpo della richiesta → { paid, paid_date } oppure { error }. `today` è il giorno italiano di oggi.
function parseInput(body, today) {
    if (!body || typeof body.paid !== 'boolean') return { error: 'Dimmi se la fattura è pagata o no.' };
    if (!body.paid) return { paid: false, paid_date: null };
    const date = body.paid_date ? String(body.paid_date) : today;
    if (!isRealDay(date)) return { error: 'Data del pagamento non valida.' };
    if (date > today) return { error: 'La data del pagamento non può essere nel futuro.' };
    return { paid: true, paid_date: date };
}

// Da chiamare dentro una transazione. `dateGiven: false` = spunta senza data scritta: se la fattura è già
// pagata resta com'è. Ritorna la fattura, o null se non c'è.
async function setPaid(db, { id, userId, paid, paid_date, dateGiven = true }) {
    const found = await db.query('SELECT * FROM invoices WHERE id = $1 AND deleted_at IS NULL FOR UPDATE', [id]);
    const prev = found.rows[0];
    if (!prev) return null;
    const same = !!prev.paid === paid && (!paid || !dateGiven || dayOf(prev.paid_date) === paid_date);
    if (same) return present(prev);
    const r = await db.query(
        'UPDATE invoices SET paid = $1, paid_date = $2, updated_at = CURRENT_TIMESTAMP WHERE id = $3 RETURNING *',
        [paid, paid_date, id]
    );
    const row = present(r.rows[0]);
    await audit.record(db, { companyId: prev.company_id, userId, entity: 'invoice', entityId: prev.id, action: 'update', before: present(prev), after: row });
    return row;
}

// ============= ALLINEAMENTO STORICO (una volta sola) =============

// Il nome ridotto a sole lettere e cifre: «Della Vittoria S.r.l.», «DellaVittoria» e «DÈLLA  VITTORIA» sono lo stesso.
function squash(name) {
    return String(name || '').normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase().replace(/[^a-z0-9]/g, '');
}

function followUpOf(name) {
    const s = squash(name);
    return FOLLOW_UP.find(f => s.includes(f.needle)) || null;
}

function isFollowUpClient(name) {
    return followUpOf(name) !== null;
}

// Le fatture non ancora spuntate → quali si saldano d'ufficio e quali restano da incassare.
// Prima del 1/11/2026 sono saldate, tranne ottobre 2026 di della Vittoria e Limitless. Se uno dei due nomi
// a ottobre non si trova, non si indovina: tutto ottobre resta non pagato e si spunta a mano.
function planBackfill(invoices) {
    const october = invoices.filter(i => dayOf(i.date).slice(0, 7) === FOLLOW_UP_MONTH);
    const missing = FOLLOW_UP.filter(f => !october.some(i => followUpOf(i.customer_name) === f)).map(f => f.label);
    const paidIds = [];
    const unpaid = [];
    for (const i of invoices) {
        const day = dayOf(i.date);
        const keep = day >= CUTOFF || (day.slice(0, 7) === FOLLOW_UP_MONTH && (missing.length > 0 || isFollowUpClient(i.customer_name)));
        if (keep) unpaid.push(i); else paidIds.push(i.id);
    }
    return { paidIds, unpaid, missing };
}

function sums(list) {
    const by = new Map();
    for (const i of list) {
        const cur = String(i.currency || 'EUR').toUpperCase();
        by.set(cur, (by.get(cur) || 0) + Math.round(parseFloat(i.total || 0) * 100));
    }
    return Array.from(by, ([cur, cents]) => `${(cents / 100).toFixed(2)} ${cur}`).join(', ') || '0';
}

// Il resoconto per i log di avvio: ogni fattura lasciata non pagata e il totale per cliente.
function report(plan) {
    const lines = [`Storico pagamenti: ${plan.paidIds.length} fatture segnate pagate, ${plan.unpaid.length} lasciate non pagate.`];
    if (plan.missing.length) {
        lines.push(`ATTENZIONE: a ottobre 2026 non trovo il cliente ${plan.missing.join(' né ')}: ho lasciato non pagato TUTTO ottobre, da spuntare a mano.`);
    }
    const clients = new Map();
    for (const i of plan.unpaid) {
        const name = i.customer_name || 'Cliente eliminato';
        lines.push(`  non pagata: azienda ${i.company_id} · n. ${i.invoice_number} · ${dayOf(i.date)} · ${name} · ${sums([i])}`);
        const key = `${name} (azienda ${i.company_id})`;
        if (!clients.has(key)) clients.set(key, []);
        clients.get(key).push(i);
    }
    for (const [key, list] of clients) lines.push(`  Totale ${key}: ${sums(list)}`);
    const follow = plan.unpaid.filter(i => dayOf(i.date).slice(0, 7) === FOLLOW_UP_MONTH && isFollowUpClient(i.customer_name));
    lines.push(`  Totale ottobre di della Vittoria e Limitless: ${sums(follow)}`);
    return lines;
}

// Ritorna { applied, paid, unpaid, lines } oppure { applied: false, reason }. Gira una volta sola:
// il segno in data_fixes sta nella stessa transazione delle spunte, quindi o passa tutto o si riprova.
async function runBackfill(pool) {
    await pool.query(`
        CREATE TABLE IF NOT EXISTS data_fixes (
            key VARCHAR(80) PRIMARY KEY,
            applied_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
            details JSONB
        )`);
    const db = await pool.connect();
    try {
        await db.query('BEGIN');
        const mine = await db.query('INSERT INTO data_fixes (key) VALUES ($1) ON CONFLICT (key) DO NOTHING RETURNING key', [FIX_KEY]);
        if (!mine.rows.length) {
            await db.query('ROLLBACK');
            return { applied: false, reason: 'già fatto' };
        }
        const found = await db.query(
            `SELECT i.id, i.company_id, i.invoice_number, TO_CHAR(i.date, 'YYYY-MM-DD') AS date, i.total, i.currency, c.name AS customer_name
             FROM invoices i LEFT JOIN customers c ON i.customer_id = c.id
             WHERE i.deleted_at IS NULL AND i.paid = FALSE ORDER BY i.company_id, i.date, i.id
             FOR UPDATE OF i`
        );
        const plan = planBackfill(found.rows);
        const byId = new Map(found.rows.map(i => [i.id, i]));
        for (const id of plan.paidIds) {
            const r = await db.query('UPDATE invoices SET paid = TRUE, updated_at = CURRENT_TIMESTAMP WHERE id = $1 RETURNING *', [id]);
            const after = present(r.rows[0]);
            await audit.record(db, {
                companyId: byId.get(id).company_id, actor: ACTOR, entity: 'invoice', entityId: id, action: 'update',
                before: Object.assign({}, after, { paid: false }), after
            });
        }
        const lines = report(plan);
        await db.query('UPDATE data_fixes SET details = $2 WHERE key = $1',
            [FIX_KEY, JSON.stringify({ paid: plan.paidIds, unpaid: plan.unpaid.map(i => i.id), missing: plan.missing })]);
        await db.query('COMMIT');
        return { applied: true, paid: plan.paidIds.length, unpaid: plan.unpaid.length, lines };
    } catch (e) {
        await db.query('ROLLBACK').catch(() => {});
        throw e;
    } finally {
        db.release();
    }
}

module.exports = { FIX_KEY, ensureColumns, present, parseInput, setPaid, isFollowUpClient, planBackfill, report, runBackfill };
