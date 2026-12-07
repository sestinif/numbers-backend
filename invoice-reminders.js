// Numbers — promemoria «fatture da fare» (7/12/2026).
//
// Il suggerimento del mese (chi fatturare, quanto si prevede di fatturare) si calcola nella pagina, dalle
// fatture dell'azienda aperta (frontend: invoice-reminders.js). Qui sta solo l'unica cosa da ricordare:
// i clienti tolti dal suggerimento.
//   month = 'YYYY-MM' → tolto solo per quel mese (quel mese non si fattura)
//   month = NULL      → tolto finché non lo si rimette (ha smesso, o non paga ogni mese)
// Ogni riga è di una sola azienda e di un cliente di quell'azienda. Con la conformità accesa,
// mettere e togliere finisce nello storico (audit.js); con la conformità spenta no, come per il resto.

const audit = require('./audit');

const MONTH_RE = /^\d{4}-(0[1-9]|1[0-2])$/;

async function ensureTable(db) {
    await db.query(`
        CREATE TABLE IF NOT EXISTS invoice_reminder_skips (
            id SERIAL PRIMARY KEY,
            company_id INTEGER NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
            customer_id INTEGER NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
            month CHAR(7),
            created_by INTEGER,
            created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
        )`);
    await db.query(`CREATE UNIQUE INDEX IF NOT EXISTS idx_reminder_skip_once
        ON invoice_reminder_skips(company_id, customer_id, (COALESCE(month, '*')))`);
}

// Corpo della richiesta → { customer_id, month } oppure { error }.
function parseSkip(body) {
    const customerId = Number(body && body.customer_id);
    if (!Number.isInteger(customerId) || customerId <= 0) return { error: 'Quale cliente togliere?' };
    const month = body.month == null || body.month === '' ? null : String(body.month);
    if (month !== null && !MONTH_RE.test(month)) return { error: 'Mese non valido.' };
    return { customer_id: customerId, month };
}

// Le righe che contano ancora: quelle «sempre» e quelle di questo mese o dopo. `thisMonth` = 'YYYY-MM'.
async function list(db, companyId, thisMonth) {
    const r = await db.query(
        `SELECT id, company_id, customer_id, month, created_at FROM invoice_reminder_skips
         WHERE company_id = $1 AND (month IS NULL OR month >= $2) ORDER BY id`,
        [companyId, thisMonth]
    );
    return r.rows;
}

// Toglie un cliente dal suggerimento. Già tolto allo stesso modo: restituisce la riga che c'è, senza doppioni
// e senza una seconda riga nello storico. Ritorna null se il cliente non è di questa azienda.
async function add(db, { companyId, userId, customerId, month }) {
    const c = await db.query('SELECT id FROM customers WHERE id = $1 AND company_id = $2', [customerId, companyId]);
    if (!c.rows.length) return null;
    const ins = await db.query(
        `INSERT INTO invoice_reminder_skips (company_id, customer_id, month, created_by)
         VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING
         RETURNING id, company_id, customer_id, month, created_at`,
        [companyId, customerId, month, userId || null]
    );
    if (!ins.rows.length) {
        const old = await db.query(
            `SELECT id, company_id, customer_id, month, created_at FROM invoice_reminder_skips
             WHERE company_id = $1 AND customer_id = $2 AND COALESCE(month, '*') = COALESCE($3, '*')`,
            [companyId, customerId, month]
        );
        return old.rows[0] || null;
    }
    const row = ins.rows[0];
    await audit.record(db, { companyId, userId, entity: 'reminder_skip', entityId: row.id, action: 'create', after: row });
    return row;
}

// Rimette il cliente nel suggerimento. Ritorna la riga tolta, o null se non è di questa azienda.
async function remove(db, { companyId, userId, id }) {
    const r = await db.query(
        `DELETE FROM invoice_reminder_skips WHERE id = $1 AND company_id = $2
         RETURNING id, company_id, customer_id, month, created_at`,
        [id, companyId]
    );
    const row = r.rows[0];
    if (!row) return null;
    await audit.record(db, { companyId, userId, entity: 'reminder_skip', entityId: row.id, action: 'delete', before: row });
    return row;
}

module.exports = { MONTH_RE, ensureTable, parseSkip, list, add, remove };
