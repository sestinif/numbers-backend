// Numbers — cancellazione "morbida" o fisica, a seconda dell'azienda.
//
// Le aziende con la conformità accesa (Oakstone e le nuove) non perdono mai una riga: resta nel database
// con deleted_at e lo storico (audit_log) ricorda com'era. Scaling Catalyst (conformità spenta) si cancella
// fisicamente, come ha sempre fatto, e non scrive nessun storico.

const audit = require('./audit');

// Tabelle ammesse: sempre costanti nostre, mai input dell'utente.
const TABLES = ['expenses', 'invoices', 'expense_notes', 'expense_note_receipts'];

// Cancella le righe che rispondono a `where` (con i `params`). Ritorna le righe cancellate.
// `opts.companyId` serve dove la tabella non ha company_id (le ricevute); `opts.afterExtra` si aggiunge al "dopo" del log.
async function remove(db, userId, table, entity, where, params, opts = {}) {
    if (!TABLES.includes(table)) throw new Error('soft-delete: tabella non ammessa ' + table);
    const found = await db.query(`SELECT * FROM ${table} WHERE ${where} AND deleted_at IS NULL FOR UPDATE`, params);
    const done = [];
    for (const row of found.rows) {
        const companyId = opts.companyId || row.company_id;
        if (!(await audit.complianceOn(db, companyId))) {
            await db.query(`DELETE FROM ${table} WHERE id = $1`, [row.id]);
            done.push(row);
            continue;
        }
        const upd = await db.query(
            `UPDATE ${table} SET deleted_at = CURRENT_TIMESTAMP, deleted_by = $2 WHERE id = $1 RETURNING *`,
            [row.id, userId]
        );
        await audit.record(db, {
            companyId, userId, entity, entityId: row.id, action: 'delete',
            before: row, after: Object.assign({}, upd.rows[0], opts.afterExtra || {})
        });
        done.push(upd.rows[0]);
    }
    return done;
}

module.exports = { TABLES, remove };
