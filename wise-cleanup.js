// Numbers — pulizia una tantum (3/12/2026).
// Col vecchio codice, un accesso Wise con più profili business faceva leggere il primo della lista: nel registro di
// Oakstone Thirteen (azienda 14) sono finiti i movimenti di Scaling Catalyst. Qui si tolgono, dopo averli copiati
// tutti in `wise_discarded_rows`. Gira una volta sola; quelli veri rientrano alla lettura successiva.

const audit = require('./audit');

const FIX_KEY = 'oakstone-wise-profilo-2026-12-03';
const COMPANY_ID = 14;
const COMPANY_NAME = /^oakstone/i;

// Ritorna { applied, movements, classes, withdrawals } oppure { applied: false, reason }.
async function run(pool) {
    await pool.query(`
        CREATE TABLE IF NOT EXISTS data_fixes (
            key VARCHAR(80) PRIMARY KEY,
            applied_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
            details JSONB
        )`);
    await pool.query(`
        CREATE TABLE IF NOT EXISTS wise_discarded_rows (
            id SERIAL PRIMARY KEY,
            fix_key VARCHAR(80) NOT NULL,
            company_id INTEGER NOT NULL,
            source_table VARCHAR(40) NOT NULL,
            data JSONB NOT NULL,
            discarded_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
        )`);

    const db = await pool.connect();
    try {
        await db.query('BEGIN');
        const skip = async reason => { await db.query('ROLLBACK'); return { applied: false, reason }; };
        const mine = await db.query('INSERT INTO data_fixes (key) VALUES ($1) ON CONFLICT (key) DO NOTHING RETURNING key', [FIX_KEY]);
        if (!mine.rows.length) return await skip('già fatta');
        const company = (await db.query('SELECT name FROM companies WHERE id = $1', [COMPANY_ID])).rows[0];
        if (!company || !COMPANY_NAME.test(String(company.name).trim())) return await skip('l\'azienda 14 non è Oakstone');

        await db.query('LOCK TABLE wise_movements IN ACCESS EXCLUSIVE MODE');
        const archive = (table, where) => db.query(
            `INSERT INTO wise_discarded_rows (fix_key, company_id, source_table, data)
             SELECT $1, $2, '${table}', to_jsonb(t) FROM ${table} t WHERE ${where}`, [FIX_KEY, COMPANY_ID]);
        const mineClasses = `t.movement_id IN (SELECT id FROM wise_movements WHERE company_id = $2)`;
        // Dai prelievi solo ciò che è stato letto dall'estratto: i bonifici fatti da Numbers restano.
        const mineOutgoing = `t.company_id = $2 AND t.source = 'statement'`;
        await archive('wise_movements', 't.company_id = $2');
        await archive('wise_movement_class', mineClasses);
        await archive('wise_outgoing', mineOutgoing);

        const classes = await db.query('DELETE FROM wise_movement_class WHERE movement_id IN (SELECT id FROM wise_movements WHERE company_id = $1)', [COMPANY_ID]);
        // La protezione si toglie e si rimette dentro la stessa transazione: se qualcosa va storto non cambia niente.
        await db.query('ALTER TABLE wise_movements DISABLE TRIGGER wise_movements_read_only');
        const movements = await db.query('DELETE FROM wise_movements WHERE company_id = $1', [COMPANY_ID]);
        await db.query('ALTER TABLE wise_movements ENABLE TRIGGER wise_movements_read_only');
        const withdrawals = await db.query(`DELETE FROM wise_outgoing WHERE company_id = $1 AND source = 'statement'`, [COMPANY_ID]);

        const done = { movements: movements.rowCount, classes: classes.rowCount, withdrawals: withdrawals.rowCount };
        await db.query('UPDATE data_fixes SET details = $2 WHERE key = $1', [FIX_KEY, JSON.stringify(done)]);
        if (done.movements > 0 || done.withdrawals > 0) {
            await audit.record(db, {
                companyId: COMPANY_ID, actor: 'system:pulizia-wise', entity: 'wise_movement', action: 'delete',
                before: { removed: done.movements, withdrawals_removed: done.withdrawals, reason: 'letti dal profilo Wise di un\'altra società' },
            });
        }
        await db.query('COMMIT');
        return { applied: true, ...done };
    } catch (e) {
        await db.query('ROLLBACK').catch(() => {});
        throw e;
    } finally {
        db.release();
    }
}

module.exports = { run, FIX_KEY, COMPANY_ID };
