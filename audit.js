// Numbers — storico delle modifiche (audit log).
//
// Per l'IRS (Form 5472) i registri devono essere completi e non manomettibili. Ogni creazione, modifica
// e cancellazione di spese, fatture, ricevute, ricorrenti, note spese e dati fiscali lascia una riga:
// chi (utente), cosa (entità + id), che azione, com'era prima e com'è dopo (JSONB), quando.
//
// La tabella è di SOLA SCRITTURA: un trigger nel database rifiuta UPDATE, DELETE e TRUNCATE.
// Non ha chiavi esterne (né verso aziende né verso utenti), così nemmeno cancellare un'azienda
// o un utente può toccare lo storico.

const ENTITIES = ['expense', 'invoice', 'receipt', 'recurring_rule', 'expense_note', 'tax_profile', 'company', 'account_move', 'wise_movement', 'wise_owner_name', 'owner_loan', 'reminder_skip'];
const ACTIONS = ['create', 'update', 'delete'];
const MAX_LIMIT = 500;

async function ensureTable(db) {
    await db.query(`
        CREATE TABLE IF NOT EXISTS audit_log (
            id BIGSERIAL PRIMARY KEY,
            company_id INTEGER NOT NULL,
            user_id INTEGER,
            actor VARCHAR(60) NOT NULL DEFAULT 'user',
            entity VARCHAR(40) NOT NULL,
            entity_id INTEGER,
            action VARCHAR(20) NOT NULL,
            before_data JSONB,
            after_data JSONB,
            created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
        )`);
    await db.query(`CREATE INDEX IF NOT EXISTS idx_audit_company ON audit_log(company_id, id DESC)`);
    await db.query(`CREATE INDEX IF NOT EXISTS idx_audit_entity ON audit_log(company_id, entity, entity_id)`);
    await db.query(`
        CREATE OR REPLACE FUNCTION numbers_audit_immutable() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'audit_log è di sola scrittura: lo storico non si modifica';
        END;
        $$ LANGUAGE plpgsql`);
    await db.query(`DROP TRIGGER IF EXISTS audit_log_read_only ON audit_log`);
    await db.query(`CREATE TRIGGER audit_log_read_only BEFORE UPDATE OR DELETE ON audit_log
        FOR EACH ROW EXECUTE PROCEDURE numbers_audit_immutable()`);
    await db.query(`DROP TRIGGER IF EXISTS audit_log_no_truncate ON audit_log`);
    await db.query(`CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log
        FOR EACH STATEMENT EXECUTE PROCEDURE numbers_audit_immutable()`);
}

// Una fattura già inviata (c'è in sent_emails) non si cancella davvero, nemmeno da SQL: vale per le aziende
// con la conformità accesa; Scaling Catalyst si cancella come sempre.
async function ensureSentInvoiceGuard(db) {
    await db.query(`
        CREATE OR REPLACE FUNCTION numbers_block_sent_invoice_delete() RETURNS trigger AS $$
        BEGIN
            IF COALESCE((SELECT compliance_enabled FROM companies WHERE id = OLD.company_id), FALSE)
               AND EXISTS (SELECT 1 FROM sent_emails WHERE invoice_id = OLD.id AND company_id = OLD.company_id) THEN
                RAISE EXCEPTION 'La fattura % è già stata inviata: non si può cancellare davvero', OLD.id;
            END IF;
            RETURN OLD;
        END;
        $$ LANGUAGE plpgsql`);
    await db.query(`DROP TRIGGER IF EXISTS invoices_keep_sent ON invoices`);
    await db.query(`CREATE TRIGGER invoices_keep_sent BEFORE DELETE ON invoices
        FOR EACH ROW EXECUTE PROCEDURE numbers_block_sent_invoice_delete()`);
}

// La conformità (storico, cancellazione morbida, dati fiscali, Activity) è per azienda: companies.compliance_enabled.
// È spenta solo per Scaling Catalyst; Oakstone e le aziende nuove l'hanno accesa. Un'azienda che non si trova conta come accesa.
async function complianceOn(db, companyId) {
    const r = await db.query('SELECT compliance_enabled FROM companies WHERE id = $1', [companyId]);
    return !r.rows[0] || r.rows[0].compliance_enabled !== false;
}

// Copia pulita di una riga per il log: niente file (BYTEA), date come testo, nessun riferimento condiviso.
function snapshot(row) {
    if (!row) return null;
    const out = {};
    for (const [key, value] of Object.entries(row)) {
        if (key.startsWith('_')) continue;
        if (Buffer.isBuffer(value)) continue;
        out[key] = value instanceof Date ? value.toISOString() : value;
    }
    return JSON.parse(JSON.stringify(out));
}

// `db` può essere il pool o un client dentro una transazione: dentro una transazione il log
// parte o fallisce insieme alla modifica che racconta.
async function record(db, { companyId, userId = null, actor = 'user', entity, entityId = null, action, before = null, after = null }) {
    if (!ENTITIES.includes(entity)) throw new Error('audit: entità sconosciuta ' + entity);
    if (!ACTIONS.includes(action)) throw new Error('audit: azione sconosciuta ' + action);
    if (!companyId) throw new Error('audit: manca l\'azienda');
    // Conformità spenta (Scaling): niente storico, com'è sempre stato.
    if (!(await complianceOn(db, companyId))) return null;
    const r = await db.query(
        `INSERT INTO audit_log (company_id, user_id, actor, entity, entity_id, action, before_data, after_data)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id`,
        [companyId, userId || null, actor, entity, entityId == null ? null : Number(entityId), action,
         before ? JSON.stringify(snapshot(before)) : null, after ? JSON.stringify(snapshot(after)) : null]
    );
    return r.rows[0].id;
}

function cleanLimit(value) {
    const n = parseInt(value, 10);
    return Number.isFinite(n) && n > 0 ? Math.min(n, MAX_LIMIT) : 100;
}

// Le più recenti per prime. `beforeId` serve per sfogliare indietro; `entity` per filtrare.
async function list(db, companyId, { limit, beforeId, entity } = {}) {
    const args = [companyId];
    let where = 'company_id = $1';
    const id = parseInt(beforeId, 10);
    if (Number.isFinite(id) && id > 0) { args.push(id); where += ` AND id < $${args.length}`; }
    if (entity && ENTITIES.includes(entity)) { args.push(entity); where += ` AND entity = $${args.length}`; }
    args.push(cleanLimit(limit));
    const r = await db.query(
        `SELECT id, company_id, user_id, actor, entity, entity_id, action, before_data, after_data, created_at
         FROM audit_log WHERE ${where} ORDER BY id DESC LIMIT $${args.length}`,
        args
    );
    return r.rows;
}

module.exports = { complianceOn, ENTITIES, ACTIONS, ensureTable, ensureSentInvoiceGuard, snapshot, record, list, cleanLimit };
