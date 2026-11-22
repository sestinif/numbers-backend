const test = require('node:test');
const assert = require('node:assert');
const audit = require('../audit.js');
const softDelete = require('../soft-delete.js');

// Finto database: risponde al flag di conformità per azienda e ricorda ogni query.
function fakeDb({ compliance = {}, rows = [] } = {}) {
    const calls = [];
    return {
        calls,
        async query(sql, params) {
            const q = sql.replace(/\s+/g, ' ').trim();
            calls.push({ sql: q, params });
            if (/FROM companies WHERE id/.test(q)) return { rows: [{ compliance_enabled: compliance[params[0]] }] };
            if (/^SELECT \* FROM expenses/.test(q)) return { rows };
            if (/^UPDATE expenses SET deleted_at/.test(q)) return { rows: [Object.assign({}, rows[0], { deleted_at: 'x', deleted_by: params[1] })] };
            if (/^INSERT INTO audit_log/.test(q)) return { rows: [{ id: 1 }] };
            return { rows: [], rowCount: 1 };
        }
    };
}
const writes = db => db.calls.filter(c => /^(INSERT|UPDATE|DELETE)/.test(c.sql));

test('complianceOn: spenta solo se la colonna dice false', async () => {
    assert.strictEqual(await audit.complianceOn(fakeDb({ compliance: { 13: false } }), 13), false);
    assert.strictEqual(await audit.complianceOn(fakeDb({ compliance: { 14: true } }), 14), true);
    assert.strictEqual(await audit.complianceOn(fakeDb({ compliance: {} }), 99), true, 'un\'azienda nuova ha tutto acceso');
});

test('Scaling (13): il log non scrive niente', async () => {
    const db = fakeDb({ compliance: { 13: false } });
    const id = await audit.record(db, { companyId: 13, userId: 1, entity: 'expense', entityId: 5, action: 'create', after: { id: 5 } });
    assert.strictEqual(id, null);
    assert.strictEqual(writes(db).length, 0);
});

test('azienda nuova (conformità accesa): il log scrive', async () => {
    const db = fakeDb({ compliance: { 20: true } });
    const id = await audit.record(db, { companyId: 20, userId: 1, entity: 'expense', entityId: 5, action: 'create', after: { id: 5 } });
    assert.strictEqual(id, 1);
    assert.strictEqual(writes(db).filter(c => /audit_log/.test(c.sql)).length, 1);
});

test('Scaling (13): la cancellazione è fisica, come sempre, e senza storico', async () => {
    const db = fakeDb({ compliance: { 13: false }, rows: [{ id: 7, company_id: 13, description: 'x' }] });
    const done = await softDelete.remove(db, 1, 'expenses', 'expense', 'id = $1', [7]);
    assert.strictEqual(done.length, 1);
    const w = writes(db);
    assert.strictEqual(w.length, 1);
    assert.match(w[0].sql, /^DELETE FROM expenses WHERE id = \$1$/);
    assert.ok(!w.some(c => /deleted_at|audit_log/.test(c.sql)));
});

test('azienda nuova: la cancellazione è morbida e lascia lo storico', async () => {
    const db = fakeDb({ compliance: { 20: true }, rows: [{ id: 7, company_id: 20, description: 'x' }] });
    await softDelete.remove(db, 1, 'expenses', 'expense', 'id = $1', [7]);
    const w = writes(db);
    assert.ok(w.some(c => /^UPDATE expenses SET deleted_at/.test(c.sql)));
    assert.ok(w.some(c => /^INSERT INTO audit_log/.test(c.sql)));
    assert.ok(!w.some(c => /^DELETE/.test(c.sql)));
});

test('soft-delete rifiuta tabelle non ammesse', async () => {
    await assert.rejects(softDelete.remove(fakeDb(), 1, 'users', 'expense', 'id = $1', [1]));
});
