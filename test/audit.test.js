const test = require('node:test');
const assert = require('node:assert');
const A = require('../audit.js');

function fakeDb() {
    const calls = [];
    return { calls, async query(sql, params) { calls.push({ sql: sql.replace(/\s+/g, ' ').trim(), params }); return { rows: [{ id: 5 }], rowCount: 1 }; } };
}

test('snapshot toglie i file e i campi interni e rende le date testo', () => {
    const snap = A.snapshot({ id: 1, amount: '10.00', file_data: Buffer.from('x'), _base: 'USD', created_at: new Date(Date.UTC(2026, 9, 28)) });
    assert.deepStrictEqual(Object.keys(snap).sort(), ['amount', 'created_at', 'id']);
    assert.strictEqual(snap.created_at, '2026-10-28T00:00:00.000Z');
    assert.strictEqual(A.snapshot(null), null);
});

test('record scrive utente, entità, azione e prima/dopo', async () => {
    const db = fakeDb();
    const id = await A.record(db, { companyId: 14, userId: 1, entity: 'expense', entityId: 9, action: 'update', before: { amount: 1 }, after: { amount: 2 } });
    assert.strictEqual(id, 5);
    const ins = db.calls.find(c => /^INSERT INTO audit_log/.test(c.sql));
    assert.ok(ins);
    assert.deepStrictEqual(ins.params.slice(0, 6), [14, 1, 'user', 'expense', 9, 'update']);
    assert.deepStrictEqual(JSON.parse(ins.params[6]), { amount: 1 });
    assert.deepStrictEqual(JSON.parse(ins.params[7]), { amount: 2 });
});

test('record rifiuta entità e azioni sconosciute e l\'azienda mancante', async () => {
    const db = fakeDb();
    await assert.rejects(A.record(db, { companyId: 1, entity: 'boh', action: 'create' }));
    await assert.rejects(A.record(db, { companyId: 1, entity: 'expense', action: 'boh' }));
    await assert.rejects(A.record(db, { entity: 'expense', action: 'create' }));
    assert.strictEqual(db.calls.length, 0);
});

test('list filtra sempre per azienda, con limite massimo 500', async () => {
    const db = fakeDb();
    await A.list(db, 14, { limit: 9999, beforeId: '40', entity: 'invoice' });
    assert.match(db.calls[0].sql, /WHERE company_id = \$1 AND id < \$2 AND entity = \$3 ORDER BY id DESC LIMIT \$4/);
    assert.deepStrictEqual(db.calls[0].params, [14, 40, 'invoice', 500]);
    await A.list(db, 13, { entity: 'drop table' });
    assert.deepStrictEqual(db.calls[1].params, [13, 100]);
});
