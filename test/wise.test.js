const test = require('node:test');
const assert = require('node:assert');
const wise = require('../wise');

// Finto Wise: risponde in base a metodo e percorso, e ricorda le chiamate.
function fakeWise(routes) {
    const calls = [];
    const fetchImpl = async (url, opts = {}) => {
        const u = new URL(url);
        const key = `${opts.method || 'GET'} ${u.pathname}`;
        calls.push({ key, url, headers: opts.headers, body: opts.body ? JSON.parse(opts.body) : null });
        const hit = routes[key];
        if (!hit) return { ok: false, status: 404, text: async () => JSON.stringify({ error: 'non previsto: ' + key }) };
        const out = typeof hit === 'function' ? hit(u, opts) : hit;
        const status = out && out.__status ? out.__status : 200;
        const body = out && out.__status ? out.body : out;
        return { ok: status < 400, status, text: async () => JSON.stringify(body) };
    };
    return { fetchImpl, calls };
}

const PROFILES = [
    { id: 11, type: 'PERSONAL', fullName: 'Federico Sestini' },
    { id: 22, type: 'BUSINESS', businessName: 'Scaling Catalyst LLC' },
];

test('senza token il collegamento risulta non configurato', () => {
    assert.strictEqual(wise.isConfigured({}), false);
    assert.strictEqual(wise.isConfigured({ WISE_API_TOKEN: '  ' }), false);
    assert.strictEqual(wise.isConfigured({ WISE_API_TOKEN: 'abc' }), true);
});

test('il profilo usato è quello business, e il token viaggia solo nell\'intestazione', async () => {
    const { fetchImpl, calls } = fakeWise({ 'GET /v2/profiles': PROFILES });
    const client = wise.createClient({ token: 'tok-123', fetchImpl });
    assert.strictEqual(await client.profileId(), 22);
    assert.strictEqual(await client.profileId(), 22);
    assert.strictEqual(calls.length, 1, 'il profilo si chiede una volta sola');
    assert.strictEqual(calls[0].headers.Authorization, 'Bearer tok-123');
    assert.ok(!calls[0].url.includes('tok-123'));
});

test('se il profilo è fissato a mano non si chiede a Wise', async () => {
    const { fetchImpl, calls } = fakeWise({});
    const client = wise.createClient({ token: 't', profileId: '77', fetchImpl });
    assert.strictEqual(await client.profileId(), 77);
    assert.strictEqual(calls.length, 0);
});

test('i saldi arrivano puliti: valuta e cifra, i vuoti in fondo', async () => {
    const { fetchImpl, calls } = fakeWise({
        'GET /v2/profiles': PROFILES,
        'GET /v4/profiles/22/balances': [
            { id: 1, currency: 'GBP', amount: { value: 0, currency: 'GBP' } },
            { id: 2, currency: 'USD', amount: { value: 12480, currency: 'USD' } },
            { id: 3, currency: 'EUR', amount: { value: 3210.5, currency: 'EUR' } },
        ],
    });
    const client = wise.createClient({ token: 't', fetchImpl });
    assert.deepStrictEqual(await client.balances(), [
        { id: 2, currency: 'USD', amount: 12480 },
        { id: 3, currency: 'EUR', amount: 3210.5 },
        { id: 1, currency: 'GBP', amount: 0 },
    ]);
    assert.ok(calls[1].url.includes('types=STANDARD'));
});

test('i beneficiari si leggono a pagine e si riassumono in nome, valuta e conto', async () => {
    const { fetchImpl } = fakeWise({
        'GET /v2/profiles': PROFILES,
        'GET /v2/accounts': (u) => u.searchParams.get('seekPosition') === '5'
            ? { content: [{ id: 6, name: { fullName: 'Video Editor' }, currency: 'USD', country: 'US', type: 'aba', active: true, details: { accountNumber: '000123456789' } }], seekPositionForNext: null }
            : { content: [
                { id: 5, name: { fullName: 'Maria Rossi' }, currency: 'EUR', country: 'IT', type: 'iban', active: true, details: { IBAN: 'IT60X0542811101000000123456' } },
                { id: 4, name: { fullName: 'Vecchio' }, currency: 'EUR', type: 'iban', active: false, details: {} },
            ], seekPositionForNext: 5 },
    });
    const client = wise.createClient({ token: 't', fetchImpl });
    assert.deepStrictEqual(await client.recipients(), [
        { id: 5, name: 'Maria Rossi', currency: 'EUR', country: 'IT', type: 'iban', account: 'IT60 •••• 3456' },
        { id: 6, name: 'Video Editor', currency: 'USD', country: 'US', type: 'aba', account: '•••• 6789' },
    ]);
});

test('un beneficiario nuovo con IBAN si crea sul profilo business', async () => {
    const { fetchImpl, calls } = fakeWise({
        'GET /v2/profiles': PROFILES,
        'POST /v1/accounts': { id: 9, accountHolderName: 'Maria Rossi', currency: 'EUR', type: 'iban', country: 'IT', details: { IBAN: 'IT60X0542811101000000123456' } },
    });
    const client = wise.createClient({ token: 't', fetchImpl });
    const made = await client.createIbanRecipient({ name: ' Maria Rossi ', iban: 'it60 x054 2811 1010 0000 0123 456', legalType: 'PRIVATE' });
    assert.deepStrictEqual(calls[1].body, {
        currency: 'EUR', type: 'iban', profile: 22, accountHolderName: 'Maria Rossi',
        details: { legalType: 'PRIVATE', IBAN: 'IT60X0542811101000000123456' },
    });
    assert.deepStrictEqual(made, { id: 9, name: 'Maria Rossi', currency: 'EUR', country: 'IT', type: 'iban', account: 'IT60 •••• 3456' });
});

test('un IBAN scritto male si ferma prima di arrivare a Wise', async () => {
    const { fetchImpl, calls } = fakeWise({ 'GET /v2/profiles': PROFILES });
    const client = wise.createClient({ token: 't', fetchImpl });
    await assert.rejects(() => client.createIbanRecipient({ name: 'Maria', iban: 'IT60X05428' }), /IBAN/);
    await assert.rejects(() => client.createIbanRecipient({ name: '', iban: 'IT60X0542811101000000123456' }), /nome/i);
    assert.strictEqual(calls.length, 0);
});

const QUOTE = {
    id: 'q-1', sourceCurrency: 'USD', targetCurrency: 'EUR', rate: 0.92,
    paymentOptions: [
        { payIn: 'BANK_TRANSFER', payOut: 'BANK_TRANSFER', disabled: false, sourceAmount: 385.1, targetAmount: 350, fee: { total: 4.6 }, formattedEstimatedDelivery: 'by Tuesday' },
        { payIn: 'BALANCE', payOut: 'BANK_TRANSFER', disabled: false, sourceAmount: 382.45, targetAmount: 350, fee: { total: 2.02 }, formattedEstimatedDelivery: 'by Monday', estimatedDelivery: '2026-10-12T10:00:00Z' },
    ],
};

test('il preventivo è quello pagato dal saldo, per la cifra che deve arrivare', async () => {
    const { fetchImpl, calls } = fakeWise({ 'GET /v2/profiles': PROFILES, 'POST /v3/profiles/22/quotes': QUOTE });
    const client = wise.createClient({ token: 't', fetchImpl });
    const q = await client.quote({ recipientId: 5, amount: 350, targetCurrency: 'EUR', sourceCurrency: 'USD' });
    assert.deepStrictEqual(calls[1].body, { sourceCurrency: 'USD', targetCurrency: 'EUR', targetAmount: 350, targetAccount: 5, payOut: 'BANK_TRANSFER' });
    assert.deepStrictEqual(q, {
        id: 'q-1', sourceCurrency: 'USD', sourceAmount: 382.45, targetCurrency: 'EUR', targetAmount: 350,
        fee: 2.02, rate: 0.92, delivery: '2026-10-12T10:00:00Z',
    });
});

test('se dal saldo non si può pagare, il preventivo lo dice chiaro', async () => {
    const blocked = { ...QUOTE, paymentOptions: [{ payIn: 'BALANCE', disabled: true, disabledReason: { message: 'Saldo insufficiente' } }] };
    const { fetchImpl } = fakeWise({ 'GET /v2/profiles': PROFILES, 'POST /v3/profiles/22/quotes': blocked });
    const client = wise.createClient({ token: 't', fetchImpl });
    await assert.rejects(() => client.quote({ recipientId: 5, amount: 350, targetCurrency: 'EUR', sourceCurrency: 'USD' }), /Saldo insufficiente/);
});

test('una cifra che non è un numero positivo non parte', async () => {
    const { fetchImpl, calls } = fakeWise({ 'GET /v2/profiles': PROFILES });
    const client = wise.createClient({ token: 't', fetchImpl });
    for (const bad of [0, -5, 'abc', null, Infinity]) {
        await assert.rejects(() => client.quote({ recipientId: 5, amount: bad, targetCurrency: 'EUR', sourceCurrency: 'EUR' }), /importo/i);
    }
    assert.strictEqual(calls.length, 0);
});

test('il bonifico si prepara con la chiave anti-doppione e la causale', async () => {
    const { fetchImpl, calls } = fakeWise({
        'POST /v1/transfers': { id: 900, status: 'incoming_payment_waiting', targetAccount: 5, sourceCurrency: 'USD', sourceValue: 382.45, targetCurrency: 'EUR', targetValue: 350, created: '2026-10-11 09:00:00', details: { reference: 'Compenso ottobre' } },
    });
    const client = wise.createClient({ token: 't', profileId: 22, fetchImpl });
    const t = await client.createTransfer({ recipientId: 5, quoteId: 'q-1', reference: 'Compenso ottobre', key: '11111111-2222-4333-8444-555555555555' });
    assert.deepStrictEqual(calls[0].body, {
        targetAccount: 5, quoteUuid: 'q-1', customerTransactionId: '11111111-2222-4333-8444-555555555555',
        details: { reference: 'Compenso ottobre' },
    });
    assert.strictEqual(t.id, 900);
    assert.strictEqual(t.status, 'incoming_payment_waiting');
});

test('preparare, leggere e annullare un bonifico non fa mai partire i soldi', async () => {
    const { fetchImpl, calls } = fakeWise({
        'GET /v2/profiles': PROFILES, 'POST /v3/profiles/22/quotes': QUOTE,
        'POST /v1/transfers': { id: 900, status: 'incoming_payment_waiting' },
        'GET /v1/transfers/900': { id: 900, status: 'incoming_payment_waiting' },
        'PUT /v1/transfers/900/cancel': { id: 900, status: 'cancelled' },
    });
    const client = wise.createClient({ token: 't', fetchImpl });
    await client.quote({ recipientId: 5, amount: 350, targetCurrency: 'EUR', sourceCurrency: 'USD' });
    await client.createTransfer({ recipientId: 5, quoteId: 'q-1', reference: 'x', key: '11111111-2222-4333-8444-555555555555' });
    await client.getTransfer(900);
    assert.strictEqual((await client.cancelTransfer(900)).status, 'cancelled');
    assert.ok(calls.every(c => !/payments/.test(c.key)), 'nessuna chiamata a /payments finché non si chiede di pagare');
});

test('far partire il bonifico: paga dal saldo, sul profilo business', async () => {
    const { fetchImpl, calls } = fakeWise({
        'GET /v2/profiles': PROFILES,
        'POST /v3/profiles/22/transfers/900/payments': { status: 'COMPLETED', type: 'BALANCE', balanceTransactionId: 5 },
    });
    const client = wise.createClient({ token: 't', fetchImpl });
    assert.deepStrictEqual(await client.fundTransfer(900), { status: 'COMPLETED', already: false });
    assert.deepStrictEqual(calls[1].body, { type: 'BALANCE' });
    assert.strictEqual(calls[1].key, 'POST /v3/profiles/22/transfers/900/payments');
});

test('se Wise rifiuta il pagamento l\'errore dice perché, in italiano', async () => {
    const reject = code => fakeWise({ 'GET /v2/profiles': PROFILES, 'POST /v3/profiles/22/transfers/900/payments': { status: 'REJECTED', errorCode: code, errorMessage: 'x' } });
    for (const [code, re] of [['balance.insufficient-funds', /saldo.*non basta/i], ['transfer.invalid-state', /non è più in attesa/i],
                              ['balance.no-balance-for-currency', /saldo.*valuta/i], ['codice.nuovo.mai.visto', /rifiutato/i]]) {
        const { fetchImpl } = reject(code);
        await assert.rejects(() => wise.createClient({ token: 't', fetchImpl }).fundTransfer(900), e => re.test(e.message) && e.status === 422, code);
    }
});

test('un bonifico già pagato non è un errore: si risincronizza e basta', async () => {
    const { fetchImpl } = fakeWise({ 'GET /v2/profiles': PROFILES, 'POST /v3/profiles/22/transfers/900/payments': { status: 'REJECTED', errorCode: 'payment.exists' } });
    assert.deepStrictEqual(await wise.createClient({ token: 't', fetchImpl }).fundTransfer(900), { status: 'COMPLETED', already: true });
});

test('se il conto non permette di pagare da API, il bonifico resta preparato e lo dice', async () => {
    const { fetchImpl } = fakeWise({ 'GET /v2/profiles': PROFILES, 'POST /v3/profiles/22/transfers/900/payments': { __status: 403, body: { error: 'forbidden' } } });
    await assert.rejects(() => wise.createClient({ token: 'tok-segreto', fetchImpl }).fundTransfer(900),
        e => /resta preparato/i.test(e.message) && e.status === 502 && !e.message.includes('tok-segreto'));
});

test('un errore di Wise diventa un messaggio leggibile, senza il token dentro', async () => {
    const { fetchImpl } = fakeWise({
        'POST /v1/transfers': { __status: 422, body: { errors: [{ code: 'x', message: 'Quote cannot be accepted with this request due to missing approval.' }] } },
        'GET /v1/transfers/1': { __status: 401, body: { error: 'invalid_token' } },
    });
    const client = wise.createClient({ token: 'tok-segreto', profileId: 22, fetchImpl });
    await assert.rejects(() => client.createTransfer({ recipientId: 5, quoteId: 'q', reference: '', key: '11111111-2222-4333-8444-555555555555' }),
        e => e.status === 422 && /missing approval/.test(e.message) && !e.message.includes('tok-segreto'));
    await assert.rejects(() => client.getTransfer(1), e => e.status === 401 && /token/i.test(e.message));
});

test('lo stato di Wise si traduce in quattro situazioni chiare', () => {
    assert.deepStrictEqual(wise.statusInfo('incoming_payment_waiting'), { state: 'waiting', label: 'Da confermare su Wise', final: false });
    assert.deepStrictEqual(wise.statusInfo('processing'), { state: 'paid', label: 'In lavorazione', final: false });
    assert.deepStrictEqual(wise.statusInfo('funds_converted'), { state: 'paid', label: 'In lavorazione', final: false });
    assert.deepStrictEqual(wise.statusInfo('outgoing_payment_sent'), { state: 'paid', label: 'Inviato', final: true });
    assert.deepStrictEqual(wise.statusInfo('sending'), { state: 'paid', label: 'In invio', final: false });
    assert.deepStrictEqual(wise.statusInfo('cancelled'), { state: 'cancelled', label: 'Annullato', final: true });
    assert.deepStrictEqual(wise.statusInfo('funds_refunded'), { state: 'returned', label: 'Tornato indietro', final: true });
    assert.deepStrictEqual(wise.statusInfo('bounced_back'), { state: 'returned', label: 'Tornato indietro', final: false });
    assert.deepStrictEqual(wise.statusInfo('boh'), { state: 'waiting', label: 'boh', final: false });
});

test('la spesa nasce solo quando i soldi sono partiti davvero', () => {
    assert.strictEqual(wise.shouldTrackExpense({ track_expense: true, expense_id: null, status: 'incoming_payment_waiting' }), false);
    assert.strictEqual(wise.shouldTrackExpense({ track_expense: true, expense_id: null, status: 'processing' }), true);
    assert.strictEqual(wise.shouldTrackExpense({ track_expense: true, expense_id: null, status: 'outgoing_payment_sent' }), true);
    assert.strictEqual(wise.shouldTrackExpense({ track_expense: true, expense_id: 7, status: 'outgoing_payment_sent' }), false);
    assert.strictEqual(wise.shouldTrackExpense({ track_expense: false, expense_id: null, status: 'outgoing_payment_sent' }), false);
    assert.strictEqual(wise.shouldTrackExpense({ track_expense: true, expense_id: null, status: 'cancelled' }), false);
});

test('l\'estratto di un saldo: percorso, periodo e solo le righe che servono', async () => {
    const { fetchImpl, calls } = fakeWise({
        'GET /v2/profiles': PROFILES,
        'GET /v1/profiles/22/balance-statements/3/statement.json': {
            transactions: [
                { type: 'DEBIT', date: '2026-11-03T09:00:00.000Z', amount: { value: -300, currency: 'EUR' }, details: { type: 'TRANSFER', description: 'Sent money to Federico Sestini' }, referenceNumber: 'TRANSFER-1234567' },
                { type: 'DEBIT', date: '2026-11-04T09:00:00.000Z', amount: { value: -9.9, currency: 'EUR' }, details: { type: 'CARD', description: 'Card transaction' }, referenceNumber: 'CARD-55' },
                { type: 'CREDIT', date: '2026-11-05T09:00:00.000Z', amount: { value: 500, currency: 'EUR' }, details: { type: 'DEPOSIT' }, referenceNumber: 'TRANSFER-777' },
                { type: 'DEBIT', date: '2026-11-06T09:00:00.000Z', amount: { value: -50, currency: 'EUR' }, details: { type: 'CONVERSION' }, referenceNumber: 'CONVERSION-9' },
            ],
        },
    });
    const client = wise.createClient({ token: 't', fetchImpl });
    const lines = await client.statement(3, 'EUR', '2026-11-01T00:00:00.000Z', '2026-11-30T23:59:59.999Z');
    const url = new URL(calls[1].url);
    assert.strictEqual(url.searchParams.get('currency'), 'EUR');
    assert.strictEqual(url.searchParams.get('intervalStart'), '2026-11-01T00:00:00.000Z');
    assert.strictEqual(url.searchParams.get('intervalEnd'), '2026-11-30T23:59:59.999Z');
    assert.strictEqual(url.searchParams.get('type'), 'COMPACT');
    assert.deepStrictEqual(lines, [{ date: '2026-11-03T09:00:00.000Z', transferId: 1234567, amount: 300, currency: 'EUR' }],
        'solo i bonifici in uscita: niente carta, entrate, cambi');
});

test('se Wise chiede l\'autenticazione forte per l\'estratto, l\'errore lo spiega', async () => {
    const { fetchImpl } = fakeWise({ 'GET /v2/profiles': PROFILES, 'GET /v1/profiles/22/balance-statements/3/statement.json': { __status: 403, body: {} } });
    await assert.rejects(() => wise.createClient({ token: 'tok-segreto', fetchImpl }).statement(3, 'EUR', 'a', 'b'),
        e => /estratto/i.test(e.message) && e.status === 502 && !e.message.includes('tok-segreto'));
});

test('il modulo non legge mai la posta... né muove soldi leggendo l\'estratto: solo GET', async () => {
    const { fetchImpl, calls } = fakeWise({ 'GET /v2/profiles': PROFILES, 'GET /v1/profiles/22/balance-statements/3/statement.json': { transactions: [] } });
    await wise.createClient({ token: 't', fetchImpl }).statement(3, 'EUR', 'a', 'b');
    assert.ok(calls.every(c => c.key.startsWith('GET ')));
});

test('Wise appartiene a una sola azienda: le altre non la vedono', () => {
    const wp = require('../wise-payments');
    assert.strictEqual(wp.wiseCompanyAllowed('13', 13, 13), true);
    assert.strictEqual(wp.wiseCompanyAllowed('13', 13, '13'), true);
    assert.strictEqual(wp.wiseCompanyAllowed('13', 13, 14), false, 'Oakstone non usa Wise di Scaling');
    assert.strictEqual(wp.wiseCompanyAllowed(undefined, 13, 14), false, 'senza la variabile vale l\'azienda che ha già bonifici');
    assert.strictEqual(wp.wiseCompanyAllowed(undefined, 13, 13), true);
    assert.strictEqual(wp.wiseCompanyAllowed('14', 13, 14), true, 'la variabile vince su ciò che si deduce');
    assert.strictEqual(wp.wiseCompanyAllowed('14', 13, 13), false);
    assert.strictEqual(wp.wiseCompanyAllowed(undefined, null, 14), true, 'collegamento nuovo: nessuna restrizione');
    assert.strictEqual(wp.wiseCompanyAllowed('', null, 14), true);
});

test('ogni azienda ha il suo Wise: il suo token, oppure il generale solo se è la sua', () => {
    const env = { WISE_API_TOKEN: 'generale', WISE_API_TOKEN_14: ' token-oakstone ', WISE_PROFILE_ID_14: '555', WISE_API_BASE: 'https://api.wise.com' };
    const own = wise.envForCompany(env, 14, false);
    assert.deepStrictEqual(own, { WISE_API_TOKEN: 'token-oakstone', WISE_API_BASE: 'https://api.wise.com', WISE_PROFILE_ID: '555' });
    assert.strictEqual(wise.envForCompany(env, 14, true).WISE_API_TOKEN, 'token-oakstone', 'il token dell\'azienda vince sul generale');
    assert.strictEqual(wise.envForCompany(env, 13, true).WISE_API_TOKEN, 'generale', 'l\'azienda del token generale usa quello');
    assert.strictEqual(wise.envForCompany(env, 13, false), null, 'un\'altra azienda senza token suo non vede niente');
    assert.strictEqual(wise.envForCompany({}, 13, true), null, 'senza nessun token: non collegato');
    assert.strictEqual(wise.envForCompany({ WISE_API_TOKEN_14: '   ' }, 14, false), null);
    assert.strictEqual(wise.envForCompany(env, '14; DROP', false).WISE_API_TOKEN, 'token-oakstone', 'dell\'id si leggono solo le cifre');
});

// ===== Movimenti del conto (registro Wise) =====

const LINE_IN = { type: 'CREDIT', date: '2026-03-02T10:00:00.000Z', amount: { value: 5000, currency: 'USD' }, totalFees: { value: 0, currency: 'USD' },
    details: { type: 'DEPOSIT', senderName: 'Federico Sestini', paymentReference: 'capitale' }, runningBalance: { value: 5000, currency: 'USD' }, referenceNumber: 'DEPOSIT-77' };
const LINE_OUT = { type: 'DEBIT', date: '2026-03-05T09:00:00.000Z', amount: { value: -120.5, currency: 'USD' }, totalFees: { value: 1.2, currency: 'USD' },
    details: { type: 'TRANSFER', recipient: { name: 'Hosting Inc' }, paymentReference: 'fattura 9' }, runningBalance: { value: 4878.3, currency: 'USD' }, referenceNumber: 'TRANSFER-5' };
const LINE_CONV = { type: 'DEBIT', date: '2026-03-06T09:00:00.000Z', amount: { value: -100, currency: 'EUR' }, totalFees: { value: 0.5, currency: 'EUR' },
    details: { type: 'CONVERSION', description: 'Converted 100 EUR to USD' }, exchangeDetails: { forAmount: { value: 100, currency: 'EUR' }, toAmount: { value: 108.2, currency: 'USD' }, rate: 1.082 },
    runningBalance: { value: 10, currency: 'EUR' }, referenceNumber: 'CONVERSION-9' };

test('una riga dell\'estratto diventa un movimento: direzione, controparte, tipo, commissione, saldo', () => {
    assert.deepStrictEqual(wise.normalizeStatementLine(LINE_IN, 2, 'USD'), {
        wiseId: '2:DEPOSIT-77:CREDIT', balanceId: 2, date: '2026-03-02T10:00:00.000Z', direction: 'in', amount: 5000, currency: 'USD', fee: 0,
        kind: 'bonifico', counterparty: 'Federico Sestini', reference: 'capitale', runningBalance: 5000, exchange: null,
    });
    const out = wise.normalizeStatementLine(LINE_OUT, 2, 'USD');
    assert.strictEqual(out.direction, 'out');
    assert.strictEqual(out.amount, 120.5);
    assert.strictEqual(out.fee, 1.2);
    assert.strictEqual(out.counterparty, 'Hosting Inc');
    const conv = wise.normalizeStatementLine(LINE_CONV, 3, 'EUR');
    assert.strictEqual(conv.kind, 'conversione');
    assert.deepStrictEqual(conv.exchange, { from: { value: 100, currency: 'EUR' }, to: { value: 108.2, currency: 'USD' } });
    assert.strictEqual(wise.normalizeStatementLine({ type: 'CREDIT' }, 2, 'USD'), null);
    assert.strictEqual(wise.normalizeStatementLine(null, 2, 'USD'), null);
});

test('i movimenti si leggono dall\'inizio del conto a finestre, senza token nell\'indirizzo', async () => {
    const { fetchImpl, calls } = fakeWise({
        'GET /v2/profiles': PROFILES,
        'GET /v1/profiles/22/balance-statements/2/statement.json': (u) => u.searchParams.get('intervalStart').startsWith('2020-01-01')
            ? { transactions: [LINE_IN] } : { transactions: [] },
    });
    const client = wise.createClient({ token: 'tok-secret', fetchImpl });
    const rows = await client.movements(2, 'USD', '2026-10-30T00:00:00.000Z');
    assert.strictEqual(rows.length, 1);
    const stmts = calls.filter(c => c.key.includes('statement.json'));
    assert.ok(stmts.length >= 6, 'sei anni = più finestre');
    for (const c of stmts) {
        const u = new URL(c.url);
        assert.ok(u.searchParams.get('intervalStart') && u.searchParams.get('type') === 'COMPACT');
        assert.ok(!c.url.includes('tok-secret'));
        assert.ok(new Date(u.searchParams.get('intervalEnd')) - new Date(u.searchParams.get('intervalStart')) <= 361 * 86400000);
    }
    assert.strictEqual(stmts[0].url.includes('intervalStart=2020-01-01'), true);
});

test('se Wise chiede la verifica extra la lettura dei movimenti dà un messaggio chiaro, senza il token', async () => {
    const { fetchImpl } = fakeWise({
        'GET /v2/profiles': PROFILES,
        'GET /v1/profiles/22/balance-statements/2/statement.json': { __status: 403, body: { error: 'forbidden' } },
    });
    const client = wise.createClient({ token: 'tok-secret', fetchImpl });
    await assert.rejects(() => client.movements(2, 'USD', '2026-10-30T00:00:00.000Z'), e => {
        assert.strictEqual(e.name, 'WiseError');
        assert.strictEqual(e.status, 502);
        assert.match(e.message, /verifica extra/);
        assert.ok(!e.message.includes('tok-secret'));
        return true;
    });
});

const DUE_SOCIETA = [
    { id: 11, type: 'PERSONAL', fullName: 'Federico Sestini' },
    { id: 22, type: 'BUSINESS', businessName: 'Scaling Catalyst LLC' },
    { id: 33, type: 'BUSINESS', businessName: 'Oakstone Thirteen L.L.C.' },
];

test('più profili business: si prende quello col nome dell\'azienda, non il primo', async () => {
    const { fetchImpl } = fakeWise({ 'GET /v2/profiles': DUE_SOCIETA });
    const oak = wise.clientFromEnv({ WISE_API_TOKEN: 't' }, { name: 'Oakstone Thirteen LLC', compliance_enabled: true }, fetchImpl);
    assert.strictEqual(await oak.profileId(), 33);
    const sc = wise.clientFromEnv({ WISE_API_TOKEN: 't' }, { name: 'Scaling Catalyst LLC', compliance_enabled: false }, fetchImpl);
    assert.strictEqual(await sc.profileId(), 22);
});

test('nome che non combacia: si ferma, elenca i profili e non legge niente', async () => {
    const { fetchImpl, calls } = fakeWise({ 'GET /v2/profiles': DUE_SOCIETA });
    const client = wise.clientFromEnv({ WISE_API_TOKEN: 't' }, { name: 'Nuova LLC', compliance_enabled: true }, fetchImpl);
    await assert.rejects(client.balances(), e => e instanceof wise.WiseError && /ID 22/.test(e.message) && /ID 33/.test(e.message));
    assert.strictEqual(calls.length, 1, 'dopo l\'elenco dei profili non chiede altro');
    await assert.rejects(wise.createClient({ token: 't', fetchImpl }).profileId(), /Profili business visibili/);
});

test('un solo profilo di un\'altra società: con la conformità accesa non si legge, Scaling resta com\'era', async () => {
    const { fetchImpl } = fakeWise({ 'GET /v2/profiles': PROFILES });
    const oak = wise.clientFromEnv({ WISE_API_TOKEN: 't' }, { name: 'Oakstone Thirteen LLC', compliance_enabled: true }, fetchImpl);
    await assert.rejects(oak.profileId(), /Scaling Catalyst LLC \(ID 22\)/);
    const sc = wise.clientFromEnv({ WISE_API_TOKEN: 't' }, { name: 'Altro nome', compliance_enabled: false }, fetchImpl);
    assert.strictEqual(await sc.profileId(), 22);
});

test('il profilo fissato su Render vale più del nome', async () => {
    const { fetchImpl, calls } = fakeWise({});
    const client = wise.clientFromEnv({ WISE_API_TOKEN: 't', WISE_PROFILE_ID: '33' }, { name: 'Altro', compliance_enabled: true }, fetchImpl);
    assert.strictEqual(await client.profileId(), 33);
    assert.strictEqual(calls.length, 0);
});
