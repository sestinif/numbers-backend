const express = require('express');
const cors = require('cors');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const { Pool } = require('pg');
const { body, validationResult } = require('express-validator');
const crypto = require('crypto');
const sgMail = require('@sendgrid/mail');
const rateLimit = require('express-rate-limit');
const multer = require('multer');
const helmet = require('helmet');
require('dotenv').config();
const aiCosts = require('./ai-costs');
const recurring = require('./recurring');
const currency = require('./currency');
const wise = require('./wise');
const accessCode = require('./access-code');
const gmail = require('./gmail');
const inbox = require('./inbox');
const inboxSend = require('./inbox-send');
const inboxActions = require('./inbox-actions');
const mailLog = require('./mail-log');
const wisePayments = require('./wise-payments');
const withdrawals = require('./withdrawals');
const payPin = require('./pay-pin');
const companyLogo = require('./company-logo');
const audit = require('./audit');
const softDelete = require('./soft-delete');
const taxProfile = require('./tax-profile');
const form5472Pack = require('./form-5472-pack');
const wiseLedger = require('./wise-ledger');
const wiseCleanup = require('./wise-cleanup');
const invoicePayments = require('./invoice-payments');
const invoiceReminders = require('./invoice-reminders');

// Multer: memory storage, 5MB max, only images/pdf
const receiptUpload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: 5 * 1024 * 1024 },
    fileFilter: (req, file, cb) => {
        const ok = /^image\/(png|jpe?g|gif|webp|heic|heif)$|^application\/pdf$/i.test(file.mimetype);
        if (!ok) return cb(new Error('Formato non supportato. Solo immagini o PDF.'));
        cb(null, true);
    }
});

// Logo dell'azienda: un file solo, SVG o PNG (il controllo vero è in company-logo.js).
const logoUpload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: companyLogo.MAX_BYTES, files: 1 }
});

// Configure SendGrid
if (process.env.SENDGRID_API_KEY) {
    sgMail.setApiKey(process.env.SENDGRID_API_KEY);
}

const app = express();
const PORT = process.env.PORT || 3000;

// Security headers (helmet) - applicati presto nello stack.
// Disabilitiamo la CSP: la SPA è ospitata separatamente, quindi qui la CSP
// riguarderebbe solo le risposte JSON dell'API e rischierebbe sorprese.
// Restano attivi HSTS, noSniff (X-Content-Type-Options), frameguard, ecc.
app.use(helmet({
    contentSecurityPolicy: false
}));

// CORS - solo origini autorizzate
const allowedOrigins = process.env.ALLOWED_ORIGINS
    ? process.env.ALLOWED_ORIGINS.split(',').map(s => s.trim())
    : ['http://localhost:3000'];

app.use(cors({
    origin: function (origin, callback) {
        // Permetti richieste senza origin (es. curl, Postman, same-origin)
        if (!origin || allowedOrigins.includes(origin)) {
            callback(null, true);
        } else {
            callback(new Error('Non autorizzato da CORS'));
        }
    },
    credentials: true
}));

// Limite body JSON: 1MB (gli upload file passano da multer, non da JSON, quindi è sicuro)
const jsonSmall = express.json({ limit: '1mb' });
const jsonWithAttachments = express.json({ limit: '12mb' }); // solo per l'invio di un'email: porta gli allegati in base64
app.use((req, res, next) => (/^\/api\/companies\/[^/]+\/(email|inbox)\/send$/.test(req.path) ? jsonWithAttachments : jsonSmall)(req, res, next));
app.use(express.static('../frontend'));

// Rate limiting - protezione brute force
const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minuti
    max: 20, // max 20 tentativi per finestra
    message: { error: 'Troppi tentativi. Riprova tra 15 minuti.' },
    standardHeaders: true,
    legacyHeaders: false,
});

// Rate limiting generale su tutte le rotte /api (in aggiunta ai limiter auth più stretti)
const apiLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minuti
    max: 300, // max 300 richieste per finestra per IP
    message: { error: 'Troppe richieste. Riprova più tardi.' },
    standardHeaders: true,
    legacyHeaders: false,
});
app.use('/api', apiLimiter);

// Database connection
// NOTA SICUREZZA (TLS verso il DB):
// - Il DB Render e' raggiunto via hostname INTERNO (rete privata Render): nessun
//   percorso pubblico = nessun rischio MITM, quindi rejectUnauthorized:false e' accettabile.
// - Se in futuro passi a un DB ESTERNO, imposta DATABASE_CA_CERT (PEM della CA):
//   in quel caso il certificato viene verificato in modo stretto.
function dbSslConfig() {
    if (process.env.NODE_ENV !== 'production') return false;
    if (process.env.DATABASE_CA_CERT) {
        return { rejectUnauthorized: true, ca: process.env.DATABASE_CA_CERT };
    }
    return { rejectUnauthorized: false };
}
const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: dbSslConfig()
});

// JWT Secret - nessun fallback insicuro
if (!process.env.JWT_SECRET) {
    console.error('ERRORE: JWT_SECRET non configurato! Imposta la variabile d\'ambiente.');
    process.exit(1);
}
const JWT_SECRET = process.env.JWT_SECRET;

// Auth middleware
const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) {
        return res.status(401).json({ error: 'Token mancante' });
    }

    jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] }, (err, user) => {
        if (err) {
            return res.status(403).json({ error: 'Token non valido' });
        }
        // Accesso a codice attivo: vale solo il gettone nato col codice in uso adesso.
        // Cambiare il codice su Render butta fuori tutti all'istante.
        if (!accessCode.tokenStillValid(user, process.env)) {
            return res.status(403).json({ error: 'Accesso scaduto: entra di nuovo con il codice' });
        }
        req.user = user;
        next();
    });
};

// ============= AUTH ROUTES =============

// Accesso con un codice solo (vedi access-code.js). Attivo quando su Render c'è NUMBERS_ACCESS_CODE.
if (accessCode.isEnabled(process.env) && !accessCode.isStrong(process.env)) {
    console.warn(`[accesso] NUMBERS_ACCESS_CODE è più corto di ${accessCode.MIN_LENGTH} caratteri: usane uno lungo e casuale.`);
}

// Con l'accesso a codice attivo le porte vecchie (email, registrazione, recupero password) sono chiuse.
const emailAuthOnly = (req, res, next) => {
    if (accessCode.isEnabled(process.env)) return res.status(404).json({ error: 'Accesso con email disattivato' });
    next();
};

// Pochi tentativi: un codice lungo non si indovina, ma non c'è motivo di lasciar provare.
const codeLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 10,
    message: { error: 'Troppi tentativi. Riprova tra 15 minuti.' },
    standardHeaders: true,
    legacyHeaders: false,
});

// La pagina di accesso chiede quale modulo mostrare. Non dice nient'altro.
app.get('/api/auth/mode', (req, res) => {
    res.json({ mode: accessCode.isEnabled(process.env) ? 'code' : 'password' });
});

app.post('/api/auth/code', codeLimiter, async (req, res) => {
    if (!accessCode.isEnabled(process.env)) return res.status(404).json({ error: 'Accesso a codice non attivo' });
    if (!accessCode.matches(req.body && req.body.code, process.env)) {
        return res.status(401).json({ error: 'Codice non valido' });
    }
    try {
        const user = await accessCode.resolveOwner(pool, process.env);
        const token = jwt.sign({ id: user.id, email: user.email, cv: accessCode.version(process.env) }, JWT_SECRET, { expiresIn: '30d' });
        res.json({ user: { id: user.id, email: user.email, name: user.name }, token });
    } catch (error) {
        console.error('Errore accesso con codice:', error.message);
        // Qui si arriva solo con il codice giusto: si può dire cosa manca.
        const missingOwner = /NUMBERS_OWNER_EMAIL/.test(error.message);
        res.status(500).json({
            error: missingOwner
                ? 'Il codice è giusto, ma il server non sa in quale utente farti entrare: su Render aggiungi NUMBERS_OWNER_EMAIL con la tua email di Numbers.'
                : 'Accesso non riuscito per un errore del server'
        });
    }
});

// La registrazione è stata tolta (11/10/2026): Numbers ha un utente solo, non se ne creano altri da fuori.

// Login
app.post('/api/auth/login', emailAuthOnly, authLimiter, [
    body('email').isEmail().normalizeEmail(),
    body('password').notEmpty()
], async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
        return res.status(400).json({ errors: errors.array() });
    }

    const { email, password } = req.body;

    try {
        // Find user
        const result = await pool.query('SELECT * FROM users WHERE email = $1', [email]);
        if (result.rows.length === 0) {
            return res.status(401).json({ error: 'Credenziali non valide' });
        }

        const user = result.rows[0];

        // Check password
        const validPassword = await bcrypt.compare(password, user.password_hash);
        if (!validPassword) {
            return res.status(401).json({ error: 'Credenziali non valide' });
        }

        // Generate token
        const token = jwt.sign({ id: user.id, email: user.email }, JWT_SECRET, { expiresIn: '7d' });

        res.json({
            user: {
                id: user.id,
                email: user.email,
                name: user.name,
                created_at: user.created_at
            },
            token
        });
    } catch (error) {
        console.error('Errore login:', error);
        res.status(500).json({ error: 'Errore durante il login' });
    }
});

// Get current user
app.get('/api/auth/me', authenticateToken, async (req, res) => {
    try {
        const result = await pool.query(
            'SELECT id, email, name, created_at FROM users WHERE id = $1',
            [req.user.id]
        );
        if (result.rows.length === 0) {
            return res.status(404).json({ error: 'Utente non trovato' });
        }
        res.json(result.rows[0]);
    } catch (error) {
        console.error('Errore get user:', error);
        res.status(500).json({ error: 'Errore nel recupero utente' });
    }
});

// Forgot Password - Request reset
app.post('/api/auth/forgot-password', emailAuthOnly, authLimiter, [
    body('email').isEmail().normalizeEmail()
], async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
        return res.status(400).json({ errors: errors.array() });
    }

    const { email } = req.body;

    try {
        // Find user
        const userResult = await pool.query('SELECT id, email, name FROM users WHERE email = $1', [email]);

        // Always return success (security: don't reveal if email exists)
        if (userResult.rows.length === 0) {
            return res.json({ message: 'Se l\'email esiste, riceverai un link per il reset della password' });
        }

        const user = userResult.rows[0];

        // Generate reset token
        const resetToken = crypto.randomBytes(32).toString('hex');
        const tokenHash = crypto.createHash('sha256').update(resetToken).digest('hex');
        const expiresAt = new Date(Date.now() + 3600000); // 1 hour

        // Save hashed token to database
        await pool.query(
            'INSERT INTO password_reset_tokens (user_id, token, expires_at) VALUES ($1, $2, $3)',
            [user.id, tokenHash, expiresAt]
        );

        // Send email with SendGrid
        if (process.env.SENDGRID_API_KEY) {
            const resetUrl = `${process.env.APP_URL || 'http://localhost:3000'}/reset-password.html?token=${resetToken}`;

            // Escape user name per prevenire XSS nell'email
            const safeName = (user.name || 'User').replace(/[&<>"']/g, c => ({
                '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
            })[c]);

            const msg = {
                to: user.email,
                from: process.env.SENDGRID_FROM_EMAIL || 'noreply@numbers.app',
                subject: 'Reset Password - Numbers',
                html: `
                    <div style="font-family: 'Manrope', Arial, sans-serif; max-width: 600px; margin: 0 auto; padding: 20px; background: #0A0A0A; color: #FFFFFF;">
                        <div style="text-align: center; margin-bottom: 30px;">
                            <div style="display: inline-block; width: 56px; height: 56px; background: #00FF00; border-radius: 12px; line-height: 56px; font-size: 32px; font-weight: 900; color: #000;">N</div>
                            <h1 style="margin-top: 16px; font-size: 28px; font-weight: 800;">Numbers</h1>
                        </div>
                        <div style="background: #1A1A1A; border-radius: 16px; padding: 30px; border: 1px solid #2A2A2A;">
                            <h2 style="color: #00FF00; margin-bottom: 20px;">Reset Password</h2>
                            <p style="color: #A0A0A0; line-height: 1.6; margin-bottom: 20px;">
                                Ciao ${safeName},<br><br>
                                Hai richiesto di resettare la tua password. Clicca il pulsante qui sotto per procedere:
                            </p>
                            <div style="text-align: center; margin: 30px 0;">
                                <a href="${resetUrl}" style="display: inline-block; background: #00FF00; color: #000000; padding: 14px 32px; text-decoration: none; border-radius: 12px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.5px;">
                                    Reset Password
                                </a>
                            </div>
                            <p style="color: #A0A0A0; font-size: 14px; line-height: 1.6;">
                                Oppure copia questo link nel browser:<br>
                                <a href="${resetUrl}" style="color: #00FF00; word-break: break-all;">${resetUrl}</a>
                            </p>
                            <p style="color: #A0A0A0; font-size: 13px; margin-top: 20px; padding-top: 20px; border-top: 1px solid #2A2A2A;">
                                Questo link scade tra 1 ora.<br>
                                Se non hai richiesto questo reset, ignora questa email.
                            </p>
                        </div>
                    </div>
                `
            };

            await sgMail.send(msg);
        }

        res.json({ message: 'Se l\'email esiste, riceverai un link per il reset della password' });
    } catch (error) {
        console.error('Errore forgot password:', error);
        res.status(500).json({ error: 'Errore durante la richiesta di reset' });
    }
});

// Reset Password - Verify token and update password
app.post('/api/auth/reset-password', emailAuthOnly, authLimiter, [
    body('token').notEmpty(),
    body('newPassword').isLength({ min: 6 })
], async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
        return res.status(400).json({ errors: errors.array() });
    }

    const { token, newPassword } = req.body;

    try {
        // Hash the incoming token to compare with stored hash
        const tokenHash = crypto.createHash('sha256').update(token).digest('hex');

        // Find valid token
        const tokenResult = await pool.query(
            'SELECT * FROM password_reset_tokens WHERE token = $1 AND used = FALSE AND expires_at > NOW()',
            [tokenHash]
        );

        if (tokenResult.rows.length === 0) {
            return res.status(400).json({ error: 'Token non valido o scaduto' });
        }

        const resetToken = tokenResult.rows[0];

        // Hash new password
        const passwordHash = await bcrypt.hash(newPassword, 10);

        // Update user password
        await pool.query(
            'UPDATE users SET password_hash = $1, updated_at = CURRENT_TIMESTAMP WHERE id = $2',
            [passwordHash, resetToken.user_id]
        );

        // Mark token as used
        await pool.query(
            'UPDATE password_reset_tokens SET used = TRUE WHERE id = $1',
            [resetToken.id]
        );

        res.json({ message: 'Password aggiornata con successo' });
    } catch (error) {
        console.error('Errore reset password:', error);
        res.status(500).json({ error: 'Errore durante il reset della password' });
    }
});

// ============= HELPER: transazioni, storico, cancellazioni morbide =============

// Esegue `fn(db)` in una transazione: la modifica e la riga di storico che la racconta
// partono insieme o non parte niente.
async function withTx(fn) {
    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        const out = await fn(client);
        await client.query('COMMIT');
        return out;
    } catch (e) {
        try { await client.query('ROLLBACK'); } catch (_) { /* connessione già chiusa */ }
        throw e;
    } finally {
        client.release();
    }
}

// L'azienda dell'utente con la sua moneta base, o null se non è sua.
async function ownCompanyRow(companyId, userId) {
    const r = await pool.query('SELECT * FROM companies WHERE id = $1 AND user_id = $2', [companyId, userId]);
    return r.rows[0] || null;
}

function logChange(db, req, companyId, entity, entityId, action, before, after) {
    return audit.record(db, { companyId, userId: req.user && req.user.id, entity, entityId, action, before, after });
}

// Cancella "morbido" (deleted_at + storico) le aziende con la conformità accesa, fisicamente Scaling: vedi soft-delete.js.
function softDeleteRows(db, req, table, entity, where, params, opts) {
    return softDelete.remove(db, req.user.id, table, entity, where, params, opts);
}

// Giorno YYYY-MM-DD di una colonna DATE (il driver la legge come mezzanotte locale).
function dayOf(value) {
    if (value instanceof Date) return `${value.getFullYear()}-${String(value.getMonth() + 1).padStart(2, '0')}-${String(value.getDate()).padStart(2, '0')}`;
    return value ? String(value).slice(0, 10) : '';
}

const round2 = n => Math.round(n * 100) / 100;

// ============= COMPANIES ROUTES =============

// Get all companies for user
app.get('/api/companies', authenticateToken, async (req, res) => {
    try {
        const result = await pool.query(
            'SELECT * FROM companies WHERE user_id = $1 ORDER BY created_at DESC',
            [req.user.id]
        );
        res.json(result.rows);
    } catch (error) {
        console.error('Errore get companies:', error);
        res.status(500).json({ error: 'Errore nel recupero aziende' });
    }
});

// Create company
app.post('/api/companies', authenticateToken, [
    body('name').notEmpty().trim()
], async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
        return res.status(400).json({ errors: errors.array() });
    }

    const { name, address, email, tax_id, payment_info } = req.body;
    const baseCurrency = currency.normalizeCurrency(req.body.base_currency, 'USD'); // le aziende nuove nascono in dollari

    try {
        const result = await withTx(async db => {
            const r = await db.query(
                'INSERT INTO companies (user_id, name, address, email, tax_id, payment_info, base_currency) VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING *',
                [req.user.id, name, address, email, tax_id, payment_info, baseCurrency]
            );
            await logChange(db, req, r.rows[0].id, 'company', r.rows[0].id, 'create', null, r.rows[0]);
            return r;
        });
        res.status(201).json(result.rows[0]);
    } catch (error) {
        console.error('Errore create company:', error);
        res.status(500).json({ error: 'Errore nella creazione azienda' });
    }
});

// Update company
app.put('/api/companies/:id', authenticateToken, async (req, res) => {
    const { id } = req.params;
    const { name, address, email, tax_id, payment_info } = req.body;

    try {
        // Check ownership
        const check = await pool.query('SELECT id FROM companies WHERE id = $1 AND user_id = $2', [id, req.user.id]);
        if (check.rows.length === 0) {
            return res.status(404).json({ error: 'Azienda non trovata' });
        }

        const result = await pool.query(
            'UPDATE companies SET name = $1, address = $2, email = $3, tax_id = $4, payment_info = $5, updated_at = CURRENT_TIMESTAMP WHERE id = $6 RETURNING *',
            [name, address, email, tax_id, payment_info, id]
        );
        res.json(result.rows[0]);
    } catch (error) {
        console.error('Errore update company:', error);
        res.status(500).json({ error: 'Errore nell\'aggiornamento azienda' });
    }
});

// Delete company
app.delete('/api/companies/:id', authenticateToken, async (req, res) => {
    const { id } = req.params;

    try {
        // Check ownership
        const check = await pool.query('SELECT id FROM companies WHERE id = $1 AND user_id = $2', [id, req.user.id]);
        if (check.rows.length === 0) {
            return res.status(404).json({ error: 'Azienda non trovata' });
        }

        // Le fatture già inviate non si cancellano mai davvero: finché ce n'è una, l'azienda resta.
        const sent = await pool.query(
            `SELECT 1 FROM invoices i JOIN sent_emails s ON s.invoice_id = i.id AND s.company_id = i.company_id
             JOIN companies co ON co.id = i.company_id
             WHERE i.company_id = $1 AND co.compliance_enabled LIMIT 1`,
            [id]
        );
        if (sent.rows.length > 0) {
            return res.status(409).json({ error: 'Questa azienda ha fatture già inviate: non si può eliminare.' });
        }

        await pool.query('DELETE FROM companies WHERE id = $1', [id]);
        res.json({ message: 'Azienda eliminata con successo' });
    } catch (error) {
        console.error('Errore delete company:', error);
        res.status(500).json({ error: 'Errore nell\'eliminazione azienda' });
    }
});

// Logo dell'azienda: ?kind=app (quello dell'app) o ?kind=invoice (la versione per le fatture).
app.post('/api/companies/:id/logo', authenticateToken, (req, res) => {
    logoUpload.single('file')(req, res, async (err) => {
        if (err) {
            const tooBig = err.code === 'LIMIT_FILE_SIZE';
            return res.status(400).json({ error: tooBig ? 'Il logo pesa troppo: massimo 512 KB.' : err.message });
        }
        const column = companyLogo.columnFor(req.query.kind);
        if (!column) return res.status(400).json({ error: 'Tipo di logo sconosciuto.' });
        try {
            const check = await pool.query('SELECT id FROM companies WHERE id = $1 AND user_id = $2', [req.params.id, req.user.id]);
            if (check.rows.length === 0) return res.status(404).json({ error: 'Azienda non trovata' });
            let dataUrl;
            try { dataUrl = companyLogo.prepareLogo(req.file); }
            catch (e) { return res.status(400).json({ error: e.message }); }
            const result = await pool.query(
                `UPDATE companies SET ${column} = $1, updated_at = CURRENT_TIMESTAMP WHERE id = $2 RETURNING *`,
                [dataUrl, req.params.id]
            );
            res.json(result.rows[0]);
        } catch (error) {
            console.error('Errore upload logo:', error);
            res.status(500).json({ error: 'Errore nel caricamento del logo' });
        }
    });
});

app.delete('/api/companies/:id/logo', authenticateToken, async (req, res) => {
    const column = companyLogo.columnFor(req.query.kind);
    if (!column) return res.status(400).json({ error: 'Tipo di logo sconosciuto.' });
    try {
        const check = await pool.query('SELECT id FROM companies WHERE id = $1 AND user_id = $2', [req.params.id, req.user.id]);
        if (check.rows.length === 0) return res.status(404).json({ error: 'Azienda non trovata' });
        const result = await pool.query(
            `UPDATE companies SET ${column} = NULL, updated_at = CURRENT_TIMESTAMP WHERE id = $1 RETURNING *`,
            [req.params.id]
        );
        res.json(result.rows[0]);
    } catch (error) {
        console.error('Errore rimozione logo:', error);
        res.status(500).json({ error: 'Errore nella rimozione del logo' });
    }
});

// ============= CUSTOMERS ROUTES =============

// Get all customers for company
app.get('/api/companies/:companyId/customers', authenticateToken, async (req, res) => {
    const { companyId } = req.params;

    try {
        // Check ownership
        const check = await pool.query('SELECT id FROM companies WHERE id = $1 AND user_id = $2', [companyId, req.user.id]);
        if (check.rows.length === 0) {
            return res.status(404).json({ error: 'Azienda non trovata' });
        }

        const result = await pool.query(
            'SELECT * FROM customers WHERE company_id = $1 ORDER BY created_at DESC',
            [companyId]
        );
        res.json(result.rows);
    } catch (error) {
        console.error('Errore get customers:', error);
        res.status(500).json({ error: 'Errore nel recupero clienti' });
    }
});

// L'email di un cliente: una o più, separate da virgola. Vuota = nessuna. Scritta male = errore.
function customerEmail(value) {
    const list = gmail.parseAddresses(value);
    return list.length ? list.join(', ').slice(0, 300) : null;
}

// Create customer
app.post('/api/companies/:companyId/customers', authenticateToken, [
    body('name').notEmpty().trim()
], async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
        return res.status(400).json({ errors: errors.array() });
    }

    const { companyId } = req.params;
    const { name, address, vat } = req.body;
    let email;
    try { email = customerEmail(req.body.email); } catch (e) { return res.status(400).json({ error: e.message }); }

    try {
        // Check ownership
        const check = await pool.query('SELECT id FROM companies WHERE id = $1 AND user_id = $2', [companyId, req.user.id]);
        if (check.rows.length === 0) {
            return res.status(404).json({ error: 'Azienda non trovata' });
        }

        const result = await pool.query(
            'INSERT INTO customers (company_id, name, address, vat, email) VALUES ($1, $2, $3, $4, $5) RETURNING *',
            [companyId, name, address, vat, email]
        );
        res.status(201).json(result.rows[0]);
    } catch (error) {
        console.error('Errore create customer:', error);
        res.status(500).json({ error: 'Errore nella creazione cliente' });
    }
});

// Update customer
app.put('/api/customers/:id', authenticateToken, async (req, res) => {
    const { id } = req.params;
    const { name, address, vat } = req.body;

    try {
        // Check ownership through company
        const check = await pool.query(
            'SELECT c.id FROM customers c JOIN companies co ON c.company_id = co.id WHERE c.id = $1 AND co.user_id = $2',
            [id, req.user.id]
        );
        if (check.rows.length === 0) {
            return res.status(404).json({ error: 'Cliente non trovato' });
        }

        // L'email cambia solo se la richiesta la porta: una pagina vecchia che non la manda non la cancella.
        let result;
        if (req.body.email !== undefined) {
            let email;
            try { email = customerEmail(req.body.email); } catch (e) { return res.status(400).json({ error: e.message }); }
            result = await pool.query(
                'UPDATE customers SET name = $1, address = $2, vat = $3, email = $4, updated_at = CURRENT_TIMESTAMP WHERE id = $5 RETURNING *',
                [name, address, vat, email, id]
            );
        } else {
            result = await pool.query(
                'UPDATE customers SET name = $1, address = $2, vat = $3, updated_at = CURRENT_TIMESTAMP WHERE id = $4 RETURNING *',
                [name, address, vat, id]
            );
        }
        res.json(result.rows[0]);
    } catch (error) {
        console.error('Errore update customer:', error);
        res.status(500).json({ error: 'Errore nell\'aggiornamento cliente' });
    }
});

// Delete customer
app.delete('/api/customers/:id', authenticateToken, async (req, res) => {
    const { id } = req.params;

    try {
        // Check ownership through company
        const check = await pool.query(
            'SELECT c.id FROM customers c JOIN companies co ON c.company_id = co.id WHERE c.id = $1 AND co.user_id = $2',
            [id, req.user.id]
        );
        if (check.rows.length === 0) {
            return res.status(404).json({ error: 'Cliente non trovato' });
        }

        // Set customer_id to NULL on invoices before deleting (preserve invoice history)
        await pool.query('UPDATE invoices SET customer_id = NULL WHERE customer_id = $1', [id]);
        await pool.query('DELETE FROM customers WHERE id = $1', [id]);
        res.json({ message: 'Cliente eliminato con successo' });
    } catch (error) {
        console.error('Errore delete customer:', error);
        res.status(500).json({ error: 'Errore nell\'eliminazione cliente' });
    }
});

// ============= INVOICES ROUTES =============

// Totale della fattura nella moneta base, col cambio salvato: serve alle fatture scritte in un'altra valuta.
// Se valuta e data non sono cambiate si tiene il cambio di prima. Per le aziende in EUR (Scaling), se il
// cambio non arriva la fattura si salva comunque, come sempre; per le altre no: senza cambio il registro è incompleto.
async function invoiceFx(total, cur, date, base, prev, compliance) {
    const none = { base_total: null, fx_rate: null, fx_rate_date: null, fx_source: null };
    cur = String(cur || base).trim().toUpperCase();
    // Scaling (conformità spenta): le fatture restano com'erano, senza cambio salvato.
    if (!compliance || cur === base || !/^[A-Z]{3}$/.test(cur)) return none;
    if (prev && prev.fx_rate && String(prev.currency).toUpperCase() === cur && dayOf(prev.date) === String(date || '').slice(0, 10)) {
        return { base_total: round2(parseFloat(total) * parseFloat(prev.fx_rate)), fx_rate: prev.fx_rate, fx_rate_date: dayOf(prev.fx_rate_date) || null, fx_source: prev.fx_source };
    }
    try {
        const m = await currency.convertToBase(total, cur, date, base, aiCosts.toEurRate);
        return { base_total: m.amount, fx_rate: m.fx_rate, fx_rate_date: m.fx_rate_date, fx_source: m.fx_source };
    } catch (e) {
        if (base === 'EUR') return none;
        const err = new Error('Cambio non disponibile in questo momento. Riprova tra poco.');
        err.status = 502;
        throw err;
    }
}

// Get all invoices for company
app.get('/api/companies/:companyId/invoices', authenticateToken, async (req, res) => {
    const { companyId } = req.params;

    try {
        // Check ownership
        const check = await pool.query('SELECT id FROM companies WHERE id = $1 AND user_id = $2', [companyId, req.user.id]);
        if (check.rows.length === 0) {
            return res.status(404).json({ error: 'Azienda non trovata' });
        }

        const result = await pool.query(
            'SELECT i.*, c.name as customer_name FROM invoices i LEFT JOIN customers c ON i.customer_id = c.id WHERE i.company_id = $1 AND i.deleted_at IS NULL ORDER BY i.date DESC',
            [companyId]
        );
        res.json(result.rows.map(invoicePayments.present));
    } catch (error) {
        console.error('Errore get invoices:', error);
        res.status(500).json({ error: 'Errore nel recupero fatture' });
    }
});

// Create invoice
app.post('/api/companies/:companyId/invoices', authenticateToken, async (req, res) => {
    const { companyId } = req.params;
    const { customer_id, invoice_number, date, due_date, items, subtotal, tax, total, status, notes } = req.body;

    // Validazione numerica
    if (isNaN(parseFloat(subtotal)) || isNaN(parseFloat(total))) {
        return res.status(400).json({ error: 'Subtotale e totale devono essere numeri validi' });
    }

    try {
        // Check ownership
        const company = await ownCompanyRow(companyId, req.user.id);
        if (!company) {
            return res.status(404).json({ error: 'Azienda non trovata' });
        }

        // Verifica cross-tenant: il cliente deve appartenere a un'azienda dell'utente
        if (customer_id) {
            const custCheck = await pool.query(
                'SELECT cu.id FROM customers cu JOIN companies co ON cu.company_id = co.id WHERE cu.id = $1 AND co.user_id = $2',
                [customer_id, req.user.id]
            );
            if (custCheck.rows.length === 0) {
                return res.status(403).json({ error: 'Cliente non valido' });
            }
        }

        const base = currency.normalizeCurrency(company.base_currency);
        const invCurrency = req.body.currency || base;
        const fx = await invoiceFx(total, invCurrency, date, base, null, company.compliance_enabled !== false);
        const row = await withTx(async db => {
            const result = await db.query(
                'INSERT INTO invoices (company_id, customer_id, invoice_number, date, due_date, items, subtotal, tax, total, status, notes, currency, base_total, fx_rate, fx_rate_date, fx_source) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16) RETURNING *',
                [companyId, customer_id, invoice_number, date, due_date, JSON.stringify(items), subtotal, tax, total, status, notes, invCurrency, fx.base_total, fx.fx_rate, fx.fx_rate_date, fx.fx_source]
            );
            await logChange(db, req, Number(companyId), 'invoice', result.rows[0].id, 'create', null, result.rows[0]);
            return result.rows[0];
        });
        res.status(201).json(invoicePayments.present(row));
    } catch (error) {
        if (error.status) return res.status(error.status).json({ error: error.message });
        console.error('Errore create invoice:', error);
        res.status(500).json({ error: 'Errore nella creazione fattura' });
    }
});

// Update invoice
app.put('/api/invoices/:id', authenticateToken, async (req, res) => {
    const { id } = req.params;
    const { customer_id, invoice_number, date, due_date, items, subtotal, tax, total, status, notes } = req.body;

    // Validazione numerica
    if (isNaN(parseFloat(subtotal)) || isNaN(parseFloat(total))) {
        return res.status(400).json({ error: 'Subtotale e totale devono essere numeri validi' });
    }

    try {
        // Check ownership
        const check = await pool.query(
            'SELECT i.*, co.base_currency AS _base, co.compliance_enabled AS _compliance FROM invoices i JOIN companies co ON i.company_id = co.id WHERE i.id = $1 AND co.user_id = $2 AND i.deleted_at IS NULL',
            [id, req.user.id]
        );
        if (check.rows.length === 0) {
            return res.status(404).json({ error: 'Fattura non trovata' });
        }
        const prev = check.rows[0];
        const base = currency.normalizeCurrency(prev._base);
        const invCurrency = req.body.currency || base;
        const fx = await invoiceFx(total, invCurrency, date, base, prev, prev._compliance !== false);

        const row = await withTx(async db => {
            const result = await db.query(
                'UPDATE invoices SET customer_id = $1, invoice_number = $2, date = $3, due_date = $4, items = $5, subtotal = $6, tax = $7, total = $8, status = $9, notes = $10, currency = $11, base_total = $12, fx_rate = $13, fx_rate_date = $14, fx_source = $15, updated_at = CURRENT_TIMESTAMP WHERE id = $16 RETURNING *',
                [customer_id, invoice_number, date, due_date, JSON.stringify(items), subtotal, tax, total, status, notes, invCurrency, fx.base_total, fx.fx_rate, fx.fx_rate_date, fx.fx_source, id]
            );
            await logChange(db, req, prev.company_id, 'invoice', prev.id, 'update', prev, result.rows[0]);
            return result.rows[0];
        });
        res.json(invoicePayments.present(row));
    } catch (error) {
        if (error.status) return res.status(error.status).json({ error: error.message });
        console.error('Errore update invoice:', error);
        res.status(500).json({ error: 'Errore nell\'aggiornamento fattura' });
    }
});

// Spunta «Pagata». Corpo: { paid: true|false, paid_date?: 'YYYY-MM-DD' }. Senza data vale oggi (ora italiana);
// una fattura già pagata e risegnata senza data resta com'è. La modifica della fattura non tocca la spunta.
app.put('/api/invoices/:id/paid', authenticateToken, async (req, res) => {
    const { id } = req.params;
    const input = invoicePayments.parseInput(req.body, withdrawals.dayInRome(new Date()));
    if (input.error) return res.status(400).json({ error: input.error });

    try {
        const check = await pool.query(
            'SELECT i.id FROM invoices i JOIN companies co ON i.company_id = co.id WHERE i.id = $1 AND co.user_id = $2 AND i.deleted_at IS NULL',
            [id, req.user.id]
        );
        if (check.rows.length === 0) {
            return res.status(404).json({ error: 'Fattura non trovata' });
        }
        const row = await withTx(db => invoicePayments.setPaid(db, {
            id, userId: req.user.id, paid: input.paid, paid_date: input.paid_date, dateGiven: !!req.body.paid_date
        }));
        if (!row) return res.status(404).json({ error: 'Fattura non trovata' });
        res.json(row);
    } catch (error) {
        console.error('Errore spunta fattura:', error);
        res.status(500).json({ error: 'Errore nel salvare il pagamento' });
    }
});

// Promemoria «fatture da fare»: i clienti tolti dal suggerimento del mese (invoice-reminders.js).
// Il suggerimento e la previsione si calcolano nella pagina, dalle fatture dell'azienda.
app.get('/api/companies/:companyId/invoice-reminders', authenticateToken, async (req, res) => {
    try {
        const companyId = Number(req.params.companyId);
        if (!(await ownCompany(companyId, req.user.id))) return res.status(404).json({ error: 'Azienda non trovata' });
        const month = withdrawals.dayInRome(new Date()).slice(0, 7);
        res.json({ month, skips: await invoiceReminders.list(pool, companyId, month) });
    } catch (error) {
        console.error('Errore promemoria fatture:', error);
        res.status(500).json({ error: 'Errore nel recupero dei promemoria' });
    }
});

app.post('/api/companies/:companyId/invoice-reminders/skips', authenticateToken, async (req, res) => {
    const input = invoiceReminders.parseSkip(req.body);
    if (input.error) return res.status(400).json({ error: input.error });
    try {
        const companyId = Number(req.params.companyId);
        if (!(await ownCompany(companyId, req.user.id))) return res.status(404).json({ error: 'Azienda non trovata' });
        const row = await withTx(db => invoiceReminders.add(db, { companyId, userId: req.user.id, customerId: input.customer_id, month: input.month }));
        if (!row) return res.status(404).json({ error: 'Cliente non trovato' });
        res.json(row);
    } catch (error) {
        console.error('Errore togli dal promemoria:', error);
        res.status(500).json({ error: 'Errore nel salvare il promemoria' });
    }
});

app.delete('/api/companies/:companyId/invoice-reminders/skips/:id', authenticateToken, async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) return res.status(404).json({ error: 'Non trovato' });
    try {
        const companyId = Number(req.params.companyId);
        if (!(await ownCompany(companyId, req.user.id))) return res.status(404).json({ error: 'Azienda non trovata' });
        const row = await withTx(db => invoiceReminders.remove(db, { companyId, userId: req.user.id, id }));
        if (!row) return res.status(404).json({ error: 'Non trovato' });
        res.json(row);
    } catch (error) {
        console.error('Errore rimetti nel promemoria:', error);
        res.status(500).json({ error: 'Errore nel salvare il promemoria' });
    }
});

// Delete invoice. La fattura NON viene cancellata davvero (deleted_at): resta nel registro per l'IRS,
// e una fattura già inviata non si può togliere nemmeno dal database (trigger).
app.delete('/api/invoices/:id', authenticateToken, async (req, res) => {
    const { id } = req.params;

    try {
        // Check ownership
        const check = await pool.query(
            'SELECT i.id, i.company_id FROM invoices i JOIN companies co ON i.company_id = co.id WHERE i.id = $1 AND co.user_id = $2 AND i.deleted_at IS NULL',
            [id, req.user.id]
        );
        if (check.rows.length === 0) {
            return res.status(404).json({ error: 'Fattura non trovata' });
        }
        const companyId = check.rows[0].company_id;

        await withTx(async db => {
            const sent = await db.query('SELECT 1 FROM sent_emails WHERE invoice_id = $1 AND company_id = $2 LIMIT 1', [id, companyId]);
            // Set invoice_id to NULL on reminders before deleting (preserve reminder history)
            await db.query('UPDATE reminders SET invoice_id = NULL WHERE invoice_id = $1', [id]);
            // Togli le spese-rimborso automatiche delle note collegate (cancellazione morbida) e riporta le note "in sospeso"
            await softDeleteRows(db, req, 'expenses', 'expense', 'expense_note_id IN (SELECT id FROM expense_notes WHERE invoice_id = $1)', [id]);
            const notes = await db.query('SELECT * FROM expense_notes WHERE invoice_id = $1 AND deleted_at IS NULL', [id]);
            for (const note of notes.rows) {
                const upd = await db.query('UPDATE expense_notes SET completed = FALSE, invoice_id = NULL WHERE id = $1 RETURNING *', [note.id]);
                await logChange(db, req, companyId, 'expense_note', note.id, 'update', note, upd.rows[0]);
            }
            await softDeleteRows(db, req, 'invoices', 'invoice', 'id = $1', [id], { afterExtra: { was_sent: sent.rows.length > 0 } });
        });
        res.json({ message: 'Fattura eliminata con successo' });
    } catch (error) {
        console.error('Errore delete invoice:', error);
        res.status(500).json({ error: 'Errore nell\'eliminazione fattura' });
    }
});

// ============= EXPENSES ROUTES =============

// Get all expenses for company
app.get('/api/companies/:companyId/expenses', authenticateToken, async (req, res) => {
    const { companyId } = req.params;

    try {
        // Check ownership
        const check = await pool.query('SELECT id, name FROM companies WHERE id = $1 AND user_id = $2', [companyId, req.user.id]);
        if (check.rows.length === 0) {
            return res.status(404).json({ error: 'Azienda non trovata' });
        }

        // Aggiorna le voci automatiche delle spese API (OpenAI/Gemini), al massimo una volta l'ora
        await aiCosts.syncIfStale(pool, check.rows[0]);
        // Materializza le spese ricorrenti attive (crea le righe dei mesi mancanti)
        try { await recurring.materialize(pool, companyId, new Date(), aiCosts.toEurRate); }
        catch (e) { console.error('Errore materializzazione ricorrenti:', e.message); }

        const result = await pool.query(
            'SELECT * FROM expenses WHERE company_id = $1 AND deleted_at IS NULL ORDER BY date DESC',
            [companyId]
        );
        res.json(result.rows);
    } catch (error) {
        console.error('Errore get expenses:', error);
        res.status(500).json({ error: 'Errore nel recupero spese' });
    }
});

// Create expense
app.post('/api/companies/:companyId/expenses', authenticateToken, async (req, res) => {
    const { companyId } = req.params;
    const { description, amount, category, date, notes } = req.body;
    const account = recurring.cleanAccount(req.body.account);

    if (!description || !description.trim()) {
        return res.status(400).json({ error: 'La descrizione è obbligatoria' });
    }
    if (isNaN(parseFloat(amount)) || parseFloat(amount) < 0) {
        return res.status(400).json({ error: 'L\'importo deve essere un numero valido' });
    }

    try {
        // Check ownership
        const company = await ownCompanyRow(companyId, req.user.id);
        if (!company) {
            return res.status(404).json({ error: 'Azienda non trovata' });
        }

        // `amount` è nella moneta base dell'azienda; la cifra scritta in un'altra valuta resta in amount_original.
        let money;
        try { money = await currency.toBaseAmount(amount, req.body.currency, date, company.base_currency, aiCosts.toEurRate); }
        catch (e) { return res.status(502).json({ error: 'Cambio euro/dollaro non disponibile in questo momento. Riprova tra poco.' }); }
        const row = await withTx(async db => {
            const result = await db.query(
                'INSERT INTO expenses (company_id, description, amount, category, date, notes, account, currency, amount_original, link, fx_rate, fx_rate_date, fx_source) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) RETURNING *',
                [companyId, description, money.amount, category, date, notes, account, money.currency, money.original, recurring.cleanLink(req.body.link), money.fx_rate, money.fx_rate_date, money.fx_source]
            );
            await logChange(db, req, Number(companyId), 'expense', result.rows[0].id, 'create', null, result.rows[0]);
            return result.rows[0];
        });
        res.status(201).json(row);
    } catch (error) {
        console.error('Errore create expense:', error);
        res.status(500).json({ error: 'Errore nella creazione spesa' });
    }
});

// Update expense
app.put('/api/expenses/:id', authenticateToken, async (req, res) => {
    const { id } = req.params;
    const { description, amount, category, date, notes } = req.body;

    if (isNaN(parseFloat(amount)) || parseFloat(amount) < 0) {
        return res.status(400).json({ error: 'L\'importo deve essere un numero valido' });
    }

    try {
        // Check ownership
        const check = await pool.query(
            'SELECT e.*, co.base_currency AS _base FROM expenses e JOIN companies co ON e.company_id = co.id WHERE e.id = $1 AND co.user_id = $2 AND e.deleted_at IS NULL',
            [id, req.user.id]
        );
        if (check.rows.length === 0) {
            return res.status(404).json({ error: 'Spesa non trovata' });
        }
        const prev = check.rows[0];

        // La valuta cambia solo se la richiesta la porta: senza, la cifra è nella valuta che la spesa ha già.
        let money;
        try {
            money = await currency.toBaseAmount(amount, req.body.currency !== undefined ? req.body.currency : prev.currency, date, prev._base, aiCosts.toEurRate);
        } catch (e) { return res.status(502).json({ error: 'Cambio euro/dollaro non disponibile in questo momento. Riprova tra poco.' }); }

        const saved = await withTx(async db => {
            // Il conto cambia solo se la richiesta lo porta: una pagina vecchia che non lo manda non lo cancella.
            const result = req.body.account !== undefined
                ? await db.query(
                    'UPDATE expenses SET description = $1, amount = $2, category = $3, date = $4, notes = $5, account = $6, currency = $7, amount_original = $8, fx_rate = $9, fx_rate_date = $10, fx_source = $11, updated_at = CURRENT_TIMESTAMP WHERE id = $12 RETURNING *',
                    [description, money.amount, category, date, notes, recurring.cleanAccount(req.body.account), money.currency, money.original, money.fx_rate, money.fx_rate_date, money.fx_source, id])
                : await db.query(
                    'UPDATE expenses SET description = $1, amount = $2, category = $3, date = $4, notes = $5, currency = $6, amount_original = $7, fx_rate = $8, fx_rate_date = $9, fx_source = $10, updated_at = CURRENT_TIMESTAMP WHERE id = $11 RETURNING *',
                    [description, money.amount, category, date, notes, money.currency, money.original, money.fx_rate, money.fx_rate_date, money.fx_source, id]);
            let row = result.rows[0];
            // Il sito cambia solo se la richiesta lo porta; vuoto o non valido lo toglie.
            if (req.body.link !== undefined) {
                const linked = await db.query('UPDATE expenses SET link = $1 WHERE id = $2 RETURNING *', [recurring.cleanLink(req.body.link), id]);
                row = linked.rows[0] || row;
            }
            // Voce di una regola variabile: salvarla vuol dire confermare la cifra del mese.
            try {
                const done = await recurring.afterExpenseSaved(db, row);
                if (done.confirmed) row = Object.assign({}, row, { amount_confirmed: true });
            } catch (e) { console.error('Errore conferma voce variabile:', e.message); }
            await logChange(db, req, prev.company_id, 'expense', prev.id, 'update', prev, row);
            return row;
        });
        res.json(saved);
    } catch (error) {
        console.error('Errore update expense:', error);
        res.status(500).json({ error: 'Errore nell\'aggiornamento spesa' });
    }
});

// Delete expense (cancellazione morbida: la riga resta, nascosta, e lo storico la ricorda)
app.delete('/api/expenses/:id', authenticateToken, async (req, res) => {
    const { id } = req.params;

    try {
        // Check ownership
        const check = await pool.query(
            'SELECT e.id FROM expenses e JOIN companies co ON e.company_id = co.id WHERE e.id = $1 AND co.user_id = $2 AND e.deleted_at IS NULL',
            [id, req.user.id]
        );
        if (check.rows.length === 0) {
            return res.status(404).json({ error: 'Spesa non trovata' });
        }

        await withTx(db => softDeleteRows(db, req, 'expenses', 'expense', 'id = $1', [id]));
        res.json({ message: 'Spesa eliminata con successo' });
    } catch (error) {
        console.error('Errore delete expense:', error);
        res.status(500).json({ error: 'Errore nell\'eliminazione spesa' });
    }
});

// ============= SPESE RICORRENTI (regole) =============

const PERIOD_RE = /^\d{4}-(0[1-9]|1[0-2])$/;

// Controlla che la regola appartenga a un'azienda dell'utente. Ritorna la riga o null.
async function ownRecurringRule(ruleId, userId) {
    const r = await pool.query(
        `SELECT rr.* FROM recurring_rules rr JOIN companies co ON rr.company_id = co.id
         WHERE rr.id = $1 AND co.user_id = $2`,
        [ruleId, userId]
    );
    return r.rows[0] || null;
}

// Lista regole di un'azienda
app.get('/api/companies/:companyId/recurring', authenticateToken, async (req, res) => {
    const { companyId } = req.params;
    try {
        const check = await pool.query('SELECT id FROM companies WHERE id = $1 AND user_id = $2', [companyId, req.user.id]);
        if (check.rows.length === 0) return res.status(404).json({ error: 'Azienda non trovata' });
        const result = await pool.query(
            'SELECT * FROM recurring_rules WHERE company_id = $1 ORDER BY active DESC, name',
            [companyId]
        );
        res.json(result.rows);
    } catch (error) {
        console.error('Errore get ricorrenti:', error);
        res.status(500).json({ error: 'Errore nel recupero delle ricorrenti' });
    }
});

// Crea una regola ricorrente
app.post('/api/companies/:companyId/recurring', authenticateToken, async (req, res) => {
    const { companyId } = req.params;
    const { name, amount, category, frequency, day_of_month, start_period, end_period } = req.body;

    if (!name || !name.trim()) return res.status(400).json({ error: 'Il nome è obbligatorio' });
    if (isNaN(parseFloat(amount)) || parseFloat(amount) < 0) return res.status(400).json({ error: 'L\'importo deve essere un numero valido' });
    const freq = frequency === 'yearly' ? 'yearly' : 'monthly';
    const day = Math.min(Math.max(parseInt(day_of_month) || 1, 1), 31);
    const start = PERIOD_RE.test(start_period) ? start_period : recurring.currentPeriod();
    const end = end_period && PERIOD_RE.test(end_period) ? end_period : null;
    if (end && end < start) return res.status(400).json({ error: 'La fine non può precedere l\'inizio' });
    const account = recurring.cleanAccount(req.body.account);
    const costType = recurring.normalizeCostType(req.body.cost_type);
    const link = recurring.cleanLink(req.body.link);

    try {
        const company = await ownCompanyRow(companyId, req.user.id);
        if (!company) return res.status(404).json({ error: 'Azienda non trovata' });

        // Senza valuta nella richiesta, la regola è nella moneta base dell'azienda.
        const ruleCurrency = currency.normalizeCurrency(req.body.currency, currency.normalizeCurrency(company.base_currency));
        const row = await withTx(async db => {
            const result = await db.query(
                `INSERT INTO recurring_rules (company_id, name, amount, category, frequency, day_of_month, start_period, end_period, account, cost_type, link, currency)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING *`,
                [companyId, name.trim(), amount, category || null, freq, day, start, end, account, costType, link, ruleCurrency]
            );
            await logChange(db, req, Number(companyId), 'recurring_rule', result.rows[0].id, 'create', null, result.rows[0]);
            return result.rows[0];
        });
        // Materializza subito le voci dei mesi già dovuti, così compaiono senza aspettare
        try { await recurring.materialize(pool, companyId, new Date(), aiCosts.toEurRate); } catch (e) { console.error('Materializzazione post-create:', e.message); }
        res.status(201).json(row);
    } catch (error) {
        console.error('Errore create ricorrente:', error);
        res.status(500).json({ error: 'Errore nella creazione della regola' });
    }
});

// Modifica una regola (nome/importo/categoria/giorno/frequenza/fine).
// Nota: i mesi già materializzati NON cambiano (storico vero); vale solo per i mesi nuovi.
app.put('/api/recurring/:id', authenticateToken, async (req, res) => {
    const { id } = req.params;
    try {
        const rule = await ownRecurringRule(id, req.user.id);
        if (!rule) return res.status(404).json({ error: 'Regola non trovata' });

        const name = req.body.name != null && req.body.name.trim() ? req.body.name.trim() : rule.name;
        const amount = !isNaN(parseFloat(req.body.amount)) && parseFloat(req.body.amount) >= 0 ? req.body.amount : rule.amount;
        const category = req.body.category !== undefined ? (req.body.category || null) : rule.category;
        const frequency = req.body.frequency === 'yearly' ? 'yearly' : (req.body.frequency === 'monthly' ? 'monthly' : rule.frequency);
        const day = req.body.day_of_month != null ? Math.min(Math.max(parseInt(req.body.day_of_month) || 1, 1), 31) : rule.day_of_month;
        let end = rule.end_period;
        if (req.body.end_period !== undefined) {
            end = req.body.end_period && PERIOD_RE.test(req.body.end_period) ? req.body.end_period : null;
            if (end && end < rule.start_period) return res.status(400).json({ error: 'La fine non può precedere l\'inizio' });
        }

        // Conto e tipo cambiano solo se la richiesta li porta. Valgono per i mesi nuovi, come l'importo.
        const account = req.body.account !== undefined ? recurring.cleanAccount(req.body.account) : (rule.account || null);
        const costType = recurring.normalizeCostType(req.body.cost_type, recurring.normalizeCostType(rule.cost_type));
        // Il link cambia solo se la richiesta lo porta; vuoto o non valido lo toglie.
        const link = req.body.link !== undefined ? recurring.cleanLink(req.body.link) : (rule.link || null);

        const row = await withTx(async db => {
            const result = await db.query(
                `UPDATE recurring_rules SET name=$1, amount=$2, category=$3, frequency=$4, day_of_month=$5, end_period=$6,
                        account=$7, cost_type=$8, link=$9, currency=$10, updated_at=CURRENT_TIMESTAMP
                 WHERE id=$11 RETURNING *`,
                [name, amount, category, frequency, day, end, account, costType, link,
                 // Come l'importo, la valuta vale per i mesi nuovi; senza, resta quella di prima.
                 currency.normalizeCurrency(req.body.currency, currency.normalizeCurrency(rule.currency)), id]
            );
            await logChange(db, req, rule.company_id, 'recurring_rule', rule.id, 'update', rule, result.rows[0]);
            return result.rows[0];
        });
        res.json(row);
    } catch (error) {
        console.error('Errore update ricorrente:', error);
        res.status(500).json({ error: 'Errore nell\'aggiornamento della regola' });
    }
});

// Interrompi una regola: mette la fine (default: mese corrente). Lo storico resta.
app.post('/api/recurring/:id/stop', authenticateToken, async (req, res) => {
    const { id } = req.params;
    try {
        const rule = await ownRecurringRule(id, req.user.id);
        if (!rule) return res.status(404).json({ error: 'Regola non trovata' });
        const period = PERIOD_RE.test(req.body?.period) ? req.body.period : recurring.currentPeriod();
        const end = period < rule.start_period ? rule.start_period : period;
        const row = await withTx(async db => {
            const result = await db.query(
                `UPDATE recurring_rules SET end_period=$1, updated_at=CURRENT_TIMESTAMP WHERE id=$2 RETURNING *`,
                [end, id]
            );
            await logChange(db, req, rule.company_id, 'recurring_rule', rule.id, 'update', rule, result.rows[0]);
            return result.rows[0];
        });
        res.json(row);
    } catch (error) {
        console.error('Errore stop ricorrente:', error);
        res.status(500).json({ error: 'Errore nell\'interruzione della regola' });
    }
});

// Elimina una regola. Di default lo storico resta; con ?withHistory=true toglie anche le voci generate
// (cancellazione morbida: restano nel registro, nascoste). La regola stessa è nello storico delle modifiche.
app.delete('/api/recurring/:id', authenticateToken, async (req, res) => {
    const { id } = req.params;
    try {
        const rule = await ownRecurringRule(id, req.user.id);
        if (!rule) return res.status(404).json({ error: 'Regola non trovata' });
        await withTx(async db => {
            if (req.query.withHistory === 'true') {
                await softDeleteRows(db, req, 'expenses', 'expense', 'company_id = $1 AND auto_source = $2', [rule.company_id, `rule:${id}`]);
            }
            await db.query('DELETE FROM recurring_rules WHERE id = $1', [id]);
            await logChange(db, req, rule.company_id, 'recurring_rule', rule.id, 'delete', rule, null);
        });
        res.json({ message: 'Regola eliminata', historyRemoved: req.query.withHistory === 'true' });
    } catch (error) {
        console.error('Errore delete ricorrente:', error);
        res.status(500).json({ error: 'Errore nell\'eliminazione della regola' });
    }
});

// Ricorrenze ammesse per le scadenze. Qualsiasi altra cosa arrivi ripiega su 'once'.
const RECURRENCES = ['once', 'weekly', 'monthly', 'yearly'];
function normalizeRecurrence(value) {
    return RECURRENCES.includes(value) ? value : 'once';
}

// ============= REMINDERS ROUTES =============

// Get all reminders for company
app.get('/api/companies/:companyId/reminders', authenticateToken, async (req, res) => {
    const { companyId } = req.params;

    try {
        // Check ownership
        const check = await pool.query('SELECT id FROM companies WHERE id = $1 AND user_id = $2', [companyId, req.user.id]);
        if (check.rows.length === 0) {
            return res.status(404).json({ error: 'Azienda non trovata' });
        }

        const result = await pool.query(
            `SELECT id, company_id, invoice_id, title, description,
                    TO_CHAR(due_date, 'YYYY-MM-DD') AS due_date,
                    COALESCE(recurrence, 'once') AS recurrence,
                    completed, created_at, updated_at
             FROM reminders WHERE company_id = $1 ORDER BY due_date ASC`,
            [companyId]
        );
        res.json(result.rows);
    } catch (error) {
        console.error('Errore get reminders:', error);
        res.status(500).json({ error: 'Errore nel recupero promemoria' });
    }
});

// Create reminder
app.post('/api/companies/:companyId/reminders', authenticateToken, async (req, res) => {
    const { companyId } = req.params;
    const { invoice_id, title, description, due_date, completed, recurrence } = req.body;

    try {
        // Check ownership
        const check = await pool.query('SELECT id FROM companies WHERE id = $1 AND user_id = $2', [companyId, req.user.id]);
        if (check.rows.length === 0) {
            return res.status(404).json({ error: 'Azienda non trovata' });
        }

        // Verifica cross-tenant: la fattura collegata deve appartenere all'utente
        if (invoice_id) {
            const invCheck = await pool.query(
                'SELECT i.id FROM invoices i JOIN companies co ON i.company_id = co.id WHERE i.id = $1 AND co.user_id = $2 AND i.deleted_at IS NULL',
                [invoice_id, req.user.id]
            );
            if (invCheck.rows.length === 0) {
                return res.status(403).json({ error: 'Fattura non valida' });
            }
        }

        const result = await pool.query(
            `INSERT INTO reminders (company_id, invoice_id, title, description, due_date, completed, recurrence)
             VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING *`,
            [companyId, invoice_id, title, description, due_date, completed || false, normalizeRecurrence(recurrence)]
        );
        res.status(201).json(result.rows[0]);
    } catch (error) {
        console.error('Errore create reminder:', error);
        res.status(500).json({ error: 'Errore nella creazione promemoria' });
    }
});

// Update reminder
app.put('/api/reminders/:id', authenticateToken, async (req, res) => {
    const { id } = req.params;
    const { title, description, due_date, completed, recurrence } = req.body;

    try {
        // Check ownership
        const check = await pool.query(
            'SELECT r.id FROM reminders r JOIN companies co ON r.company_id = co.id WHERE r.id = $1 AND co.user_id = $2',
            [id, req.user.id]
        );
        if (check.rows.length === 0) {
            return res.status(404).json({ error: 'Promemoria non trovato' });
        }

        const result = await pool.query(
            `UPDATE reminders SET
                title = COALESCE($1, title),
                description = COALESCE($2, description),
                due_date = COALESCE($3::date, due_date),
                completed = COALESCE($4, completed),
                recurrence = COALESCE($5, recurrence),
                updated_at = CURRENT_TIMESTAMP
             WHERE id = $6 RETURNING *`,
            [
                title !== undefined ? title : null,
                description !== undefined ? description : null,
                due_date !== undefined ? due_date : null,
                completed !== undefined ? completed : null,
                recurrence !== undefined ? normalizeRecurrence(recurrence) : null,
                id
            ]
        );
        res.json(result.rows[0]);
    } catch (error) {
        console.error('Errore update reminder:', error);
        res.status(500).json({ error: 'Errore nell\'aggiornamento promemoria' });
    }
});

// Delete reminder
app.delete('/api/reminders/:id', authenticateToken, async (req, res) => {
    const { id } = req.params;

    try {
        // Check ownership
        const check = await pool.query(
            'SELECT r.id FROM reminders r JOIN companies co ON r.company_id = co.id WHERE r.id = $1 AND co.user_id = $2',
            [id, req.user.id]
        );
        if (check.rows.length === 0) {
            return res.status(404).json({ error: 'Promemoria non trovato' });
        }

        await pool.query('DELETE FROM reminders WHERE id = $1', [id]);
        res.json({ message: 'Promemoria eliminato con successo' });
    } catch (error) {
        console.error('Errore delete reminder:', error);
        res.status(500).json({ error: 'Errore nell\'eliminazione promemoria' });
    }
});

// ============= NOTES ROUTES =============

// Le colonne DATE escono come testo: il driver pg le convertirebbe in Date a
// mezzanotte locale, che serializzata in UTC puo' risultare il giorno prima.
const NOTE_COLUMNS = `id, company_id, title, body,
    TO_CHAR(due_date, 'YYYY-MM-DD') AS due_date,
    done, done_at,
    TO_CHAR(snoozed_until, 'YYYY-MM-DD') AS snoozed_until,
    created_at, updated_at`;

// Get all notes for company
app.get('/api/companies/:companyId/notes', authenticateToken, async (req, res) => {
    const { companyId } = req.params;

    try {
        const check = await pool.query('SELECT id FROM companies WHERE id = $1 AND user_id = $2', [companyId, req.user.id]);
        if (check.rows.length === 0) {
            return res.status(404).json({ error: 'Azienda non trovata' });
        }

        const result = await pool.query(
            `SELECT ${NOTE_COLUMNS} FROM notes WHERE company_id = $1 ORDER BY due_date ASC`,
            [companyId]
        );
        res.json(result.rows);
    } catch (error) {
        console.error('Errore get notes:', error);
        res.status(500).json({ error: 'Errore nel recupero note' });
    }
});

// Create note
app.post('/api/companies/:companyId/notes', authenticateToken, async (req, res) => {
    const { companyId } = req.params;
    const { title, body, due_date } = req.body;

    if (!title || !String(title).trim()) {
        return res.status(400).json({ error: 'Il titolo e\' obbligatorio' });
    }
    if (!due_date || !/^\d{4}-\d{2}-\d{2}$/.test(String(due_date))) {
        return res.status(400).json({ error: 'Data di scadenza non valida' });
    }

    try {
        const check = await pool.query('SELECT id FROM companies WHERE id = $1 AND user_id = $2', [companyId, req.user.id]);
        if (check.rows.length === 0) {
            return res.status(404).json({ error: 'Azienda non trovata' });
        }

        const result = await pool.query(
            `INSERT INTO notes (company_id, title, body, due_date)
             VALUES ($1, $2, $3, $4) RETURNING ${NOTE_COLUMNS}`,
            [companyId, String(title).trim().slice(0, 255), body || null, due_date]
        );
        res.status(201).json(result.rows[0]);
    } catch (error) {
        console.error('Errore create note:', error);
        res.status(500).json({ error: 'Errore nella creazione nota' });
    }
});

// Update note (modifica, "Fatto", rinvio)
app.put('/api/notes/:id', authenticateToken, async (req, res) => {
    const { id } = req.params;
    const { title, body, due_date, done, snoozed_until } = req.body;

    try {
        const check = await pool.query(
            'SELECT n.id FROM notes n JOIN companies co ON n.company_id = co.id WHERE n.id = $1 AND co.user_id = $2',
            [id, req.user.id]
        );
        if (check.rows.length === 0) {
            return res.status(404).json({ error: 'Nota non trovata' });
        }

        if (title !== undefined && !String(title).trim()) {
            return res.status(400).json({ error: 'Il titolo e\' obbligatorio' });
        }
        if (due_date !== undefined && due_date !== null && !/^\d{4}-\d{2}-\d{2}$/.test(String(due_date))) {
            return res.status(400).json({ error: 'Data di scadenza non valida' });
        }
        if (snoozed_until !== undefined && snoozed_until !== null && !/^\d{4}-\d{2}-\d{2}$/.test(String(snoozed_until))) {
            return res.status(400).json({ error: 'Data di rinvio non valida' });
        }

        // COALESCE: i campi non inviati restano com'erano.
        // done_at segue done: si valorizza quando si chiude, si azzera quando si riapre.
        const result = await pool.query(
            `UPDATE notes SET
                title = COALESCE($1, title),
                body = COALESCE($2, body),
                due_date = COALESCE($3::date, due_date),
                done = COALESCE($4, done),
                done_at = CASE
                    WHEN $4 IS TRUE AND done IS NOT TRUE THEN CURRENT_TIMESTAMP
                    WHEN $4 IS FALSE THEN NULL
                    ELSE done_at END,
                snoozed_until = CASE WHEN $5::text = '' THEN NULL ELSE COALESCE($5::text::date, snoozed_until) END,
                updated_at = CURRENT_TIMESTAMP
             WHERE id = $6 RETURNING ${NOTE_COLUMNS}`,
            [
                title !== undefined ? String(title).trim().slice(0, 255) : null,
                body !== undefined ? body : null,
                due_date !== undefined ? due_date : null,
                done !== undefined ? done : null,
                snoozed_until === null ? '' : (snoozed_until !== undefined ? snoozed_until : null),
                id
            ]
        );
        res.json(result.rows[0]);
    } catch (error) {
        console.error('Errore update note:', error);
        res.status(500).json({ error: 'Errore nell\'aggiornamento nota' });
    }
});

// Delete note
app.delete('/api/notes/:id', authenticateToken, async (req, res) => {
    const { id } = req.params;

    try {
        const check = await pool.query(
            'SELECT n.id FROM notes n JOIN companies co ON n.company_id = co.id WHERE n.id = $1 AND co.user_id = $2',
            [id, req.user.id]
        );
        if (check.rows.length === 0) {
            return res.status(404).json({ error: 'Nota non trovata' });
        }

        await pool.query('DELETE FROM notes WHERE id = $1', [id]);
        res.json({ message: 'Nota eliminata con successo' });
    } catch (error) {
        console.error('Errore delete note:', error);
        res.status(500).json({ error: 'Errore nell\'eliminazione nota' });
    }
});

// ============= EXPENSE NOTES (RIMBORSI) ROUTES =============

// Get all expense notes for company
app.get('/api/companies/:companyId/expense-notes', authenticateToken, async (req, res) => {
    const { companyId } = req.params;
    try {
        const check = await pool.query('SELECT id FROM companies WHERE id = $1 AND user_id = $2', [companyId, req.user.id]);
        if (check.rows.length === 0) {
            return res.status(404).json({ error: 'Azienda non trovata' });
        }
        const result = await pool.query(
            `SELECT n.*, COALESCE(r.cnt, 0)::int AS receipts_count
             FROM expense_notes n
             LEFT JOIN (SELECT expense_note_id, COUNT(*) AS cnt FROM expense_note_receipts WHERE deleted_at IS NULL GROUP BY expense_note_id) r
               ON r.expense_note_id = n.id
             WHERE n.company_id = $1 AND n.deleted_at IS NULL
             ORDER BY n.created_at DESC`,
            [companyId]
        );
        res.json(result.rows);
    } catch (error) {
        console.error('Errore get expense notes:', error);
        res.status(500).json({ error: 'Errore nel recupero note spese' });
    }
});

// Create expense note
app.post('/api/companies/:companyId/expense-notes', authenticateToken, async (req, res) => {
    const { companyId } = req.params;
    const { description, amount, action_type, customer_name, date, notes } = req.body;
    try {
        const check = await pool.query('SELECT id FROM companies WHERE id = $1 AND user_id = $2', [companyId, req.user.id]);
        if (check.rows.length === 0) {
            return res.status(404).json({ error: 'Azienda non trovata' });
        }
        const row = await withTx(async db => {
            const result = await db.query(
                'INSERT INTO expense_notes (company_id, description, amount, action_type, customer_name, date, notes, completed) VALUES ($1, $2, $3, $4, $5, $6, $7, FALSE) RETURNING *',
                [companyId, description, amount, action_type || 'reimburse', customer_name, date, notes]
            );
            await logChange(db, req, Number(companyId), 'expense_note', result.rows[0].id, 'create', null, result.rows[0]);
            return result.rows[0];
        });
        res.status(201).json(row);
    } catch (error) {
        console.error('Errore create expense note:', error);
        res.status(500).json({ error: 'Errore nella creazione nota spesa' });
    }
});

// Update expense note
app.put('/api/expense-notes/:id', authenticateToken, async (req, res) => {
    const { id } = req.params;
    const { description, amount, action_type, customer_name, date, notes, completed, invoice_id } = req.body;
    try {
        const check = await pool.query(
            'SELECT n.* FROM expense_notes n JOIN companies co ON n.company_id = co.id WHERE n.id = $1 AND co.user_id = $2 AND n.deleted_at IS NULL',
            [id, req.user.id]
        );
        if (check.rows.length === 0) {
            return res.status(404).json({ error: 'Nota spesa non trovata' });
        }
        const prev = check.rows[0];
        // Verifica cross-tenant: la fattura collegata deve appartenere all'utente
        if (invoice_id) {
            const invCheck = await pool.query(
                'SELECT i.id FROM invoices i JOIN companies co ON i.company_id = co.id WHERE i.id = $1 AND co.user_id = $2 AND i.deleted_at IS NULL',
                [invoice_id, req.user.id]
            );
            if (invCheck.rows.length === 0) {
                return res.status(403).json({ error: 'Fattura non valida' });
            }
        }
        const note = await withTx(async db => {
            const result = await db.query(
                'UPDATE expense_notes SET description = $1, amount = $2, action_type = $3, customer_name = $4, date = $5, notes = $6, completed = $7, invoice_id = $8, updated_at = CURRENT_TIMESTAMP WHERE id = $9 RETURNING *',
                [description, amount, action_type, customer_name, date, notes, completed, invoice_id !== undefined ? invoice_id : null, id]
            );
            await logChange(db, req, prev.company_id, 'expense_note', prev.id, 'update', prev, result.rows[0]);
            // Sincronizza la voce di spesa automatica collegata alla nota
            await syncReimbursementExpense(db, req, result.rows[0]);
            return result.rows[0];
        });

        res.json(note);
    } catch (error) {
        console.error('Errore update expense note:', error);
        res.status(500).json({ error: 'Errore nell\'aggiornamento nota spesa' });
    }
});

// Crea/aggiorna/elimina la voce di spesa automatica per una nota fatturata.
// Gira dentro la transazione della nota; un errore qui non blocca il salvataggio della nota (come prima).
async function syncReimbursementExpense(db, req, note) {
    try {
        await db.query('SAVEPOINT sync_reimbursement');
        if (note.completed && note.action_type === 'invoice' && note.invoice_id) {
            // Scope alla company della nota: evita di leggere il numero fattura di un altro tenant
            const invRes = await db.query('SELECT invoice_number FROM invoices WHERE id = $1 AND company_id = $2 AND deleted_at IS NULL', [note.invoice_id, note.company_id]);
            const invNum = invRes.rows[0] ? invRes.rows[0].invoice_number : note.invoice_id;
            const desc = ('Spese rimborsate Fatt. #' + invNum + ' - ' + note.description).substring(0, 255);
            const expDate = note.date || new Date();
            const existing = await db.query('SELECT * FROM expenses WHERE expense_note_id = $1 AND deleted_at IS NULL', [note.id]);
            if (existing.rows.length) {
                const upd = await db.query(
                    'UPDATE expenses SET description = $1, amount = $2, category = $3, date = $4, updated_at = CURRENT_TIMESTAMP WHERE expense_note_id = $5 AND deleted_at IS NULL RETURNING *',
                    [desc, note.amount, 'Rimborso fatturato', expDate, note.id]
                );
                for (const row of upd.rows) {
                    const before = existing.rows.find(e => e.id === row.id);
                    await logChange(db, req, note.company_id, 'expense', row.id, 'update', before, row);
                }
            } else {
                const ins = await db.query(
                    'INSERT INTO expenses (company_id, description, amount, category, date, expense_note_id) VALUES ($1, $2, $3, $4, $5, $6) RETURNING *',
                    [note.company_id, desc, note.amount, 'Rimborso fatturato', expDate, note.id]
                );
                await logChange(db, req, note.company_id, 'expense', ins.rows[0].id, 'create', null, ins.rows[0]);
            }
        } else {
            // Non più fatturata: rimuovi la spesa collegata se esiste
            await softDeleteRows(db, req, 'expenses', 'expense', 'expense_note_id = $1', [note.id]);
        }
        await db.query('RELEASE SAVEPOINT sync_reimbursement');
    } catch (e) {
        try { await db.query('ROLLBACK TO SAVEPOINT sync_reimbursement'); } catch (_) { /* transazione già chiusa */ }
        console.error('Errore sync spesa rimborso:', e.message);
    }
}

// Delete expense note
app.delete('/api/expense-notes/:id', authenticateToken, async (req, res) => {
    const { id } = req.params;
    try {
        const check = await pool.query(
            'SELECT n.id FROM expense_notes n JOIN companies co ON n.company_id = co.id WHERE n.id = $1 AND co.user_id = $2 AND n.deleted_at IS NULL',
            [id, req.user.id]
        );
        if (check.rows.length === 0) {
            return res.status(404).json({ error: 'Nota spesa non trovata' });
        }
        // Cancellazione morbida: prima la spesa-rimborso collegata, poi la nota. Le ricevute restano archiviate.
        await withTx(async db => {
            await softDeleteRows(db, req, 'expenses', 'expense', 'expense_note_id = $1', [id]);
            await softDeleteRows(db, req, 'expense_notes', 'expense_note', 'id = $1', [id]);
        });
        res.json({ message: 'Nota spesa eliminata con successo' });
    } catch (error) {
        console.error('Errore delete expense note:', error);
        res.status(500).json({ error: 'Errore nell\'eliminazione nota spesa' });
    }
});

// ============= EXPENSE NOTE RECEIPTS ROUTES =============

// Helper: verify expense note belongs to authenticated user
async function checkNoteOwnership(noteId, userId) {
    const r = await pool.query(
        'SELECT n.id FROM expense_notes n JOIN companies co ON n.company_id = co.id WHERE n.id = $1 AND co.user_id = $2 AND n.deleted_at IS NULL',
        [noteId, userId]
    );
    return r.rows.length > 0;
}

// List receipts for a note (metadata only, no blob)
app.get('/api/expense-notes/:id/receipts', authenticateToken, async (req, res) => {
    const { id } = req.params;
    try {
        if (!(await checkNoteOwnership(id, req.user.id))) {
            return res.status(404).json({ error: 'Nota spesa non trovata' });
        }
        const result = await pool.query(
            'SELECT id, filename, mime_type, size_bytes, created_at FROM expense_note_receipts WHERE expense_note_id = $1 AND deleted_at IS NULL ORDER BY created_at ASC',
            [id]
        );
        res.json(result.rows);
    } catch (error) {
        console.error('Errore get receipts:', error);
        res.status(500).json({ error: 'Errore nel recupero ricevute' });
    }
});

// Upload one or more receipts for a note
app.post('/api/expense-notes/:id/receipts', authenticateToken, (req, res) => {
    receiptUpload.array('files', 10)(req, res, async (err) => {
        if (err) return res.status(400).json({ error: err.message });
        const { id } = req.params;
        try {
            if (!(await checkNoteOwnership(id, req.user.id))) {
                return res.status(404).json({ error: 'Nota spesa non trovata' });
            }
            if (!req.files || req.files.length === 0) {
                return res.status(400).json({ error: 'Nessun file caricato' });
            }
            const note = await pool.query('SELECT company_id FROM expense_notes WHERE id = $1', [id]);
            const companyId = note.rows[0].company_id;
            const inserted = await withTx(async db => {
                const out = [];
                for (const f of req.files) {
                    const r = await db.query(
                        'INSERT INTO expense_note_receipts (expense_note_id, filename, mime_type, size_bytes, file_data) VALUES ($1, $2, $3, $4, $5) RETURNING id, filename, mime_type, size_bytes, created_at',
                        [id, f.originalname, f.mimetype, f.size, f.buffer]
                    );
                    // Nel registro va l'impronta del file (SHA-256), non il file: prova che non è stato cambiato.
                    await logChange(db, req, companyId, 'receipt', r.rows[0].id, 'create', null,
                        Object.assign({}, r.rows[0], { expense_note_id: Number(id), sha256: crypto.createHash('sha256').update(f.buffer).digest('hex') }));
                    out.push(r.rows[0]);
                }
                return out;
            });
            res.status(201).json(inserted);
        } catch (error) {
            console.error('Errore upload receipts:', error);
            res.status(500).json({ error: 'Errore nel caricamento ricevute' });
        }
    });
});

// List all receipts attached to expense notes linked to an invoice
app.get('/api/invoices/:invoiceId/receipts', authenticateToken, async (req, res) => {
    const { invoiceId } = req.params;
    try {
        const check = await pool.query(
            'SELECT i.id FROM invoices i JOIN companies co ON i.company_id = co.id WHERE i.id = $1 AND co.user_id = $2 AND i.deleted_at IS NULL',
            [invoiceId, req.user.id]
        );
        if (check.rows.length === 0) {
            return res.status(404).json({ error: 'Fattura non trovata' });
        }
        const result = await pool.query(
            `SELECT r.id, r.filename, r.mime_type, r.size_bytes, n.description AS note_description
             FROM expense_note_receipts r
             JOIN expense_notes n ON r.expense_note_id = n.id
             WHERE n.invoice_id = $1 AND r.deleted_at IS NULL AND n.deleted_at IS NULL
             ORDER BY r.created_at ASC`,
            [invoiceId]
        );
        res.json(result.rows);
    } catch (error) {
        console.error('Errore get invoice receipts:', error);
        res.status(500).json({ error: 'Errore nel recupero ricevute fattura' });
    }
});

// Download a single receipt (returns the file inline)
app.get('/api/receipts/:receiptId', authenticateToken, async (req, res) => {
    const { receiptId } = req.params;
    try {
        const r = await pool.query(
            `SELECT r.filename, r.mime_type, r.file_data
             FROM expense_note_receipts r
             JOIN expense_notes n ON r.expense_note_id = n.id
             JOIN companies co ON n.company_id = co.id
             WHERE r.id = $1 AND co.user_id = $2 AND r.deleted_at IS NULL AND n.deleted_at IS NULL`,
            [receiptId, req.user.id]
        );
        if (r.rows.length === 0) {
            return res.status(404).json({ error: 'Ricevuta non trovata' });
        }
        const row = r.rows[0];
        // Download sicuro: forziamo attachment (non inline) e nosniff per evitare
        // che il browser interpreti/esegua il contenuto del file caricato.
        res.setHeader('Content-Type', row.mime_type);
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.setHeader('Content-Disposition', `attachment; filename="${encodeURIComponent(row.filename)}"`);
        res.send(row.file_data);
    } catch (error) {
        console.error('Errore download receipt:', error);
        res.status(500).json({ error: 'Errore nel download ricevuta' });
    }
});

// Delete a receipt
app.delete('/api/receipts/:receiptId', authenticateToken, async (req, res) => {
    const { receiptId } = req.params;
    try {
        const r = await pool.query(
            `SELECT r.id, n.company_id FROM expense_note_receipts r
             JOIN expense_notes n ON r.expense_note_id = n.id
             JOIN companies co ON n.company_id = co.id
             WHERE r.id = $1 AND co.user_id = $2 AND r.deleted_at IS NULL AND n.deleted_at IS NULL`,
            [receiptId, req.user.id]
        );
        if (r.rows.length === 0) {
            return res.status(404).json({ error: 'Ricevuta non trovata' });
        }
        // Cancellazione morbida: il file resta archiviato, nascosto.
        await withTx(db => softDeleteRows(db, req, 'expense_note_receipts', 'receipt', 'id = $1', [receiptId], { companyId: r.rows[0].company_id }));
        res.json({ message: 'Ricevuta eliminata' });
    } catch (error) {
        console.error('Errore delete receipt:', error);
        res.status(500).json({ error: 'Errore nell\'eliminazione ricevuta' });
    }
});

// ============= PAGAMENTI (WISE) =============
// Numbers PREPARA i bonifici dal conto Wise della LLC; a farli partire è Federico, dall'app di Wise.
// Vedi wise.js: la chiamata che paga un bonifico qui non esiste.

async function ownCompany(companyId, userId) {
    const r = await pool.query('SELECT id FROM companies WHERE id = $1 AND user_id = $2', [companyId, userId]);
    return r.rows.length > 0;
}

// Freni di sicurezza, regolabili da Render senza toccare il codice:
//   WISE_MAX_PER_DAY  quanti bonifici si possono preparare in un giorno (se manca: 20)
//   WISE_MAX_AMOUNT   cifra massima per bonifico, nella valuta del beneficiario (se manca: nessun tetto)
// Per spegnere tutto subito: togliere WISE_API_TOKEN da Render, o cancellare il token su Wise.
function wiseLimits() {
    const perDay = parseInt(process.env.WISE_MAX_PER_DAY, 10);
    const maxAmount = parseFloat(process.env.WISE_MAX_AMOUNT);
    return {
        maxPerDay: Number.isFinite(perDay) && perDay > 0 ? perDay : 20,
        maxAmount: Number.isFinite(maxAmount) && maxAmount > 0 ? maxAmount : null,
    };
}

// Il PIN per far partire i bonifici (pay-pin.js). I tentativi sbagliati si contano per azienda.
const payGuard = payPin.createGuard();

// Controlla il PIN di una richiesta: null se si può procedere, altrimenti { status, error }.
function checkPayPin(companyId, pin) {
    return payPin.checkRequest({ guard: payGuard, companyId, pin, env: process.env, log: m => console.warn('[pin] ' + m) });
}

function wiseFail(res, error, fallback) {
    if (error instanceof wise.WiseError) {
        // Un 401 o 403 di Wise riguarda il token di Wise, non l'accesso a Numbers: la pagina di Numbers
        // a quei due codici fa uscire l'utente, quindi qui diventano 502.
        const passthrough = error.status >= 400 && error.status < 500 && error.status !== 401 && error.status !== 403;
        const status = passthrough ? error.status : 502;
        return res.status(status).json({ error: error.message });
    }
    console.error(fallback + ':', error.message);
    res.status(500).json({ error: fallback });
}

// Wise appartiene a una sola azienda (vedi wiseCompanyAllowed): dalle altre non si vede e non si paga niente.
let wiseOwnerCache = { at: 0, id: undefined };
async function detectedWiseCompany() {
    if (wiseOwnerCache.id !== undefined && Date.now() - wiseOwnerCache.at < 5 * 60 * 1000) return wiseOwnerCache.id;
    const r = await pool.query(
        `SELECT company_id FROM (SELECT company_id, created_at AS t FROM wise_payments UNION ALL SELECT company_id, updated_at AS t FROM wise_recipient_labels) x
         ORDER BY t ASC LIMIT 1`
    );
    wiseOwnerCache = { at: Date.now(), id: r.rows[0] ? r.rows[0].company_id : null };
    return wiseOwnerCache.id;
}
async function isWiseCompany(companyId) {
    return wisePayments.wiseCompanyAllowed(process.env.WISE_COMPANY_ID, await detectedWiseCompany(), companyId);
}
const NOT_WISE_COMPANY = { error: 'Wise non è collegato a questa azienda' };

// Il collegamento Wise di questa azienda: il suo token (WISE_API_TOKEN_<id>) o, se è l'azienda del token
// generale, quello. Altrimenti null: i conti di un'altra azienda non si vedono e non si muovono.
async function wiseEnvFor(companyId) {
    return wise.envForCompany(process.env, companyId, await isWiseCompany(companyId));
}

// Il cliente Wise di questa azienda: col nome, così fra più profili business prende il suo.
async function wiseClientFor(companyId, wiseEnv) {
    const r = await pool.query('SELECT name, compliance_enabled FROM companies WHERE id = $1', [companyId]);
    return wise.clientFromEnv(wiseEnv, r.rows[0]);
}

app.get('/api/companies/:companyId/wise/enabled', authenticateToken, async (req, res) => {
    try {
        if (!(await ownCompany(req.params.companyId, req.user.id))) return res.status(404).json({ error: 'Azienda non trovata' });
        res.json({ enabled: !!(await wiseEnvFor(req.params.companyId)) });
    } catch (error) {
        console.error('Errore stato Wise:', error.message);
        res.status(500).json({ error: 'Errore nel controllo di Wise' });
    }
});

// Tutto quello che serve alla pagina: saldi, beneficiari, bonifici preparati con lo stato aggiornato.
app.get('/api/companies/:companyId/wise', authenticateToken, async (req, res) => {
    const { companyId } = req.params;
    try {
        if (!(await ownCompany(companyId, req.user.id))) return res.status(404).json({ error: 'Azienda non trovata' });
        const wiseEnv = await wiseEnvFor(companyId);
        if (!wiseEnv) return res.json({ configured: false, otherCompany: true });
        const client = await wiseClientFor(companyId, wiseEnv);
        const [balances, recipients] = await Promise.all([client.balances(), client.recipients()]);
        const changed = await wisePayments.refresh(pool, client, companyId, aiCosts.toEurRate);
        const labels = await wisePayments.getLabels(pool, companyId);
        const shares = await wisePayments.getShares(pool, companyId);
        const named = recipients.map(r => ({ ...r, label: labels[String(r.id)] || null, withdrawal: shares[String(r.id)] || 'none' }));
        const payments = (await wisePayments.listPayments(pool, companyId)).map(row => wisePayments.publicPayment(row, labels));
        res.json({ configured: true, directSend: payPin.isEnabled(process.env), balances, recipients: named, payments, changed });
    } catch (error) {
        wiseFail(res, error, 'Errore nel collegamento a Wise');
    }
});

// Preventivo: quanto esce dal saldo, costo e arrivo. Non impegna niente.
app.post('/api/companies/:companyId/wise/quote', authenticateToken, async (req, res) => {
    const { companyId } = req.params;
    try {
        if (!(await ownCompany(companyId, req.user.id))) return res.status(404).json({ error: 'Azienda non trovata' });
        const wiseEnv = await wiseEnvFor(companyId);
        if (!wiseEnv) return res.status(400).json(NOT_WISE_COMPANY);
        const client = await wiseClientFor(companyId, wiseEnv);
        const recipient = (await client.recipients()).find(r => String(r.id) === String(req.body.recipientId));
        if (!recipient) return res.status(400).json({ error: 'Beneficiario non trovato su Wise.' });
        const quote = await client.quote({
            recipientId: recipient.id,
            amount: req.body.amount,
            targetCurrency: recipient.currency,
            sourceCurrency: String(req.body.sourceCurrency || recipient.currency).toUpperCase(),
        });
        res.json(quote);
    } catch (error) {
        wiseFail(res, error, 'Errore nel preventivo');
    }
});

// Prepara il bonifico su Wise. Con `send: true` e il PIN giusto lo fa anche partire subito.
// Senza `send` resta in attesa finché non viene confermato nell'app di Wise (o da /send, col PIN).
// Il PIN si controlla PRIMA di creare qualsiasi cosa: con un PIN sbagliato non nasce nessun bonifico.
app.post('/api/companies/:companyId/wise/payments', authenticateToken, async (req, res) => {
    const { companyId } = req.params;
    try {
        if (!(await ownCompany(companyId, req.user.id))) return res.status(404).json({ error: 'Azienda non trovata' });
        const wiseEnv = await wiseEnvFor(companyId);
        if (!wiseEnv) return res.status(400).json(NOT_WISE_COMPANY);
        const body = req.body || {};
        const sendNow = body.send === true;
        if (sendNow) {
            const refused = checkPayPin(companyId, body.pin);
            if (refused) return res.status(refused.status).json({ error: refused.error });
        }
        const client = await wiseClientFor(companyId, wiseEnv);
        const limits = wiseLimits();
        // Con l'invio immediato, se il saldo non basta il bonifico non nasce nemmeno (requireBalance).
        let row = await wisePayments.prepare(pool, client, companyId, body, limits, { requireBalance: sendNow });
        if (!sendNow) return res.status(201).json(wisePayments.publicPayment(row));
        try {
            const sent = await wisePayments.send(pool, client, companyId, row.id, limits);
            console.log(`[bonifico] inviato dall'azienda ${companyId}: ${sent.row.id} (Wise ${sent.row.wise_transfer_id})`);
            return res.status(201).json(wisePayments.publicPayment(sent.row));
        } catch (error) {
            // Il bonifico esiste ma non è partito: la pagina lo mostra in lista, in attesa.
            const labels = await wisePayments.getLabels(pool, companyId);
            const status = error instanceof wise.WiseError && error.status >= 400 && error.status < 500 && error.status !== 401 && error.status !== 403 ? error.status : 502;
            return res.status(status).json({
                error: `${error.message} Il bonifico è stato preparato ma non è partito: lo trovi in lista, puoi riprovare con il PIN o confermarlo dall'app di Wise.`,
                payment: wisePayments.publicPayment((await wisePayments.listPayments(pool, companyId)).find(r => r.id === row.id) || row, labels),
            });
        }
    } catch (error) {
        wiseFail(res, error, 'Errore nella preparazione del bonifico');
    }
});

// Fa partire un bonifico già preparato e ancora in attesa. Serve il PIN.
app.post('/api/companies/:companyId/wise/payments/:paymentId/send', authenticateToken, async (req, res) => {
    const { companyId, paymentId } = req.params;
    try {
        if (!(await ownCompany(companyId, req.user.id))) return res.status(404).json({ error: 'Azienda non trovata' });
        const wiseEnv = await wiseEnvFor(companyId);
        if (!wiseEnv) return res.status(400).json(NOT_WISE_COMPANY);
        const refused = checkPayPin(companyId, (req.body || {}).pin);
        if (refused) return res.status(refused.status).json({ error: refused.error });
        const sent = await wisePayments.send(pool, await wiseClientFor(companyId, wiseEnv), companyId, paymentId, wiseLimits());
        console.log(`[bonifico] inviato dall'azienda ${companyId}: ${sent.row.id} (Wise ${sent.row.wise_transfer_id})`);
        res.json(wisePayments.publicPayment(sent.row, await wisePayments.getLabels(pool, companyId)));
    } catch (error) {
        wiseFail(res, error, 'Errore nell\'invio del bonifico');
    }
});

// Annulla un bonifico ancora in attesa.
app.post('/api/companies/:companyId/wise/payments/:paymentId/cancel', authenticateToken, async (req, res) => {
    const { companyId, paymentId } = req.params;
    try {
        if (!(await ownCompany(companyId, req.user.id))) return res.status(404).json({ error: 'Azienda non trovata' });
        const wiseEnv = await wiseEnvFor(companyId);
        if (!wiseEnv) return res.status(400).json(NOT_WISE_COMPANY);
        const row = await wisePayments.cancel(pool, await wiseClientFor(companyId, wiseEnv), companyId, paymentId);
        res.json(wisePayments.publicPayment(row));
    } catch (error) {
        wiseFail(res, error, 'Errore nell\'annullamento del bonifico');
    }
});

// I nomi dati ai beneficiari in Numbers. Non tocca Wise: lì restano i nomi legali.
app.put('/api/companies/:companyId/wise/recipient-labels', authenticateToken, async (req, res) => {
    const { companyId } = req.params;
    try {
        if (!(await ownCompany(companyId, req.user.id))) return res.status(404).json({ error: 'Azienda non trovata' });
        if (!(await wiseEnvFor(companyId))) return res.status(400).json(NOT_WISE_COMPANY);
        const saved = await wisePayments.saveLabels(pool, companyId, req.body && req.body.labels);
        res.json({ saved, labels: await wisePayments.getLabels(pool, companyId), shares: await wisePayments.getShares(pool, companyId) });
    } catch (error) {
        console.error('Errore nomi beneficiari:', error.message);
        res.status(500).json({ error: 'Errore nel salvataggio dei nomi' });
    }
});

// ===== Prelievi (letti da Personals) =====
// Quanto è uscito dal conto Wise verso i conti personali nel mese, con le quote scelte in «Nomi beneficiari».
// Sola lettura, protetta da una chiave sua (NUMBERS_EXPORT_KEY), non dal login: chi la chiama è il server di Personals.
const WITHDRAWALS_SYNC_EVERY_MS = 10 * 60 * 1000;
const withdrawalsSync = new Map(); // un conteggio per azienda: ognuna ha il suo Wise

async function exportCompanyId() {
    const fixed = parseInt(process.env.NUMBERS_EXPORT_COMPANY_ID, 10);
    if (fixed > 0) return fixed;
    const r = await pool.query(`SELECT company_id FROM wise_recipient_labels WHERE withdrawal_share IS NOT NULL ORDER BY updated_at DESC LIMIT 1`);
    return r.rows[0] ? r.rows[0].company_id : null;
}

// Legge l'estratto di Wise al massimo ogni 10 minuti; chi arriva in mezzo trova l'esito dell'ultima lettura.
async function syncWithdrawals(companyId) {
    const wiseEnv = await wiseEnvFor(companyId);
    if (!wiseEnv) return { added: 0, error: 'Wise non è collegato a questa azienda.' };
    const state = withdrawalsSync.get(String(companyId)) || { at: 0, running: null, result: null };
    withdrawalsSync.set(String(companyId), state);
    if (state.running) return state.running;
    if (state.result && Date.now() - state.at < WITHDRAWALS_SYNC_EVERY_MS) return state.result;
    state.running = wiseClientFor(companyId, wiseEnv)
        .then(client => withdrawals.syncFromStatement(pool, client, companyId, aiCosts.toEurRate))
        .then(result => { state.result = result; state.at = Date.now(); return result; })
        .finally(() => { state.running = null; });
    return state.running;
}

app.get('/api/export/withdrawals', async (req, res) => {
    if (!withdrawals.exportEnabled(process.env)) return res.status(404).json({ error: 'Non trovato' });
    if (!withdrawals.keyMatches(req.get('x-api-key'), process.env)) return res.status(400).json({ error: 'Chiave non valida.' });
    try {
        const month = req.query.month == null ? withdrawals.currentMonth() : String(req.query.month);
        if (!withdrawals.isMonth(month)) return res.status(400).json({ error: 'Mese non valido (AAAA-MM).' });
        const companyId = await exportCompanyId();
        if (!companyId) return res.json({ ...withdrawals.summarize([], month), start_month: withdrawals.START_MONTH, current_month: withdrawals.currentMonth(), sync: { error: 'In Numbers non è ancora stato scelto nessun beneficiario che conta nei prelievi.' }, not_counted: { count: 0, total_eur: 0 }, months: [] });
        const sync = await syncWithdrawals(companyId);
        const summary = await withdrawals.monthSummary(pool, companyId, month);
        const not_counted = withdrawals.monthInScope(month) ? await withdrawals.monthNotCounted(pool, companyId, month) : { count: 0, total_eur: 0 };
        const months = await withdrawals.monthTotals(pool, companyId);
        res.json({ ...summary, start_month: withdrawals.START_MONTH, current_month: withdrawals.currentMonth(), sync: { added: sync.added || 0, error: sync.error || null }, not_counted, months });
    } catch (error) {
        console.error('Errore export prelievi:', error.message);
        res.status(500).json({ error: 'Errore nel calcolo dei prelievi' });
    }
});

// ===== Registro movimenti Wise e operazioni col proprietario (wise-ledger.js) =====
// Solo per le aziende con la conformità accesa e un loro Wise. Scaling Catalyst (conformità spenta) non ne vede niente.
// Il Wise di un'azienda è SOLO il suo: WISE_API_TOKEN_<id> (e WISE_PROFILE_ID_<id>) su Render. Il token «generale»
// vale qui soltanto per l'azienda indicata in WISE_COMPANY_ID: una azienda nuova non lo eredita mai.
const LEDGER_SYNC_EVERY_MS = 10 * 60 * 1000; // lettura automatica: al massimo ogni 10 minuti
const LEDGER_MANUAL_MIN_MS = 30 * 1000;      // tasto «Sincronizza»: non più di una volta ogni 30 secondi
const ledgerSync = new Map(); // uno stato per azienda: ognuna ha il suo Wise

function ledgerWiseEnv(companyId) {
    return wise.envForCompany(process.env, companyId, parseInt(process.env.WISE_COMPANY_ID, 10) === Number(companyId));
}

// Controlla azienda (è dell'utente) e conformità. Ritorna la riga dell'azienda o risponde e ritorna null.
async function ledgerCompany(req, res) {
    const company = await ownCompanyRow(req.params.companyId, req.user.id);
    if (!company) { res.status(404).json({ error: 'Azienda non trovata' }); return null; }
    if (!company.compliance_enabled) { res.status(404).json({ error: NOT_FOR_COMPANY }); return null; }
    return company;
}

async function fiscalYearEndOf(companyId) {
    const row = await taxProfile.get(pool, companyId);
    return (row && row.fiscal_year_end) || '12-31';
}

async function runLedgerSync(company, { force } = {}) {
    const env = ledgerWiseEnv(company.id);
    if (!env) return { added: 0, skipped: 0, error: 'Wise non è collegato a questa azienda.' };
    const state = ledgerSync.get(String(company.id)) || { at: 0, running: null, result: null };
    ledgerSync.set(String(company.id), state);
    if (state.running) return state.running;
    const wait = force ? LEDGER_MANUAL_MIN_MS : LEDGER_SYNC_EVERY_MS;
    // Letto da poco: si risponde con l'esito dell'ultima lettura, senza dire che ha aggiunto altro adesso.
    if (state.result && Date.now() - state.at < wait) return { ...state.result, added: 0, cached: true };
    state.running = wiseLedger.sync(pool, wise.clientFromEnv(env, company), company.id, company.base_currency || 'USD', aiCosts.toEurRate)
        .then(async result => {
            state.result = result; state.at = Date.now();
            if (result.added > 0) {
                await audit.record(pool, { companyId: company.id, actor: 'wise-sync', entity: 'wise_movement', action: 'create', after: { imported: result.added } })
                    .catch(e => console.error('Registro Wise: storico:', e.message));
            }
            if (result.error) console.warn(`[wise-ledger] azienda ${company.id}: ${result.error}`);
            return result;
        })
        .finally(() => { state.running = null; });
    return state.running;
}

function ledgerSyncInfo(companyId) {
    const s = ledgerSync.get(String(companyId));
    return s && s.result ? { at: new Date(s.at).toISOString(), added: s.result.added, skipped: s.result.skipped, error: s.result.error } : null;
}

// Lo stato della pagina: c'è un Wise collegato? Se no, cosa serve.
app.get('/api/companies/:companyId/wise-ledger/status', authenticateToken, async (req, res) => {
    try {
        const company = await ledgerCompany(req, res);
        if (!company) return;
        const connected = !!ledgerWiseEnv(company.id);
        const base = company.base_currency || 'USD';
        const fye = await fiscalYearEndOf(company.id);
        if (!connected) {
            return res.json({
                available: false, reason: 'no_wise', company_name: company.name, base_currency: base,
                needs: { token_var: `WISE_API_TOKEN_${company.id}`, profile_var: `WISE_PROFILE_ID_${company.id}` },
            });
        }
        runLedgerSync(company).catch(e => console.error('Registro Wise: lettura:', e.message));
        const info = await wiseLedger.lastMovementInfo(pool, company.id);
        res.json({
            available: true, base_currency: base, fiscal_year_end: fye, current_year: wiseLedger.currentFiscalYear(fye),
            years: await wiseLedger.fiscalYears(pool, company.id, fye), count: info.count, last_imported_at: info.last_imported_at,
            sync: ledgerSyncInfo(company.id),
            classes: wiseLedger.CLASS_KEYS.map(k => ({ key: k, label: wiseLedger.CLASSES[k].label, direction: wiseLedger.CLASSES[k].direction, owner: wiseLedger.CLASSES[k].owner })),
        });
    } catch (error) {
        console.error('Errore stato registro Wise:', error.message);
        res.status(500).json({ error: 'Errore nel controllo del registro Wise' });
    }
});

// Il tasto «Sincronizza». Se Wise rifiuta, 502 con il motivo in italiano (mai 401/403: butterebbero fuori dall'app).
app.post('/api/companies/:companyId/wise-ledger/sync', authenticateToken, async (req, res) => {
    try {
        const company = await ledgerCompany(req, res);
        if (!company) return;
        if (!ledgerWiseEnv(company.id)) return res.status(400).json(NOT_WISE_COMPANY);
        const result = await runLedgerSync(company, { force: true });
        if (result.error) return res.status(502).json({ error: result.error, added: result.added });
        res.json({ added: result.added, skipped: result.skipped });
    } catch (error) {
        console.error('Errore sincronizzazione Wise:', error.message);
        res.status(500).json({ error: 'Errore nella lettura dei movimenti di Wise' });
    }
});

app.get('/api/companies/:companyId/wise-ledger/movements', authenticateToken, async (req, res) => {
    try {
        const company = await ledgerCompany(req, res);
        if (!company) return;
        const fye = await fiscalYearEndOf(company.id);
        const year = parseInt(req.query.year, 10);
        const range = Number.isFinite(year) && year > 1990 && year < 2200 ? wiseLedger.fiscalYearRange(fye, year) : null;
        const data = await wiseLedger.listMovements(pool, company.id, {
            range, unclassified: req.query.unclassified === '1' || req.query.unclassified === 'true',
            limit: req.query.limit, offset: req.query.offset,
        });
        res.json({ base_currency: company.base_currency || 'USD', range, ...data });
    } catch (error) {
        console.error('Errore movimenti Wise:', error.message);
        res.status(500).json({ error: 'Errore nel recupero dei movimenti' });
    }
});

// Assegna (o toglie, con class: null) il tipo di un movimento. Il movimento in sé non cambia mai.
app.put('/api/companies/:companyId/wise-ledger/movements/:id/classify', authenticateToken, async (req, res) => {
    try {
        const company = await ledgerCompany(req, res);
        if (!company) return;
        const id = parseInt(req.params.id, 10);
        const key = req.body && req.body.class != null && req.body.class !== '' ? String(req.body.class) : null;
        const saved = await withTx(async db => {
            const before = await wiseLedger.getMovement(db, company.id, id, true);
            if (!before) return { status: 404, error: 'Movimento non trovato' };
            const problem = wiseLedger.classifyProblem(before, key);
            if (problem) return { status: 400, error: problem };
            if ((before.class || null) === key) return { row: before };
            if (key == null) await db.query('DELETE FROM wise_movement_class WHERE movement_id = $1 AND company_id = $2', [id, company.id]);
            else await db.query(
                `INSERT INTO wise_movement_class (movement_id, company_id, class, updated_by) VALUES ($1, $2, $3, $4)
                 ON CONFLICT (movement_id) DO UPDATE SET class = EXCLUDED.class, updated_by = EXCLUDED.updated_by, updated_at = CURRENT_TIMESTAMP`,
                [id, company.id, key, req.user.id]);
            const after = await wiseLedger.getMovement(db, company.id, id);
            await logChange(db, req, company.id, 'wise_movement', id, 'update',
                { wise_id: before.wise_id, class: before.class || null }, { wise_id: after.wise_id, class: after.class || null });
            return { row: after };
        });
        if (saved.error) return res.status(saved.status).json({ error: saved.error });
        const names = await wiseLedger.ownerNameSet(pool, company.id);
        res.json(wiseLedger.publicRow(saved.row, names.set));
    } catch (error) {
        console.error('Errore classificazione Wise:', error.message);
        res.status(500).json({ error: 'Errore nel salvataggio del tipo' });
    }
});

app.get('/api/companies/:companyId/wise-ledger/owner-names', authenticateToken, async (req, res) => {
    try {
        const company = await ledgerCompany(req, res);
        if (!company) return;
        res.json({ names: (await wiseLedger.ownerNameSet(pool, company.id)).rows.map(r => ({ id: r.id, name: r.name })) });
    } catch (error) {
        console.error('Errore nomi proprietario:', error.message);
        res.status(500).json({ error: 'Errore nel recupero dei nomi' });
    }
});

// Marca un nome come «Proprietario»: da quel momento entrate da lui = conferimenti, uscite verso di lui = distribuzioni.
app.post('/api/companies/:companyId/wise-ledger/owner-names', authenticateToken, async (req, res) => {
    try {
        const company = await ledgerCompany(req, res);
        if (!company) return;
        const name = String((req.body && req.body.name) || '').trim().slice(0, 255);
        const key = wiseLedger.normName(name);
        if (!key) return res.status(400).json({ error: 'Scrivi il nome del proprietario.' });
        const made = await withTx(async db => {
            const r = await db.query(
                `INSERT INTO wise_owner_names (company_id, name_key, name, created_by) VALUES ($1, $2, $3, $4)
                 ON CONFLICT (company_id, name_key) DO NOTHING RETURNING id, name`, [company.id, key, name, req.user.id]);
            if (!r.rows[0]) return null;
            await logChange(db, req, company.id, 'wise_owner_name', r.rows[0].id, 'create', null, { name });
            return r.rows[0];
        });
        res.status(made ? 201 : 200).json({ created: !!made, names: (await wiseLedger.ownerNameSet(pool, company.id)).rows.map(r => ({ id: r.id, name: r.name })) });
    } catch (error) {
        console.error('Errore nome proprietario:', error.message);
        res.status(500).json({ error: 'Errore nel salvataggio del nome' });
    }
});

app.delete('/api/companies/:companyId/wise-ledger/owner-names/:id', authenticateToken, async (req, res) => {
    try {
        const company = await ledgerCompany(req, res);
        if (!company) return;
        const gone = await withTx(async db => {
            const r = await db.query('DELETE FROM wise_owner_names WHERE id = $1 AND company_id = $2 RETURNING id, name', [parseInt(req.params.id, 10), company.id]);
            if (!r.rows[0]) return null;
            await logChange(db, req, company.id, 'wise_owner_name', r.rows[0].id, 'delete', { name: r.rows[0].name }, null);
            return r.rows[0];
        });
        if (!gone) return res.status(404).json({ error: 'Nome non trovato' });
        res.json({ names: (await wiseLedger.ownerNameSet(pool, company.id)).rows.map(r => ({ id: r.id, name: r.name })) });
    } catch (error) {
        console.error('Errore cancellazione nome proprietario:', error.message);
        res.status(500).json({ error: 'Errore nella rimozione del nome' });
    }
});

// Il registro delle operazioni col proprietario per anno fiscale (sola lettura): parti IV e V del Form 5472.
app.get('/api/companies/:companyId/wise-ledger/owner-register', authenticateToken, async (req, res) => {
    try {
        const company = await ledgerCompany(req, res);
        if (!company) return;
        const fye = await fiscalYearEndOf(company.id);
        const year = req.query.year == null ? wiseLedger.currentFiscalYear(fye) : parseInt(req.query.year, 10);
        if (!Number.isFinite(year) || year < 1990 || year > 2200) return res.status(400).json({ error: 'Anno non valido.' });
        res.json(await wiseLedger.registerFor(pool, company.id, company.base_currency || 'USD', fye, year));
    } catch (error) {
        console.error('Errore registro proprietario:', error.message);
        res.status(500).json({ error: 'Errore nel calcolo del registro' });
    }
});

// Pacchetto 5472: tutti i dati dell'anno per compilare a mano Form 5472 e 1120 pro forma (sola lettura).
// Stessa guardia delle rotte Wise: azienda dell'utente e conformità accesa, altrimenti 404.
app.get('/api/companies/:companyId/form-5472-pack', authenticateToken, async (req, res) => {
    try {
        const company = await ledgerCompany(req, res);
        if (!company) return;
        const meta = await form5472Pack.yearsFor(pool, company);
        const year = req.query.year == null ? meta.current_year : parseInt(req.query.year, 10);
        if (!Number.isFinite(year) || year < 1990 || year > 2200) return res.status(400).json({ error: 'Anno non valido.' });
        const pack = await form5472Pack.packFor(pool, company, year);
        res.json(Object.assign(pack, { years: meta.years.includes(year) ? meta.years : [...meta.years, year].sort((a, b) => b - a), current_year: meta.current_year }));
    } catch (error) {
        console.error('Errore pacchetto 5472:', error.message);
        res.status(500).json({ error: 'Errore nel calcolo del pacchetto 5472' });
    }
});

// Saldo iniziale, saldo finale e interessi dei prestiti del proprietario per un anno fiscale: si scrivono a mano.
app.put('/api/companies/:companyId/wise-ledger/owner-loans/:year', authenticateToken, async (req, res) => {
    try {
        const company = await ledgerCompany(req, res);
        if (!company) return;
        const year = parseInt(req.params.year, 10);
        if (!Number.isFinite(year) || year < 1990 || year > 2200) return res.status(400).json({ error: 'Anno non valido.' });
        const b = req.body || {};
        const vals = {};
        for (const [field, label] of [['opening_balance', 'saldo iniziale'], ['closing_balance', 'saldo finale'], ['interest', 'interessi']]) {
            const c = wiseLedger.cleanMoney(b[field]);
            if (c.error) return res.status(400).json({ error: `Il ${label}: importo non valido.` });
            vals[field] = c.value;
        }
        await withTx(async db => {
            const before = (await db.query('SELECT * FROM owner_loan_balances WHERE company_id = $1 AND fiscal_year = $2 FOR UPDATE', [company.id, year])).rows[0] || null;
            const r = await db.query(
                `INSERT INTO owner_loan_balances (company_id, fiscal_year, opening_balance, closing_balance, interest, updated_by)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (company_id, fiscal_year) DO UPDATE SET opening_balance = EXCLUDED.opening_balance,
                    closing_balance = EXCLUDED.closing_balance, interest = EXCLUDED.interest, updated_by = EXCLUDED.updated_by, updated_at = CURRENT_TIMESTAMP
                 RETURNING *`, [company.id, year, vals.opening_balance, vals.closing_balance, vals.interest, req.user.id]);
            await logChange(db, req, company.id, 'owner_loan', r.rows[0].id, before ? 'update' : 'create', before, r.rows[0]);
        });
        const fye = await fiscalYearEndOf(company.id);
        res.json(await wiseLedger.registerFor(pool, company.id, company.base_currency || 'USD', fye, year));
    } catch (error) {
        console.error('Errore saldi prestiti:', error.message);
        res.status(500).json({ error: 'Errore nel salvataggio dei saldi' });
    }
});

// Cambia conto a spese e ricorrenti in blocco (es. «tutto su Wise»). Vale anche per lo storico.
// Body: { to, from } oppure { to, all: true }. Senza `from` si spostano quelle senza conto.
app.post('/api/companies/:companyId/accounts/move', authenticateToken, async (req, res) => {
    const { companyId } = req.params;
    try {
        if (!(await ownCompany(companyId, req.user.id))) return res.status(404).json({ error: 'Azienda non trovata' });
        const plan = recurring.planAccountMove(req.body);
        if (plan.error) return res.status(400).json({ error: plan.error });
        const where = recurring.accountMoveWhere(plan.from, 3);
        const args = [companyId, plan.to, ...where.params];
        const sql = (table, extra = '') => `UPDATE ${table} SET account = $2, updated_at = CURRENT_TIMESTAMP
                              WHERE company_id = $1 AND ${where.sql} AND account IS DISTINCT FROM $2${extra}`;
        const { exp, rules } = await withTx(async db => {
            const e = await db.query(sql('expenses', ' AND deleted_at IS NULL'), args);
            const r = await db.query(sql('recurring_rules'), args);
            await logChange(db, req, Number(companyId), 'account_move', null, 'update', { from: plan.from }, { to: plan.to, expenses: e.rowCount, rules: r.rowCount });
            return { exp: e, rules: r };
        });
        res.json({ expenses: exp.rowCount, rules: rules.rowCount, to: plan.to });
    } catch (error) {
        console.error('Errore cambio conto:', error.message);
        res.status(500).json({ error: 'Errore nel cambio di conto' });
    }
});

// I compensi personali per la Dashboard: i prelievi che contano (con le quote scelte), da novembre 2026.
// Legge solo dal database; l'estratto di Wise si rilegge in secondo piano (al massimo ogni 10 minuti),
// così la pagina non aspetta Wise e il numero si aggiorna all'apertura successiva.
app.get('/api/companies/:companyId/withdrawals', authenticateToken, async (req, res) => {
    const { companyId } = req.params;
    try {
        if (!(await ownCompany(companyId, req.user.id))) return res.status(404).json({ error: 'Azienda non trovata' });
        if (!(await wiseEnvFor(companyId))) return res.json({ start_month: withdrawals.START_MONTH, items: [] });
        syncWithdrawals(companyId).catch(e => console.error('Prelievi: lettura estratto:', e.message));
        res.json({ start_month: withdrawals.START_MONTH, items: await withdrawals.allItems(pool, companyId) });
    } catch (error) {
        console.error('Errore compensi:', error.message);
        res.status(500).json({ error: 'Errore nel calcolo dei compensi' });
    }
});

// Beneficiario nuovo in euro, con IBAN. Gli altri tipi di conto si aggiungono da Wise.
app.post('/api/companies/:companyId/wise/recipients', authenticateToken, async (req, res) => {
    const { companyId } = req.params;
    try {
        if (!(await ownCompany(companyId, req.user.id))) return res.status(404).json({ error: 'Azienda non trovata' });
        const wiseEnv = await wiseEnvFor(companyId);
        if (!wiseEnv) return res.status(400).json(NOT_WISE_COMPANY);
        const made = await (await wiseClientFor(companyId, wiseEnv)).createIbanRecipient(req.body || {});
        res.status(201).json(made);
    } catch (error) {
        wiseFail(res, error, 'Errore nella creazione del beneficiario');
    }
});

// ============= EMAIL (GMAIL, SOLO INVIO) =============
// Numbers manda email dalla casella dell'azienda. Non legge la posta: vedi gmail.js.

function mailFail(res, error, fallback) {
    if (error instanceof gmail.MailError) {
        // 401 e 403 farebbero uscire l'utente da Numbers: qui non devono mai arrivare alla pagina.
        const status = error.status === 401 || error.status === 403 ? 502 : error.status;
        return res.status(status).json({ error: error.message });
    }
    console.error(fallback + ':', error.message);
    res.status(500).json({ error: fallback });
}

function mailDailyLimit() {
    const n = parseInt(process.env.GMAIL_MAX_PER_DAY, 10);
    return Number.isFinite(n) && n > 0 ? n : 50;
}

// ===== Casella email in sola lettura (una sola azienda, vedi inbox.js) =====
// Mai 401/403: la pagina esce dall'accesso su quei codici. Le altre aziende ricevono «non attiva».
const inboxLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: 60,
    message: { error: 'Troppe richieste alla casella. Riprova tra un minuto.' },
    standardHeaders: true,
    legacyHeaders: false,
});

async function inboxGuard(req, res) {
    const { companyId } = req.params;
    if (!(await ownCompany(companyId, req.user.id))) { res.status(404).json({ error: 'Azienda non trovata' }); return null; }
    if (!inbox.isEnabledFor(process.env, companyId)) { res.status(404).json({ error: 'La casella non è attiva per questa azienda' }); return null; }
    res.set('Cache-Control', 'no-store');
    return inbox.config(process.env);
}

function inboxFail(res, error, fallback) {
    const e = inbox.describeError(error);
    if (e.status >= 500 || e.message === 'Non riesco a leggere la casella in questo momento.') console.error(`${fallback}:`, error && error.message);
    res.status(e.status).json({ error: e.message });
}

app.get('/api/companies/:companyId/inbox', authenticateToken, async (req, res) => {
    try {
        if (!(await ownCompany(req.params.companyId, req.user.id))) return res.status(404).json({ error: 'Azienda non trovata' });
        const enabled = inbox.isEnabledFor(process.env, req.params.companyId);
        const cfg = enabled ? inbox.config(process.env) : null;
        res.json({ enabled, address: cfg ? cfg.user : null });
    } catch (error) {
        console.error('Errore stato casella:', error.message);
        res.status(500).json({ error: 'Errore nel controllo della casella' });
    }
});

app.get('/api/companies/:companyId/inbox/unread', authenticateToken, inboxLimiter, async (req, res) => {
    try {
        const cfg = await inboxGuard(req, res);
        if (!cfg) return;
        res.json(await inbox.unreadUids(cfg));
    } catch (error) {
        inboxFail(res, error, 'Errore email non lette');
    }
});

// Invio e azioni sulla casella: ognuna parte da un clic di Federico su UN messaggio.
const inboxSendLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: 12,
    message: { error: 'Troppi invii in poco tempo. Riprova tra un minuto.' },
    standardHeaders: true,
    legacyHeaders: false,
});

function inboxActionFail(res, error, fallback) {
    if (error instanceof gmail.MailError) {
        return res.status(error.status === 401 || error.status === 403 ? 502 : error.status).json({ error: error.message });
    }
    inboxFail(res, error, fallback);
}

app.post('/api/companies/:companyId/inbox/send', authenticateToken, inboxSendLimiter, async (req, res) => {
    try {
        const cfg = await inboxGuard(req, res);
        if (!cfg) return;
        const out = inboxSend.validateOutgoing(req.body);
        const sentToday = await mailLog.countToday(pool, req.params.companyId);
        if (sentToday >= inboxSend.dailyLimit(process.env)) {
            return res.status(429).json({ error: `Tetto di sicurezza raggiunto: oggi sono già partite ${sentToday} email. Riprova domani.` });
        }
        const result = await inboxSend.send(inboxSend.sendConfig(process.env), out);
        try {
            await mailLog.record(pool, req.params.companyId, { to: out.to.concat(out.cc), subject: out.subject, text: out.text, attachments: out.attachments, invoiceId: req.body.invoiceId, gmailId: (result.messageId || '').slice(0, 64) });
        } catch (e) { console.error('Posta: invio non registrato:', e.message); }
        res.status(201).json({ ok: true, savedToSent: result.savedToSent });
    } catch (error) {
        inboxActionFail(res, error, 'Errore nell\'invio dalla casella');
    }
});

app.post('/api/companies/:companyId/inbox/messages/:uid/seen', authenticateToken, inboxLimiter, async (req, res) => {
    try {
        const cfg = await inboxGuard(req, res);
        if (!cfg) return;
        const folder = inbox.cleanFolder((req.body || {}).folder);
        const uid = inbox.cleanUid(req.params.uid);
        if (!folder || !uid) return res.status(400).json({ error: 'Richiesta non valida' });
        res.json(await inboxActions.setSeen(cfg, folder, uid, (req.body || {}).seen !== false));
    } catch (error) {
        inboxActionFail(res, error, 'Errore nel segnare letta/non letta');
    }
});

app.post('/api/companies/:companyId/inbox/messages/:uid/move', authenticateToken, inboxLimiter, async (req, res) => {
    try {
        const cfg = await inboxGuard(req, res);
        if (!cfg) return;
        const folder = inbox.cleanFolder((req.body || {}).folder);
        const to = inbox.cleanFolder((req.body || {}).to);
        const uid = inbox.cleanUid(req.params.uid);
        if (!folder || !to || !uid) return res.status(400).json({ error: 'Richiesta non valida' });
        res.json(await inboxActions.moveMessage(cfg, folder, uid, to));
    } catch (error) {
        inboxActionFail(res, error, 'Errore nello spostamento');
    }
});

app.post('/api/companies/:companyId/inbox/messages/:uid/delete', authenticateToken, inboxLimiter, async (req, res) => {
    try {
        const cfg = await inboxGuard(req, res);
        if (!cfg) return;
        const folder = inbox.cleanFolder((req.body || {}).folder);
        const uid = inbox.cleanUid(req.params.uid);
        if (!folder || !uid) return res.status(400).json({ error: 'Richiesta non valida' });
        res.json(await inboxActions.deleteMessage(cfg, folder, uid));
    } catch (error) {
        inboxActionFail(res, error, 'Errore nell\'eliminazione');
    }
});

app.get('/api/companies/:companyId/inbox/messages/:uid/attachments/:index', authenticateToken, inboxLimiter, async (req, res) => {
    try {
        const cfg = await inboxGuard(req, res);
        if (!cfg) return;
        const folder = inbox.cleanFolder(req.query.folder);
        const uid = inbox.cleanUid(req.params.uid);
        const index = inboxActions.cleanIndex(req.params.index);
        if (!folder || !uid || index === null) return res.status(400).json({ error: 'Richiesta non valida' });
        const file = await inboxActions.getAttachment(cfg, folder, uid, index);
        // Sempre scaricato, mai aperto nella pagina: un allegato non fidato non deve poter eseguire niente.
        res.set({
            'Content-Type': 'application/octet-stream',
            'Content-Disposition': `attachment; filename="${inboxActions.safeDownloadName(file.filename)}"; filename*=UTF-8''${encodeURIComponent(inboxActions.safeDownloadName(file.filename))}`,
            'X-Content-Type-Options': 'nosniff',
            'Content-Length': String(file.content.length),
        });
        res.end(file.content);
    } catch (error) {
        inboxActionFail(res, error, 'Errore nello scarico dell\'allegato');
    }
});

app.get('/api/companies/:companyId/inbox/folders', authenticateToken, inboxLimiter, async (req, res) => {
    try {
        const cfg = await inboxGuard(req, res);
        if (!cfg) return;
        res.json({ folders: await inbox.listFolders(cfg) });
    } catch (error) {
        inboxFail(res, error, 'Errore cartelle casella');
    }
});

app.get('/api/companies/:companyId/inbox/messages', authenticateToken, inboxLimiter, async (req, res) => {
    try {
        const cfg = await inboxGuard(req, res);
        if (!cfg) return;
        const folder = inbox.cleanFolder(req.query.folder);
        if (!folder) return res.status(400).json({ error: 'Cartella non valida' });
        res.json(await inbox.listMessages(cfg, folder, inbox.cleanPage(req.query.page)));
    } catch (error) {
        inboxFail(res, error, 'Errore elenco email');
    }
});

app.get('/api/companies/:companyId/inbox/messages/:uid', authenticateToken, inboxLimiter, async (req, res) => {
    try {
        const cfg = await inboxGuard(req, res);
        if (!cfg) return;
        const folder = inbox.cleanFolder(req.query.folder);
        const uid = inbox.cleanUid(req.params.uid);
        if (!folder || !uid) return res.status(400).json({ error: 'Richiesta non valida' });
        res.json(await inbox.getMessage(cfg, folder, uid, { showImages: req.query.images === '1' }));
    } catch (error) {
        inboxFail(res, error, 'Errore lettura email');
    }
});

// Stato del collegamento e registro delle email partite.
app.get('/api/companies/:companyId/email', authenticateToken, async (req, res) => {
    const { companyId } = req.params;
    try {
        if (!(await ownCompany(companyId, req.user.id))) return res.status(404).json({ error: 'Azienda non trovata' });
        const configured = gmail.isConfigured(process.env);
        res.json({
            configured,
            from: configured ? process.env.GMAIL_FROM.trim().toLowerCase() : null,
            copyToOwner: configured && gmail.parseAddresses(process.env.GMAIL_BCC || '').length > 0,
            sent: await mailLog.list(pool, companyId),
        });
    } catch (error) {
        mailFail(res, error, 'Errore nel recupero delle email');
    }
});

// Invia un'email. Corpo: { to, subject, text, attachments: [{ filename, mimeType, base64 }], invoiceId }
app.post('/api/companies/:companyId/email/send', authenticateToken, async (req, res) => {
    const { companyId } = req.params;
    try {
        if (!(await ownCompany(companyId, req.user.id))) return res.status(404).json({ error: 'Azienda non trovata' });
        if (!gmail.isConfigured(process.env)) return res.status(400).json({ error: 'La casella email non è collegata' });
        const body = req.body || {};
        const to = gmail.parseAddresses(body.to);
        const attachments = gmail.readAttachments(body.attachments);
        const sentToday = await mailLog.countToday(pool, companyId);
        if (sentToday >= mailDailyLimit()) {
            return res.status(429).json({ error: `Tetto di sicurezza raggiunto: oggi sono già partite ${sentToday} email. Riprova domani.` });
        }
        const sent = await gmail.createClient({ env: process.env }).send({ to, subject: body.subject, text: body.text, attachments });
        const row = await mailLog.record(pool, companyId, { to, subject: body.subject, text: body.text, attachments, invoiceId: body.invoiceId, gmailId: sent.id });
        res.status(201).json({ id: row.id, recipients: row.recipients, subject: row.subject, created_at: row.created_at });
    } catch (error) {
        mailFail(res, error, 'Errore nell\'invio dell\'email');
    }
});

// ============= ANAGRAFICA FISCALE (Form 5472 / 1120) =============

// Dati fiscali, storico e moneta base scelta valgono per Oakstone e per le aziende nuove, non per Scaling Catalyst.
const NOT_FOR_COMPANY = 'Funzione non attiva per questa azienda';

function taxProfileReply(company, row) {
    return {
        exists: !!row,
        base_currency: company.base_currency || 'EUR',
        profile: row ? taxProfile.present(row) : taxProfile.prefill(company)
    };
}

app.get('/api/companies/:companyId/tax-profile', authenticateToken, async (req, res) => {
    try {
        const company = await ownCompanyRow(req.params.companyId, req.user.id);
        if (!company) return res.status(404).json({ error: 'Azienda non trovata' });
        if (!company.compliance_enabled) return res.status(404).json({ error: NOT_FOR_COMPANY });
        res.json(taxProfileReply(company, await taxProfile.get(pool, company.id)));
    } catch (error) {
        console.error('Errore get tax profile:', error);
        res.status(500).json({ error: 'Errore nel recupero dell\'anagrafica fiscale' });
    }
});

app.put('/api/companies/:companyId/tax-profile', authenticateToken, async (req, res) => {
    try {
        const company = await ownCompanyRow(req.params.companyId, req.user.id);
        if (!company) return res.status(404).json({ error: 'Azienda non trovata' });
        if (!company.compliance_enabled) return res.status(404).json({ error: NOT_FOR_COMPANY });
        const existing = await taxProfile.get(pool, company.id);
        const { values, errors } = taxProfile.clean(req.body, existing ? taxProfile.present(existing) : taxProfile.prefill(company));
        if (errors.length) return res.status(400).json({ error: errors[0], errors });
        const saved = await withTx(async db => {
            const row = await taxProfile.save(db, company.id, req.user.id, values);
            await logChange(db, req, company.id, 'tax_profile', company.id, existing ? 'update' : 'create',
                existing ? taxProfile.present(existing) : null, taxProfile.present(row));
            return row;
        });
        res.json(taxProfileReply(company, saved));
    } catch (error) {
        console.error('Errore put tax profile:', error);
        res.status(500).json({ error: 'Errore nel salvataggio dell\'anagrafica fiscale' });
    }
});

// La moneta base si sceglie quando l'azienda è ancora vuota: con spese, regole o fatture già scritte
// cambiarla falserebbe le cifre del registro.
app.put('/api/companies/:companyId/base-currency', authenticateToken, async (req, res) => {
    try {
        const company = await ownCompanyRow(req.params.companyId, req.user.id);
        if (!company) return res.status(404).json({ error: 'Azienda non trovata' });
        if (!company.compliance_enabled) return res.status(403).json({ error: NOT_FOR_COMPANY });
        const wanted = String(req.body && req.body.base_currency || '').toUpperCase();
        if (!currency.SUPPORTED.includes(wanted)) return res.status(400).json({ error: 'Moneta non supportata' });
        if (wanted === company.base_currency) return res.json(company);
        const used = await pool.query(
            `SELECT (SELECT COUNT(*) FROM expenses WHERE company_id = $1)::int AS expenses,
                    (SELECT COUNT(*) FROM recurring_rules WHERE company_id = $1)::int AS rules,
                    (SELECT COUNT(*) FROM invoices WHERE company_id = $1)::int AS invoices`,
            [company.id]
        );
        const u = used.rows[0];
        if (u.expenses + u.rules + u.invoices > 0) {
            return res.status(409).json({ error: 'Questa azienda ha già spese o fatture: la moneta base non si cambia più.' });
        }
        const row = await withTx(async db => {
            const r = await db.query('UPDATE companies SET base_currency = $1, updated_at = CURRENT_TIMESTAMP WHERE id = $2 RETURNING *', [wanted, company.id]);
            await logChange(db, req, company.id, 'company', company.id, 'update', company, r.rows[0]);
            return r.rows[0];
        });
        res.json(row);
    } catch (error) {
        console.error('Errore base currency:', error);
        res.status(500).json({ error: 'Errore nel cambio della moneta base' });
    }
});

// ============= STORICO (Activity) =============
// Sola lettura. ?limit=100 (max 500), ?before=<id> per sfogliare indietro, ?entity=expense|invoice|…
app.get('/api/companies/:companyId/audit', authenticateToken, async (req, res) => {
    try {
        const company = await ownCompanyRow(req.params.companyId, req.user.id);
        if (!company) return res.status(404).json({ error: 'Azienda non trovata' });
        if (!company.compliance_enabled) return res.status(404).json({ error: NOT_FOR_COMPANY });
        const rows = await audit.list(pool, req.params.companyId, { limit: req.query.limit, beforeId: req.query.before, entity: req.query.entity });
        res.json(rows);
    } catch (error) {
        console.error('Errore get audit:', error);
        res.status(500).json({ error: 'Errore nel recupero dello storico' });
    }
});

// Health check
app.get('/api/health', (req, res) => {
    res.json({ status: 'OK', timestamp: new Date().toISOString() });
});

// Root route
app.get('/', (req, res) => {
    res.json({
        message: 'Numbers API Server',
        version: '1.0.0',
        endpoints: ['/api/health']
    });
});

// Migrations
async function runMigrations() {
    const results = [];

    // Migration 1: invoices.customer_id → allow NULL, SET NULL on customer delete
    try {
        await pool.query(`ALTER TABLE invoices ALTER COLUMN customer_id DROP NOT NULL`);
        results.push('M1a: customer_id NOT NULL dropped');
    } catch (e) { results.push('M1a skipped: ' + e.message); }
    try {
        await pool.query(`ALTER TABLE invoices DROP CONSTRAINT IF EXISTS invoices_customer_id_fkey`);
        results.push('M1b: old fkey dropped');
    } catch (e) { results.push('M1b skipped: ' + e.message); }
    try {
        await pool.query(`ALTER TABLE invoices ADD CONSTRAINT invoices_customer_id_fkey FOREIGN KEY (customer_id) REFERENCES customers(id) ON DELETE SET NULL`);
        results.push('M1c: new fkey SET NULL added ✅');
    } catch (e) { results.push('M1c skipped: ' + e.message); }

    // Migration 2: invoices.currency → aggiunge colonna currency
    try {
        await pool.query(`ALTER TABLE invoices ADD COLUMN currency VARCHAR(10) DEFAULT 'EUR'`);
        results.push('M2: currency column added');
    } catch (e) { results.push('M2 skipped: ' + e.message); }

    // Migration 3: reminders.invoice_id → allow NULL, SET NULL on invoice delete
    try {
        await pool.query(`ALTER TABLE reminders ALTER COLUMN invoice_id DROP NOT NULL`);
        results.push('M2a: invoice_id NOT NULL dropped');
    } catch (e) { results.push('M2a skipped: ' + e.message); }
    try {
        await pool.query(`ALTER TABLE reminders DROP CONSTRAINT IF EXISTS reminders_invoice_id_fkey`);
        results.push('M2b: old fkey dropped');
    } catch (e) { results.push('M2b skipped: ' + e.message); }
    try {
        await pool.query(`ALTER TABLE reminders ADD CONSTRAINT reminders_invoice_id_fkey FOREIGN KEY (invoice_id) REFERENCES invoices(id) ON DELETE SET NULL`);
        results.push('M2c: new fkey SET NULL added ✅');
    } catch (e) { results.push('M2c skipped: ' + e.message); }

    // Migration 6: expense_notes.invoice_id → collega nota alla fattura
    try {
        await pool.query(`ALTER TABLE expense_notes ADD COLUMN IF NOT EXISTS invoice_id INTEGER REFERENCES invoices(id) ON DELETE SET NULL`);
        results.push('M6: expense_notes.invoice_id added ✅');
    } catch (e) { results.push('M6 skipped: ' + e.message); }

    // Migration 5: expense_note_receipts table (file BLOBs)
    try {
        await pool.query(`CREATE TABLE IF NOT EXISTS expense_note_receipts (
            id SERIAL PRIMARY KEY,
            expense_note_id INTEGER NOT NULL REFERENCES expense_notes(id) ON DELETE CASCADE,
            filename VARCHAR(255) NOT NULL,
            mime_type VARCHAR(100) NOT NULL,
            size_bytes INTEGER NOT NULL,
            file_data BYTEA NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )`);
        await pool.query(`CREATE INDEX IF NOT EXISTS idx_receipts_note_id ON expense_note_receipts(expense_note_id)`);
        results.push('M5: expense_note_receipts table created ✅');
    } catch (e) { results.push('M5 skipped: ' + e.message); }

    // Migration 4: expense_notes table
    try {
        await pool.query(`CREATE TABLE IF NOT EXISTS expense_notes (
            id SERIAL PRIMARY KEY,
            company_id INTEGER NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
            description VARCHAR(255) NOT NULL,
            amount DECIMAL(10, 2) NOT NULL,
            action_type VARCHAR(50) DEFAULT 'reimburse',
            customer_name VARCHAR(255),
            date DATE,
            notes TEXT,
            completed BOOLEAN DEFAULT FALSE,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )`);
        results.push('M4: expense_notes table created');
    } catch (e) { results.push('M4 skipped: ' + e.message); }

    // Migration 7: expenses.expense_note_id → spesa automatica collegata alla nota fatturata (dopo M4/M5/M6)
    try {
        await pool.query(`ALTER TABLE expenses ADD COLUMN IF NOT EXISTS expense_note_id INTEGER REFERENCES expense_notes(id) ON DELETE CASCADE`);
        results.push('M7a: expenses.expense_note_id added ✅');
    } catch (e) { results.push('M7a skipped: ' + e.message); }
    // Backfill: crea spese per le note gia' fatturate che non ce l'hanno ancora
    try {
        const bf = await pool.query(`
            INSERT INTO expenses (company_id, description, amount, category, date, expense_note_id)
            SELECT n.company_id,
                   LEFT('Spese rimborsate Fatt. #' || COALESCE(i.invoice_number, n.invoice_id::text) || ' - ' || n.description, 255),
                   n.amount, 'Rimborso fatturato',
                   COALESCE(n.date, n.created_at::date, CURRENT_DATE),
                   n.id
            FROM expense_notes n
            LEFT JOIN invoices i ON n.invoice_id = i.id
            WHERE n.completed = TRUE AND n.action_type = 'invoice' AND n.invoice_id IS NOT NULL
              AND NOT EXISTS (SELECT 1 FROM expenses e WHERE e.expense_note_id = n.id)
            RETURNING id`);
        results.push('M7b: backfill rimborsi -> ' + bf.rowCount + ' spese create ✅');
    } catch (e) { results.push('M7b skipped: ' + e.message); }

    // Migration 8: voci di spesa automatiche (costi API OpenAI/Gemini), una per fornitore per mese
    try {
        await pool.query(`ALTER TABLE expenses ADD COLUMN IF NOT EXISTS auto_source VARCHAR(50)`);
        await pool.query(`ALTER TABLE expenses ADD COLUMN IF NOT EXISTS auto_period VARCHAR(7)`);
        // L'indice unico (company_id, auto_source, auto_period) lo crea M24, che ignora le righe cancellate.
        results.push('M8: expenses.auto_source/auto_period added ✅');
    } catch (e) { results.push('M8 skipped: ' + e.message); }

    // Migration 9: tabella notes (promemoria con testo lungo e alert in-app)
    try {
        await pool.query(`CREATE TABLE IF NOT EXISTS notes (
            id SERIAL PRIMARY KEY,
            company_id INTEGER NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
            title VARCHAR(255) NOT NULL,
            body TEXT,
            due_date DATE NOT NULL,
            done BOOLEAN DEFAULT FALSE,
            done_at TIMESTAMP,
            snoozed_until DATE,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )`);
        await pool.query(`CREATE INDEX IF NOT EXISTS idx_notes_company_id ON notes(company_id)`);
        await pool.query(`CREATE INDEX IF NOT EXISTS idx_notes_due_date ON notes(due_date)`);
        results.push('M9: tabella notes creata ✅');
    } catch (e) { results.push('M9 skipped: ' + e.message); }

    // Migration 10: reminders.recurrence — il form la inviava da sempre ma non veniva salvata
    try {
        await pool.query(`ALTER TABLE reminders ADD COLUMN IF NOT EXISTS recurrence VARCHAR(20) DEFAULT 'once'`);
        await pool.query(`UPDATE reminders SET recurrence = 'once' WHERE recurrence IS NULL`);
        results.push('M10: reminders.recurrence aggiunta ✅');
    } catch (e) { results.push('M10 skipped: ' + e.message); }

    // Migration 11: regole delle spese ricorrenti (abbonamenti/tool business)
    try {
        await pool.query(`CREATE TABLE IF NOT EXISTS recurring_rules (
            id SERIAL PRIMARY KEY,
            company_id INTEGER NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
            name VARCHAR(255) NOT NULL,
            amount DECIMAL(10, 2) NOT NULL,
            category VARCHAR(100),
            frequency VARCHAR(20) DEFAULT 'monthly',
            day_of_month INTEGER DEFAULT 1,
            start_period VARCHAR(7) NOT NULL,
            end_period VARCHAR(7),
            active BOOLEAN DEFAULT TRUE,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )`);
        await pool.query(`CREATE INDEX IF NOT EXISTS idx_recurring_company ON recurring_rules(company_id)`);
        results.push('M11: recurring_rules creata ✅');
    } catch (e) { results.push('M11 skipped: ' + e.message); }

    // Migration 12: conto di addebito e tipo (fisso/variabile) su regole e spese.
    // Solo colonne in più: le righe esistenti restano come sono (regole = fisse, spese = confermate).
    try {
        await pool.query(`ALTER TABLE recurring_rules ADD COLUMN IF NOT EXISTS account VARCHAR(120)`);
        await pool.query(`ALTER TABLE recurring_rules ADD COLUMN IF NOT EXISTS cost_type VARCHAR(10) NOT NULL DEFAULT 'fixed'`);
        await pool.query(`ALTER TABLE expenses ADD COLUMN IF NOT EXISTS account VARCHAR(120)`);
        await pool.query(`ALTER TABLE expenses ADD COLUMN IF NOT EXISTS cost_type VARCHAR(10)`);
        await pool.query(`ALTER TABLE expenses ADD COLUMN IF NOT EXISTS amount_confirmed BOOLEAN NOT NULL DEFAULT TRUE`);
        results.push('M12: conto e tipo su regole e spese ✅');
    } catch (e) { results.push('M12 skipped: ' + e.message); }

    // Migration 13: registro dei bonifici preparati su Wise.
    try {
        await wisePayments.ensureTable(pool);
        results.push('M13: wise_payments creata ✅');
    } catch (e) { results.push('M13 skipped: ' + e.message); }

    // Migration 14: email dei clienti e registro delle email partite da Numbers.
    try {
        await pool.query(`ALTER TABLE customers ADD COLUMN IF NOT EXISTS email VARCHAR(300)`);
        await mailLog.ensureTable(pool);
        results.push('M14: customers.email e sent_emails ✅');
    } catch (e) { results.push('M14 skipped: ' + e.message); }

    // Migration 15: bonifici in uscita (per i prelievi di Personals) e quota prelievo dei beneficiari.
    try {
        await withdrawals.ensureTables(pool);
        results.push('M15: wise_outgoing e quota prelievo ✅');
    } catch (e) { results.push('M15 skipped: ' + e.message); }

    // Migration 16: link di controllo (dashboard del fornitore) sulle regole ricorrenti.
    try {
        await pool.query(`ALTER TABLE recurring_rules ADD COLUMN IF NOT EXISTS link VARCHAR(500)`);
        results.push('M16: recurring_rules.link ✅');
    } catch (e) { results.push('M16 skipped: ' + e.message); }

    // Migration 17: spese e regole in euro o in dollari. `amount` resta in euro; la cifra scritta
    // in un'altra valuta va in `amount_original`.
    try {
        await pool.query(`ALTER TABLE expenses ADD COLUMN IF NOT EXISTS currency VARCHAR(3) NOT NULL DEFAULT 'EUR'`);
        await pool.query(`ALTER TABLE expenses ADD COLUMN IF NOT EXISTS amount_original DECIMAL(12, 2)`);
        await pool.query(`ALTER TABLE recurring_rules ADD COLUMN IF NOT EXISTS currency VARCHAR(3) NOT NULL DEFAULT 'EUR'`);
        results.push('M17: valuta su spese e regole ✅');
    } catch (e) { results.push('M17 skipped: ' + e.message); }

    // Migration 18: sito del fornitore anche sulle spese (dà il logo nella lista).
    try {
        await pool.query(`ALTER TABLE expenses ADD COLUMN IF NOT EXISTS link VARCHAR(500)`);
        results.push('M18: expenses.link ✅');
    } catch (e) { results.push('M18 skipped: ' + e.message); }

    // Migration 19: logo dell'azienda (app) e versione per le fatture.
    try {
        await companyLogo.ensureColumns(pool);
        results.push('M19: companies.logo e logo_invoice ✅');
    } catch (e) { results.push('M19 skipped: ' + e.message); }

    // Migration 20: moneta base per azienda. EUR per tutte (Scaling Catalyst resta com'è);
    // USD per Oakstone Thirteen, ma solo la prima volta (quando la colonna nasce) e solo se non ha
    // ancora spese, regole o fatture: con dati già scritti in euro girarla falserebbe le cifre.
    try {
        // Conformità per azienda (storico, cancellazione morbida, dati fiscali, Activity): accesa per tutte,
        // anche per quelle create in futuro, e spenta per Scaling Catalyst (id 13), che resta com'era.
        await pool.query(`ALTER TABLE companies ADD COLUMN IF NOT EXISTS compliance_enabled BOOLEAN NOT NULL DEFAULT TRUE`);
        await pool.query(`UPDATE companies SET compliance_enabled = FALSE WHERE id = 13 AND name ILIKE 'scaling%' AND compliance_enabled`);
        const had = await pool.query(`SELECT 1 FROM information_schema.columns WHERE table_name = 'companies' AND column_name = 'base_currency'`);
        await pool.query(`ALTER TABLE companies ADD COLUMN IF NOT EXISTS base_currency VARCHAR(3) NOT NULL DEFAULT 'EUR'`);
        let note = '';
        if (had.rows.length === 0) {
            const usd = await pool.query(
                `UPDATE companies SET base_currency = 'USD'
                 WHERE id = 14 AND name ILIKE 'oakstone%'
                   AND NOT EXISTS (SELECT 1 FROM expenses WHERE company_id = 14)
                   AND NOT EXISTS (SELECT 1 FROM recurring_rules WHERE company_id = 14)
                   AND NOT EXISTS (SELECT 1 FROM invoices WHERE company_id = 14)`
            );
            note = usd.rowCount ? ' (Oakstone → USD)' : ' (Oakstone non girata: ha già dati o non c\'è)';
        }
        results.push('M20: companies.base_currency ✅' + note);
    } catch (e) { results.push('M20 skipped: ' + e.message); }

    // Migration 21: anagrafica fiscale (una riga per azienda).
    try {
        await taxProfile.ensureTable(pool);
        results.push('M21: company_tax_profile ✅');
    } catch (e) { results.push('M21 skipped: ' + e.message); }

    // Migration 22: il cambio usato si salva in colonne sue (non più solo nel testo delle note) su spese e fatture.
    // Su una fattura in valuta diversa dalla base, base_total è il totale nella moneta base.
    try {
        await pool.query(`ALTER TABLE expenses ADD COLUMN IF NOT EXISTS fx_rate DECIMAL(14, 6)`);
        await pool.query(`ALTER TABLE expenses ADD COLUMN IF NOT EXISTS fx_rate_date DATE`);
        await pool.query(`ALTER TABLE expenses ADD COLUMN IF NOT EXISTS fx_source VARCHAR(60)`);
        await pool.query(`ALTER TABLE invoices ADD COLUMN IF NOT EXISTS base_total DECIMAL(12, 2)`);
        await pool.query(`ALTER TABLE invoices ADD COLUMN IF NOT EXISTS fx_rate DECIMAL(14, 6)`);
        await pool.query(`ALTER TABLE invoices ADD COLUMN IF NOT EXISTS fx_rate_date DATE`);
        await pool.query(`ALTER TABLE invoices ADD COLUMN IF NOT EXISTS fx_source VARCHAR(60)`);
        results.push('M22: fx_rate/fx_rate_date/fx_source su spese e fatture ✅');
    } catch (e) { results.push('M22 skipped: ' + e.message); }

    // Migration 23: storico delle modifiche (audit_log), di sola scrittura.
    try {
        await audit.ensureTable(pool);
        results.push('M23: audit_log ✅');
    } catch (e) { results.push('M23 skipped: ' + e.message); }

    // Migration 24: cancellazioni morbide (deleted_at) su spese, fatture, note spese e ricevute.
    // L'indice unico delle voci automatiche ignora le righe cancellate, così il comportamento di prima
    // (una voce automatica tolta può rinascere) non cambia.
    try {
        for (const table of ['expenses', 'invoices', 'expense_notes', 'expense_note_receipts']) {
            try {
                await pool.query(`ALTER TABLE ${table} ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMP`);
                await pool.query(`ALTER TABLE ${table} ADD COLUMN IF NOT EXISTS deleted_by INTEGER`);
            } catch (e) { results.push(`M24 ${table} skipped: ` + e.message); }
        }
        await pool.query(`CREATE UNIQUE INDEX IF NOT EXISTS idx_expenses_auto_live
            ON expenses(company_id, auto_source, auto_period) WHERE auto_source IS NOT NULL AND deleted_at IS NULL`);
        await pool.query(`DROP INDEX IF EXISTS idx_expenses_auto`);
        results.push('M24: deleted_at su spese, fatture, note e ricevute ✅');
    } catch (e) { results.push('M24 skipped: ' + e.message); }

    // Migration 25: una fattura già inviata non si cancella mai davvero (trigger sul database).
    try {
        await audit.ensureSentInvoiceGuard(pool);
        results.push('M25: fatture inviate protette ✅');
    } catch (e) { results.push('M25 skipped: ' + e.message); }

    // Migration 26: registro dei movimenti Wise (di sola scrittura), classificazioni, nomi «Proprietario», saldi dei prestiti.
    try {
        await wiseLedger.ensureTables(pool);
        results.push('M26: registro movimenti Wise ✅');
    } catch (e) { results.push('M26 skipped: ' + e.message); }

    // Migration 27: toglie (archiviandoli) i movimenti di un'altra società finiti nel Wise di Oakstone. Una volta sola.
    try {
        const r = await wiseCleanup.run(pool);
        results.push(r.applied ? `M27: pulizia Wise Oakstone ✅ ${r.movements} movimenti, ${r.withdrawals} prelievi` : `M27: ${r.reason}`);
    } catch (e) { results.push('M27 skipped: ' + e.message); }

    // Migration 28: spunta «Pagata» sulle fatture (paid, paid_date) e allineamento dello storico, una volta sola:
    // saldato tutto ciò che è prima di novembre 2026, tranne ottobre di della Vittoria e Limitless.
    try {
        await invoicePayments.ensureColumns(pool);
        const r = await invoicePayments.runBackfill(pool);
        if (r.applied) {
            console.log(r.lines.join('\n'));
            results.push(`M28: fatture pagate ✅ ${r.paid} saldate, ${r.unpaid} da incassare`);
        } else results.push(`M28: ${r.reason}`);
    } catch (e) { results.push('M28 skipped: ' + e.message); }

    // Migration 29: promemoria «fatture da fare», i clienti tolti dal suggerimento del mese.
    try {
        await invoiceReminders.ensureTable(pool);
        results.push('M29: invoice_reminder_skips ✅');
    } catch (e) { results.push('M29 skipped: ' + e.message); }

    console.log('Migrations:', results.join(' | '));
    return results;
}

// Manual migration endpoint (protetto: richiede autenticazione + segreto in header).
// Se MIGRATE_SECRET non è configurato, l'endpoint è disabilitato (404).
app.get('/api/migrate', authenticateToken, async (req, res) => {
    if (!process.env.MIGRATE_SECRET) {
        return res.status(404).json({ error: 'Not found' });
    }
    if (req.headers['x-migrate-secret'] !== process.env.MIGRATE_SECRET) {
        return res.status(403).json({ error: 'Non autorizzato' });
    }
    const results = await runMigrations();
    res.json({ results });
});

// Start server
const server = app.listen(PORT, async () => {
    console.log(`Numbers server running on port ${PORT}`);
    await runMigrations();
});

// Graceful shutdown
process.on('SIGTERM', () => {
    console.log('SIGTERM signal received: closing HTTP server');
    server.close(() => {
        pool.end();
        process.exit(0);
    });
});
