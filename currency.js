// Spese in euro o in dollari (24/10/2026, Federico: «le spese mi devi dare modo di metterle
// sia in euro che in dollari»).
//
// Principio: `expenses.amount` resta SEMPRE in euro, così totali, Dashboard e report non
// cambiano. Una spesa in dollari tiene anche la cifra scritta (`amount_original`) e la sua
// valuta (`currency`); gli euro si calcolano al cambio BCE del giorno della spesa (o di oggi,
// se la data è nel futuro). Per una spesa in euro `amount_original` resta vuoto.

const SUPPORTED = ['EUR', 'USD'];

function normalizeCurrency(value, fallback = 'EUR') {
    const c = String(value || '').trim().toUpperCase();
    return SUPPORTED.includes(c) ? c : fallback;
}

const round2 = n => Math.round(n * 100) / 100;

function isoToday(now = new Date()) {
    return now.toISOString().slice(0, 10);
}

// { eur, original }: gli euro da salvare in `amount` e la cifra originale (null se è già in euro).
// `toEurRate(currency, day|'latest')` → { rate } è quella di ai-costs.js (Frankfurter/BCE).
async function toEurAmount(amount, currency, day, toEurRate, now = new Date()) {
    const value = round2(parseFloat(amount));
    const cur = normalizeCurrency(currency);
    if (cur === 'EUR') return { eur: value, original: null, currency: 'EUR' };
    const d = String(day || '').slice(0, 10);
    const when = /^\d{4}-\d{2}-\d{2}$/.test(d) && d <= isoToday(now) ? d : 'latest';
    const { rate } = await toEurRate(cur, when);
    return { eur: round2(value * rate), original: value, currency: cur };
}

// Moneta base dell'azienda (companies.base_currency): in che valuta è scritto `amount` di spese e fatture.
// Scaling Catalyst resta in EUR; Oakstone Thirteen è in USD.
const FX_SOURCE = 'ECB via Frankfurter';

function isIsoDay(value) {
    return typeof value === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(value);
}

// Converte una cifra scritta in `cur` (qualsiasi codice a tre lettere) nella moneta base.
// Ritorna { amount, original, currency, fx_rate, fx_rate_date, fx_source }:
//  - `amount` è nella moneta base; `original` e `currency` tengono la cifra come è stata scritta
//    (original è null se la valuta è già quella base);
//  - il cambio usato (1 `currency` = fx_rate base) si salva con la sua data: niente più solo nelle note.
// `rateFn(currency, day|'latest', base)` → { rate, date } è ai-costs.toEurRate (BCE/Frankfurter).
async function convertToBase(amount, cur, day, base, rateFn, now = new Date()) {
    const value = round2(parseFloat(amount));
    if (cur === base) return { amount: value, original: null, currency: cur, fx_rate: null, fx_rate_date: null, fx_source: null };
    const d = String(day || '').slice(0, 10);
    const when = isIsoDay(d) && d <= isoToday(now) ? d : 'latest';
    const r = await rateFn(cur, when, base);
    return {
        amount: round2(value * r.rate), original: value, currency: cur,
        fx_rate: r.rate, fx_rate_date: isIsoDay(r.date) ? r.date : null, fx_source: FX_SOURCE
    };
}

// Come toEurAmount, ma verso la moneta base dell'azienda; senza valuta (o con una non supportata) la cifra è nella base.
async function toBaseAmount(amount, currency, day, base, rateFn, now = new Date()) {
    const b = normalizeCurrency(base);
    return convertToBase(amount, normalizeCurrency(currency, b), day, b, rateFn, now);
}

module.exports = { SUPPORTED, FX_SOURCE, normalizeCurrency, toEurAmount, toBaseAmount, convertToBase };
