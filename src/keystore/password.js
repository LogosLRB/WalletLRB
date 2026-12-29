// Password policy P0-1.4 for the wallet keystore (v2, mnemonic-backed).
//
// `passwordError(password)` returns a human-readable rejection reason,
// or null when the password satisfies the policy. keystore/index.js
// calls it before persisting anything; the behavioral contract lives in
// test/keystore/upgrade39.test.js (vitest) and
// test/keystore/password.test.js (node:test).
//
// Policy:
//   - a non-empty string of 12..128 code points;
//   - well-formed Unicode (no unpaired surrogates — the crypto pipeline
//     below encodes UTF-8 and cannot round-trip them);
//   - no leading/trailing whitespace;
//   - at least one letter AND at least one non-letter character, so
//     both digit-backed and passphrase-style (space-separated) secrets
//     qualify while letter-only strings do not;
//   - must not contain the word "password" in any casing;
//   - no run of more than 4 identical characters in a row.

const MIN_LENGTH = 12;
const MAX_LENGTH = 128;
const MAX_RUN = 4;

export function passwordError(password) {
    if (typeof password !== "string") {
        return "password must be a string";
    }
    if (!isWellFormedUnicode(password)) {
        return "password must be well-formed Unicode (no lone surrogates)";
    }
    if (password.length === 0) {
        return "password must not be empty";
    }
    const length = [...password].length;
    if (length < MIN_LENGTH) {
        return `password must be at least ${MIN_LENGTH} characters`;
    }
    if (length > MAX_LENGTH) {
        return `password must be at most ${MAX_LENGTH} characters`;
    }
    if (password !== password.trim()) {
        return "password must not start or end with whitespace";
    }
    if (!/\p{L}/u.test(password)) {
        return "password must contain at least one letter";
    }
    if (!/\P{L}/u.test(password)) {
        return "password must contain at least one non-letter character (digit, symbol or space)";
    }
    if (/password/i.test(password)) {
        return "password must not contain the word 'password'";
    }
    if (hasLongRun(password)) {
        return `password must not contain more than ${MAX_RUN} identical characters in a row`;
    }
    return null;
}

// UTF-16 scan without String.prototype.isWellFormed so the check also
// works in older browser builds bundled from this module.
function isWellFormedUnicode(value) {
    for (let i = 0; i < value.length; i++) {
        const unit = value.charCodeAt(i);
        if (unit >= 0xdc00 && unit <= 0xdfff) {
            return false; // unpaired low surrogate
        }
        if (unit >= 0xd800 && unit <= 0xdbff) {
            const next = i + 1 < value.length ? value.charCodeAt(i + 1) : 0;
            if (next < 0xdc00 || next > 0xdfff) {
                return false; // unpaired high surrogate
            }
            i++;
        }
    }
    return true;
}

function hasLongRun(value) {
    let previous = NaN;
    let run = 0;
    for (const point of value) {
        const current = point.codePointAt(0);
        run = current === previous ? run + 1 : 1;
        if (run > MAX_RUN) {
            return true;
        }
        previous = current;
    }
    return false;
}
