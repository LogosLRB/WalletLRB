// Offline DCM wallet primitives. The caller supplies authenticated history.
import { blake3 } from "@noble/hashes/blake3";
import { bytesToHex, concatBytes, hexToBytes } from "@noble/hashes/utils";
import { generateNonce, importKey, open, seal } from "./crypto/aes_gcm.js";
import { AES_NONCE_BYTES, AES_TAG_BYTES } from "./crypto/constants.js";
import { keyedHash } from "./crypto/blake3.js";
import { dcmDeliveryBytes, openDcmOpening, sealDcmOpening } from "./dcm_envelope.js";
import { claimNoteCommitment, claimOutputRho } from "./dcm_note.js";
import { validateDcmRecipient } from "./dcm_recipient.js";
import { V2, FEE51 } from "./shielded_format.js";
import { b64, call50, isDigest50, prepareTransfer50, randomDigest50 } from "./shielded50.js";
import { getState, replaceDcmRecoveryEnvelope } from "./wallet_store.js";

export { createDcmRecipientAddress, validateDcmRecipient } from "./dcm_recipient.js";

const DENOMINATIONS = new Set([1_000_000, 10_000_000, 100_000_000, 1_000_000_000]);
const ZERO = "00".repeat(32);
const STORAGE = "LOGOS/DCM/wallet-recovery/v1";
const BACKUP = "LOGOS/DCM/wallet-backup/v1";
const MAX_BACKUP_BYTES = 4 * 1024 * 1024;
const DEPTH = 32;
const text = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });
const hex32 = value => typeof value === "string" && value.length === 64 && /^[0-9a-f]{64}$/.test(value);
const domain32 = value => hex32(value) && value !== ZERO;
const amountBytes = value => {
    const bytes = new Uint8Array(8);
    new DataView(bytes.buffer).setBigUint64(0, BigInt(value), true);
    return bytes;
};
const dcmHash = (kind, bytes) => blake3(bytes, { context: text.encode(`LOGOS/DCM/${kind}/v1`) });

function recoveryRecord(record) {
    const { kind, denomination } = record ?? {};
    if (DENOMINATIONS.has(denomination)) {
        if (kind === "capsule" && hex32(record.ownerSecret) && hex32(record.rho)) {
            return { kind, denomination, ownerSecret: record.ownerSecret, rho: record.rho };
        }
        if (kind === "delivery" && hex32(record.nullifier) && record.cm !== ZERO &&
            [record.cm, record.rho, record.rcm].every(isDigest50)) {
            return { kind, denomination, nullifier: record.nullifier, cm: record.cm, rho: record.rho, rcm: record.rcm };
        }
    }
    throw new TypeError("Invalid DCM recovery record");
}

function capsuleIdentifiers(domain, capsule) {
    const record = recoveryRecord(capsule);
    if (!domain32(domain) || record.kind !== "capsule") throw new TypeError("Invalid DCM capsule context");
    const secret = hexToBytes(record.ownerSecret);
    const rho = hexToBytes(record.rho);
    let owner, opening, spend;
    try {
        owner = dcmHash("owner", secret);
        opening = concatBytes(hexToBytes(domain), amountBytes(record.denomination), owner, rho);
        const commitment = dcmHash("capsule", opening);
        const capsuleCommitment = bytesToHex(commitment);
        if (capsuleCommitment === ZERO) throw new Error("Empty DCM capsule commitment");
        spend = concatBytes(secret, commitment);
        const nullifier = bytesToHex(dcmHash("nullifier", spend));
        return { ownerCommit: bytesToHex(owner), capsuleCommitment, nullifier };
    } finally {
        secret.fill(0);
        rho.fill(0);
        owner?.fill(0);
        opening?.fill(0);
        spend?.fill(0);
    }
}

/** Derive the deposit commitment and the claim nullifier. */
export function dcmCapsuleIdentifiers(domain, capsule) {
    const { capsuleCommitment, nullifier } = capsuleIdentifiers(domain, capsule);
    return { capsuleCommitment, nullifier };
}

/** Derive the output of the DCM claim AIR for an asset-zero note. */
export function deriveDcmClaimOutput(nullifier, denomination, apk, rcm) {
    if (!hex32(nullifier) || !DENOMINATIONS.has(denomination) || !isDigest50(apk) || !isDigest50(rcm)) {
        throw new TypeError("Invalid DCM claim output");
    }
    const rho = claimOutputRho(nullifier);
    return { kind: "delivery", denomination, nullifier, cm: claimNoteCommitment(denomination, apk, rho, rcm), rho, rcm };
}

const merkleNode = (left, right) => bytesToHex(dcmHash("merkle-node", concatBytes(hexToBytes(left), hexToBytes(right))));

/** Build a private native-prover witness from the complete, locally held eligible deposit prefix. */
export function prepareDcmClaim(domain, capsule, anchor, address, recipientOptions) {
    const { apk } = validateDcmRecipient(domain, address, recipientOptions);
    const { denomination, ownerSecret, rho } = recoveryRecord(capsule);
    const { network, denomination: poolDenomination, root, commitments } = anchor ?? {};
    if (network !== domain || poolDenomination !== denomination || !hex32(root) || !Array.isArray(commitments)) {
        throw new TypeError("Invalid DCM capsule anchor");
    }
    const { capsuleCommitment, nullifier, ownerCommit } = capsuleIdentifiers(domain, capsule);
    let level = Array.from(commitments);
    if (!level.every(domain32) || new Set(level).size !== level.length) throw new TypeError("Invalid DCM capsule prefix");
    const index = level.indexOf(capsuleCommitment);
    if (index < 0) throw new Error("DCM capsule is missing from this anchor");

    const siblings = [];
    let pos = index, empty = ZERO;
    for (let depth = 0; depth < DEPTH; depth++) {
        const siblingIndex = pos % 2 === 0 ? pos + 1 : pos - 1;
        siblings.push(level[siblingIndex] ?? empty);
        const parents = [];
        for (let i = 0; i < level.length; i += 2) parents.push(merkleNode(level[i], level[i + 1] ?? empty));
        level = parents;
        pos = Math.floor(pos / 2);
        empty = merkleNode(empty, empty);
    }
    if (level[0] !== root) throw new Error("DCM capsule prefix does not match the anchor root");

    const rcm = randomDigest50();
    const delivery = deriveDcmClaimOutput(nullifier, denomination, apk, rcm);
    if (delivery.cm === ZERO) throw new Error("Empty DCM claim commitment");
    return {
        anchor: { network: domain, denomination, root },
        claim: { nullifier, cm: delivery.cm },
        witness: { capsule: { network: domain, denomination, owner_commit: ownerCommit, rho },
            secret: ownerSecret, index, siblings, apk, rcm },
        delivery,
    };
}

function openingContext(kind, domain, denomination, ...identifiers) {
    if (!domain32(domain) || !DENOMINATIONS.has(denomination)) throw new TypeError("Invalid DCM delivery context");
    return concatBytes(text.encode(`LOGOS/DCM/wallet-envelope/${kind}/v1\0`), hexToBytes(domain),
        amountBytes(denomination), ...identifiers.map(hexToBytes));
}

/** Encrypt a capsule opening for private handoff to the claimant. */
export async function sealDcmCapsule(domain, capsule, address, recipientOptions) {
    const recipient = validateDcmRecipient(domain, address, recipientOptions);
    const { denomination, ownerSecret, rho } = recoveryRecord(capsule);
    const { capsuleCommitment } = capsuleIdentifiers(domain, capsule);
    const context = openingContext("capsule", domain, denomination, capsuleCommitment);
    const plaintext = new Uint8Array(64);
    try {
        const secret = hexToBytes(ownerSecret), blinder = hexToBytes(rho);
        plaintext.set(secret);
        plaintext.set(blinder, 32);
        secret.fill(0);
        blinder.fill(0);
        return { denomination, capsuleCommitment, ciphertext: await sealDcmOpening(recipient, context, plaintext) };
    } finally {
        plaintext.fill(0);
    }
}

export async function openDcmCapsule(keys, domain, envelope) {
    const { denomination, capsuleCommitment, ciphertext } = envelope ?? {};
    if (!domain32(domain) || keys?.domain !== domain || !domain32(capsuleCommitment) || !DENOMINATIONS.has(denomination)) {
        return null;
    }
    const context = openingContext("capsule", domain, denomination, capsuleCommitment);
    const plaintext = await openDcmOpening(keys, context, ciphertext, 64);
    if (!plaintext) return null;
    try {
        const record = { kind: "capsule", denomination, ownerSecret: bytesToHex(plaintext.subarray(0, 32)),
            rho: bytesToHex(plaintext.subarray(32)) };
        return capsuleIdentifiers(domain, record).capsuleCommitment === capsuleCommitment ? record : null;
    } finally {
        plaintext.fill(0);
    }
}

function matchesDelivery(apk, record) {
    const { nullifier, denomination, rho, rcm, cm } = record;
    return claimOutputRho(nullifier) === rho && claimNoteCommitment(denomination, apk, rho, rcm) === cm;
}

/** Encrypt the claim note blinder. The other opening fields come from the claim. */
export async function sealDcmDelivery(domain, delivery, address, recipientOptions) {
    const recipient = validateDcmRecipient(domain, address, recipientOptions);
    const record = recoveryRecord(delivery);
    if (record.kind !== "delivery" || !matchesDelivery(recipient.apk, record)) {
        throw new Error("DCM delivery does not open the recipient's claim commitment");
    }
    const context = openingContext("delivery", domain, record.denomination, record.nullifier, record.cm);
    const plaintext = hexToBytes(record.rcm);
    try {
        return await sealDcmOpening(recipient, context, plaintext);
    } finally {
        plaintext.fill(0);
    }
}

export async function openDcmDelivery(keys, domain, claim, ciphertext) {
    const { denomination, nullifier, cm } = claim ?? {};
    if (!domain32(domain) || keys?.domain !== domain || !DENOMINATIONS.has(denomination) ||
        !hex32(nullifier) || cm === ZERO || !isDigest50(cm)) return null;
    const context = openingContext("delivery", domain, denomination, nullifier, cm);
    const plaintext = await openDcmOpening(keys, context, ciphertext, 32);
    if (!plaintext) return null;
    try {
        const rcm = bytesToHex(plaintext);
        if (!isDigest50(rcm)) return null;
        const record = deriveDcmClaimOutput(nullifier, denomination, keys.apk, rcm);
        return record.cm === cm ? record : null;
    } finally {
        plaintext.fill(0);
    }
}

function deliveryCommitment(domain, claim, raw) {
    const { denomination, nullifier, cm } = claim ?? {};
    if (!raw || !domain32(domain) || !DENOMINATIONS.has(denomination) ||
        !hex32(nullifier) || cm === ZERO || !isDigest50(cm)) return null;
    return bytesToHex(dcmHash("delivery", concatBytes(hexToBytes(domain), amountBytes(denomination),
        hexToBytes(nullifier), hexToBytes(cm), raw)));
}

/** Compute the DCMR v2 delivery digest over canonical Base64 or raw bytes. */
export function dcmDeliveryCommitment(domain, claim, ciphertext) {
    return deliveryCommitment(domain, claim, dcmDeliveryBytes(ciphertext));
}

/** The caller authenticates the chain, claim metadata and digest before fetching. */
export async function openCommittedDcmDelivery(keys, domain, claim, commitment, ciphertext) {
    if (!hex32(commitment) || keys?.domain !== domain) return null;
    const raw = dcmDeliveryBytes(ciphertext);
    if (deliveryCommitment(domain, claim, raw) !== commitment) return null;
    return openDcmDelivery(keys, domain, claim, b64(raw));
}

/**
 * Import the native dcm-lab observer's exact export. Supply its pin via a
 * trusted local channel after certified replay, never from the file server.
 * Version 2 includes every commitment and the ordinary spent index.
 */
export async function scanDcmArchive(keys, pin, bytes, records = []) {
    const { domain, profile, tip, digest } = pin ?? {};
    if (!domain32(domain) || keys?.domain !== domain || !hex32(profile) || !hex32(digest) ||
        !Number.isSafeInteger(tip?.height) || tip.height < 0 || !hex32(tip.id) ||
        (tip.height === 0 && tip.id !== profile) ||
        !(bytes instanceof Uint8Array) || bytes.length > 10 * 1024 * 1024) {
        throw new TypeError("Invalid DCM archive pin or size");
    }
    const raw = Uint8Array.from(bytes);
    if (bytesToHex(dcmHash("archive", raw)) !== digest) throw new Error("DCM archive digest mismatch");
    const archive = JSON.parse(decoder.decode(raw));
    const mixed = archive?.version === 2;
    if ((!mixed && archive?.version !== 1) || archive.domain !== domain || archive.profile !== profile ||
        archive.tip?.height !== tip.height || archive.tip.id !== tip.id ||
        !Array.isArray(archive.claims) || archive.claims.length > 4096) {
        throw new Error("DCM archive does not match the pinned history");
    }
    const leaves = mixed ? archive.leaves : archive.claims.map(row => row?.cm);
    const ordinaryNullifiers = mixed ? archive.ordinaryNullifiers : [];
    if (!Array.isArray(leaves) || leaves.length > 4096 || !Array.isArray(ordinaryNullifiers) ||
        ordinaryNullifiers.length !== leaves.length - archive.claims.length ||
        ordinaryNullifiers.length % 2 !== 0 || new Set(ordinaryNullifiers).size !== ordinaryNullifiers.length) {
        throw new Error("Invalid DCM archive accounting");
    }
    let previous = 0, next = 0;
    for (const row of archive.claims) {
        const { index, height, valueId, delivery, deliveryCommitment } = row ?? {};
        if (!Number.isSafeInteger(index) || index < next || index >= leaves.length ||
            (index - next) % 2 !== 0 || (!mixed && index !== next) ||
            !Number.isSafeInteger(height) || height <= previous + (index - next) / 2 || height > tip.height ||
            !hex32(valueId) || (height === tip.height && valueId !== tip.id)) {
            throw new Error("Invalid DCM archive position");
        }
        if (delivery !== undefined || deliveryCommitment !== undefined) {
            if (!hex32(deliveryCommitment) || dcmDeliveryCommitment(domain, row, delivery) !== deliveryCommitment) {
                throw new Error("Invalid DCM archive delivery");
            }
        }
        previous = height;
        next = index + 1;
    }
    if (previous + (leaves.length - next) / 2 > tip.height) throw new Error("Invalid DCM archive height");
    return scanDcmClaims(keys, { version: 1, domain, root: archive.root, leaves,
        claims: archive.claims, ordinaryNullifiers, ...(mixed ? { format: V2, fee: FEE51 } : {}) }, records);
}

function recoverySeed(root, domain) {
    const seed = root?.ed25519Seed;
    if (!domain32(domain) || !(seed instanceof Uint8Array) || seed.length !== 32) {
        throw new TypeError("DCM recovery requires an unlocked wallet and a network domain");
    }
    return seed;
}

async function recoveryStorage(root, domain) {
    const seed = recoverySeed(root, domain);
    const scope = bytesToHex(keyedHash(seed, `${STORAGE}/scope/${domain}`));
    const raw = keyedHash(seed, `${STORAGE}/key/${domain}`);
    try {
        return { scope, key: await importKey(raw), aad: text.encode(`${STORAGE}/${domain}/${scope}`) };
    } finally {
        raw.fill(0);
    }
}

async function readRecovery({ scope, key, aad }) {
    const previous = (await getState()).dcmRecovery?.[scope];
    if (previous === undefined) return { previous, records: [] };
    return { previous, records: await decryptRecords({ key, aad }, previous) };
}

async function decryptRecords({ key, aad }, envelope) {
    const plaintext = await open(key, hexToBytes(envelope.nonce), hexToBytes(envelope.cipher), aad);
    try {
        const records = JSON.parse(decoder.decode(plaintext));
        if (!Array.isArray(records)) throw new TypeError("Invalid DCM recovery envelope contents");
        return records.map(recoveryRecord);
    } finally {
        plaintext.fill(0);
    }
}

async function encryptRecords({ key, aad }, records, maxBytes = Infinity) {
    const plaintext = text.encode(JSON.stringify(records));
    try {
        if (plaintext.length + AES_TAG_BYTES > maxBytes) throw new RangeError("DCM backup exceeds the size limit");
        const nonce = generateNonce();
        const cipher = await seal(key, nonce, plaintext, aad);
        return { nonce: bytesToHex(nonce), cipher: bytesToHex(cipher) };
    } finally {
        plaintext.fill(0);
    }
}

async function mergeRecovery(storage, incoming) {
    for (;;) {
        const { previous, records } = await readRecovery(storage);
        const seen = new Set(records.map(entry => JSON.stringify(entry)));
        const additions = [];
        for (const record of incoming) {
            const serialized = JSON.stringify(record);
            if (seen.has(serialized)) continue;
            seen.add(serialized);
            additions.push(record);
        }
        if (additions.length === 0) return;
        const next = await encryptRecords(storage, [...records, ...additions]);
        if (await replaceDcmRecoveryEnvelope(storage.scope, previous, next)) return;
    }
}

/** Durably save an opening before funding or submitting a claim. Exact retries are idempotent. */
export async function saveDcmRecovery(root, domain, record) {
    const normalized = recoveryRecord(record);
    await mergeRecovery(await recoveryStorage(root, domain), [normalized]);
}

/** Recover private records after unlock on a device with this wallet's IndexedDB. */
export async function loadDcmRecovery(root, domain) {
    return (await readRecovery(await recoveryStorage(root, domain))).records;
}

async function backupKey(root, domain) {
    const raw = keyedHash(recoverySeed(root, domain), `${BACKUP}/key/${domain}`);
    try {
        return { key: await importKey(raw), aad: text.encode(`${BACKUP}/${domain}`) };
    } finally {
        raw.fill(0);
    }
}

/** Export portable encrypted recovery records. Retain the wallet mnemonic separately. */
export async function exportDcmBackup(root, domain) {
    const records = await loadDcmRecovery(root, domain);
    return { version: 1, ...await encryptRecords(await backupKey(root, domain), records, MAX_BACKUP_BYTES) };
}

/** Authenticate the entire backup before atomically merging it into the unlocked wallet. */
export async function restoreDcmBackup(root, domain, backup) {
    const { version, nonce, cipher } = backup ?? {};
    if (version !== 1 || typeof nonce !== "string" || nonce.length !== AES_NONCE_BYTES * 2 || !/^[0-9a-f]+$/.test(nonce) ||
        typeof cipher !== "string" || cipher.length < AES_TAG_BYTES * 2 || cipher.length > MAX_BACKUP_BYTES * 2 ||
        cipher.length % 2 !== 0 || !/^[0-9a-f]+$/.test(cipher)) throw new TypeError("Invalid DCM backup envelope");
    const records = await decryptRecords(await backupKey(root, domain), { nonce, cipher });
    await mergeRecovery(await recoveryStorage(root, domain), records);
}

/**
 * Scan a caller-authenticated claim feed. The note root covers commitments only.
 * Authenticate the domain, tip, order, claim metadata, delivery bytes and spent index before calling.
 */
export async function scanDcmClaims(keys, snapshot, records = []) {
    const { version, domain, root, leaves, claims, ordinaryNullifiers, fee, format } = snapshot ?? {};
    if ((version !== undefined && version !== 1) || !domain32(domain) || keys?.domain !== domain ||
        !isDigest50(keys.apk) || !isDigest50(keys.sk) || !isDigest50(root) ||
        !Array.isArray(leaves) || !Array.isArray(claims) ||
        !Array.isArray(ordinaryNullifiers)) throw new TypeError("Invalid DCM snapshot");
    const commitments = [...leaves];
    const spent = new Set(ordinaryNullifiers);
    if (!commitments.every(isDigest50) || ![...spent].every(isDigest50)) throw new TypeError("Invalid DCM snapshot");

    const seenClaims = new Set();
    let previousIndex = -1, previousHeight = 0;
    const rows = Array.from(claims, claim => {
        const { index, height, denomination, nullifier, cm, delivery } = claim ?? {};
        if (!Number.isSafeInteger(index) || index <= previousIndex || index >= commitments.length ||
            !Number.isSafeInteger(height) || height <= 0 || height < previousHeight || !DENOMINATIONS.has(denomination) ||
            !hex32(nullifier) || cm === ZERO || cm !== commitments[index] || seenClaims.has(nullifier) ||
            (delivery !== undefined && (version !== 1 || typeof delivery !== "string"))) {
            throw new TypeError("Invalid DCM claim leaf");
        }
        previousIndex = index;
        previousHeight = height;
        seenClaims.add(nullifier);
        return { index, height, denomination, nullifier, cm, delivery };
    });

    const deliveries = new Map();
    for (const entry of records) {
        const record = recoveryRecord(entry);
        if (record.kind !== "delivery") continue;
        const key = record.nullifier + record.cm;
        if (!deliveries.has(key)) deliveries.set(key, []);
        deliveries.get(key).push(record);
    }
    const tree = await call50(5, { leaves: commitments });
    if (tree.root !== root) throw new Error("DCM commitments do not match the snapshot root");

    const candidates = [], recoveryRecords = [];
    const dummy = { sk: ZERO, value: 0, rho: ZERO, rcm: ZERO };
    const emptyOutput = { apk: ZERO, value: 0, rcm: ZERO };
    for (const claim of rows) {
        const { index, height, denomination: value, nullifier, cm } = claim;
        const local = deliveries.get(nullifier + cm)?.find(record => record.denomination === value && matchesDelivery(keys.apk, record));
        const opening = local ?? await openDcmDelivery(keys, domain, claim, claim.delivery);
        if (!opening) continue;
        const { rho, rcm } = opening;
        // The ordinary planner applies the pinned WASM's network-specific spent-index rule.
        const { nf: [nf] } = await call50(3, { network: domain, spends: [{ sk: keys.sk, value, rho, rcm }, dummy],
            outs: [emptyOutput, emptyOutput] });
        candidates.push({ domain, index, height, value, cm, rho, rcm, nf, spent: spent.has(nf) });
        recoveryRecords.push(opening);
    }
    return { domain, root, leaves: commitments, state: { fee, format }, candidates, recoveryRecords, ordinaryNullifiers: spent };
}

/** Prove an ordinary transfer from one recovered claim. The caller handles submission. */
export async function prepareDcmTransfer(keys, view, candidate, to, value, memo = "") {
    if (!view?.candidates?.includes(candidate) || view.leaves[candidate.index] !== candidate.cm ||
        keys?.domain !== view.domain) throw new Error("DCM note is missing from this view");
    if (view.ordinaryNullifiers.has(candidate.nf)) throw new Error("Ordinary spend nullifier is already published");
    const built = await prepareTransfer50(keys, view, [candidate], to, value, memo);
    if (built.op.nf.some(nullifier => view.ordinaryNullifiers.has(nullifier))) {
        throw new Error("Ordinary spend nullifier is already published");
    }
    return built;
}
