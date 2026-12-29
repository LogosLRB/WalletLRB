import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { blake3 } from "@noble/hashes/blake3";
import {
    createDcmRecipientAddress, dcmCapsuleIdentifiers, dcmDeliveryCommitment, deriveDcmClaimOutput, exportDcmBackup, loadDcmRecovery,
    openCommittedDcmDelivery, openDcmCapsule, openDcmDelivery,
    prepareDcmClaim, prepareDcmTransfer, restoreDcmBackup, saveDcmRecovery, scanDcmArchive, scanDcmClaims, sealDcmCapsule, sealDcmDelivery,
    validateDcmRecipient,
} from "../src/dcm_wallet.js";
import { sealDcmOpening } from "../src/dcm_envelope.js";
import { entropyToMnemonic, secretsFromMnemonic } from "../src/derive.js";
import { call50, dispose50, FEE50, keys50, parseAddress50 } from "../src/shielded50.js";
import { destroyState, getState, update } from "../src/wallet_store.js";

const domain = "1b".repeat(32);
const otherDomain = "2b".repeat(32);
const root = tag => ({ ed25519Seed: new Uint8Array(32).fill(tag), mlDsaSk: new Uint8Array(4032).fill(tag) });
const limb = n => (n.toString(16).padStart(2, "0") + "000000").repeat(8);
const capsule = { kind: "capsule", denomination: 1_000_000, ownerSecret: "92".repeat(32), rho: "79".repeat(32) };
const delivery = {
    kind: "delivery", denomination: capsule.denomination, nullifier: "ff".repeat(32),
    cm: limb(5), rho: limb(6), rcm: limb(7),
};
const zero = "00".repeat(32);
const changeByte = hex => (hex.startsWith("ff") ? "00" : "ff") + hex.slice(2);
const changeCipher = (ciphertext, offset) => {
    const bytes = Buffer.from(ciphertext, "base64");
    bytes[offset] ^= 1;
    return bytes.toString("base64");
};
const merkleNode = (left, right) => Buffer.from(blake3(Buffer.from(left + right, "hex"), {
    context: new TextEncoder().encode("LOGOS/DCM/merkle-node/v1"),
})).toString("hex");

function capsuleAnchor(commitments) {
    const [left, right, third = zero] = commitments;
    let root = merkleNode(merkleNode(left, right), merkleNode(third, zero));
    const emptyPair = merkleNode(zero, zero);
    let empty = merkleNode(emptyPair, emptyPair);
    for (let depth = 2; depth < 32; depth++) {
        root = merkleNode(root, empty);
        empty = merkleNode(empty, empty);
    }
    return { network: domain, denomination: capsule.denomination, root, commitments };
}

async function snapshotFor(record, extra = {}) {
    const leaves = [limb(4), record.cm, limb(8)];
    const { root } = await call50(5, { leaves });
    const { denomination, nullifier, cm } = record;
    return { version: 1, domain, root, leaves, claims: [{ index: 1, height: 7, denomination, nullifier, cm, ...extra }],
        ordinaryNullifiers: [], fee: FEE50 };
}

function archiveFixture(archive) {
    const bytes = Buffer.from(JSON.stringify(archive));
    const digest = Buffer.from(blake3(bytes, { context: Buffer.from("LOGOS/DCM/archive/v1") })).toString("hex");
    const { domain, profile, tip } = archive;
    return [{ domain, profile, tip, digest }, bytes];
}

beforeEach(destroyState);
afterEach(destroyState);

describe("DCM recovery", () => {
    it("keeps independent and idempotent writes encrypted across reload", async () => {
        await Promise.all([
            saveDcmRecovery(root(1), domain, capsule), saveDcmRecovery(root(1), domain, delivery),
            saveDcmRecovery(root(1), domain, capsule), update({ theme: "light" }),
        ]);
        const state = await getState();
        expect(state.theme).toBe("light");
        expect(Object.values(state.dcmRecovery)).toHaveLength(1);
        const persisted = JSON.stringify(state.dcmRecovery);
        for (const field of ["capsule", "delivery", domain, capsule.ownerSecret, capsule.rho, delivery.nullifier, delivery.cm, delivery.rho, delivery.rcm]) {
            expect(persisted).not.toContain(field);
        }
        const records = await loadDcmRecovery(root(1), domain);
        expect(records).toHaveLength(2);
        expect(records).toEqual(expect.arrayContaining([capsule, delivery]));
        expect(await loadDcmRecovery(root(2), domain)).toEqual([]);
        expect(await loadDcmRecovery(root(1), otherDomain)).toEqual([]);
        await destroyState();
        expect(await loadDcmRecovery(root(1), domain)).toEqual([]);
    });

    it("rejects swapped envelopes on read and before a subsequent write", async () => {
        await saveDcmRecovery(root(1), domain, capsule);
        const original = (await getState()).dcmRecovery;
        await saveDcmRecovery(root(1), otherDomain, delivery);
        const both = (await getState()).dcmRecovery;
        const [first] = Object.keys(original);
        const second = Object.keys(both).find(scope => scope !== first);
        const swapped = { ...both, [first]: both[second] };
        await update({ dcmRecovery: swapped });
        await expect(loadDcmRecovery(root(1), domain)).rejects.toMatchObject({ kind: "bad_mac" });
        await expect(saveDcmRecovery(root(1), domain, delivery)).rejects.toMatchObject({ kind: "bad_mac" });
        expect((await getState()).dcmRecovery).toEqual(swapped);
    });

    it("checks amounts, encodings and capsule domains", async () => {
        const ids = dcmCapsuleIdentifiers(domain, capsule);
        expect(ids).toEqual(dcmCapsuleIdentifiers(domain, { ...capsule }));
        expect(ids.capsuleCommitment).toMatch(/^[a-f0-9]{64}$/);
        expect(ids.nullifier).toMatch(/^[a-f0-9]{64}$/);
        expect(dcmCapsuleIdentifiers(otherDomain, capsule).capsuleCommitment).not.toBe(ids.capsuleCommitment);
        expect(dcmCapsuleIdentifiers(domain, { ...capsule, denomination: 10_000_000 }).nullifier).not.toBe(ids.nullifier);
        await expect(saveDcmRecovery(root(1), domain, { ...capsule, denomination: 2 })).rejects.toThrow();
        await expect(saveDcmRecovery(root(1), domain, { ...delivery, rcm: "ff".repeat(32) })).rejects.toThrow();
        await expect(loadDcmRecovery(root(1), "00".repeat(32))).rejects.toThrow();
    });

    it("authenticates portable backups before merging and safely retries concurrent writes", async () => {
        const wallet = root(1);
        await saveDcmRecovery(wallet, domain, capsule);
        const backup = JSON.parse(JSON.stringify(await exportDcmBackup(wallet, domain)));
        expect(backup).toMatchObject({ version: 1 });
        expect(JSON.stringify(backup)).not.toContain(capsule.ownerSecret);
        expect((await exportDcmBackup(wallet, domain)).nonce).not.toBe(backup.nonce);
        await destroyState();
        for (const [seed, network, input] of [
            [root(2), domain, backup], [wallet, otherDomain, backup],
            [wallet, domain, { ...backup, nonce: changeByte(backup.nonce) }],
            [wallet, domain, { ...backup, cipher: changeByte(backup.cipher) }],
        ]) {
            await expect(restoreDcmBackup(seed, network, input)).rejects.toMatchObject({ kind: "bad_mac" });
        }
        await expect(restoreDcmBackup(wallet, domain, { ...backup, version: 2 })).rejects.toThrow(/envelope/);
        expect(await loadDcmRecovery(wallet, domain)).toEqual([]);
        await Promise.all([
            restoreDcmBackup(wallet, domain, backup), restoreDcmBackup(wallet, domain, backup),
            saveDcmRecovery(wallet, domain, delivery), update({ theme: "light" }),
        ]);
        expect(await loadDcmRecovery(wallet, domain)).toEqual(expect.arrayContaining([capsule, delivery]));
        expect(await loadDcmRecovery(wallet, domain)).toHaveLength(2);
        expect((await getState()).theme).toBe("light");
    });
});

describe("DCM recipient delivery", () => {
    it("opens the frozen envelope used by native rotating quorum replay", async () => {
        const fixture = JSON.parse(readFileSync(new URL("../../core/source/node/tests/fixtures/dcm_delivery.json",
            import.meta.url), "utf8"));
        const keys = await keys50(root(1), fixture.domain);
        try {
            expect(keys.apk).toBe(fixture.apk);
            // IDs vary with native proof and signature randomness.
            const id = "44".repeat(32);
            const archive = archiveFixture({ version: 1, domain: fixture.domain, profile: "33".repeat(32),
                tip: { height: 4, id }, claims: [{ ...fixture.row, valueId: id }], root: fixture.root });
            const view = await scanDcmArchive(keys, ...archive);
            const opening = deriveDcmClaimOutput(fixture.row.nullifier, fixture.row.denomination, keys.apk, limb(63));
            expect(view.recoveryRecords).toEqual([opening]);
            expect(view.candidates[0]).toMatchObject({ height: 4, index: 0, cm: fixture.row.cm });

            const saved = deriveDcmClaimOutput("ab".repeat(32), fixture.row.denomination, keys.apk, limb(64));
            const privateClaim = { index: 1, height: 5, valueId: "55".repeat(32), nullifier: saved.nullifier,
                denomination: saved.denomination, cm: saved.cm };
            const mixed = archiveFixture({ version: 1, domain: fixture.domain, profile: "33".repeat(32),
                tip: { height: 5, id: privateClaim.valueId }, claims: [{ ...fixture.row, valueId: id }, privateClaim],
                root: (await call50(5, { leaves: [opening.cm, saved.cm] })).root });
            expect((await scanDcmArchive(keys, ...mixed)).recoveryRecords).toEqual([opening]);
            expect((await scanDcmArchive(keys, ...mixed, [saved])).recoveryRecords).toEqual([opening, saved]);

            const leaves = [opening.cm, limb(5), limb(6), saved.cm];
            const spent = view.candidates[0].nf;
            const certified = { version: 2, domain: fixture.domain, profile: "33".repeat(32),
                tip: { height: 6, id: privateClaim.valueId }, leaves, ordinaryNullifiers: [spent, limb(10)],
                claims: [{ ...fixture.row, valueId: id }, { ...privateClaim, index: 3, height: 6 }],
                root: (await call50(5, { leaves })).root };
            const after = await scanDcmArchive(keys, ...archiveFixture(certified), [saved]);
            expect(after.state).toEqual({ fee: 7830, format: "shielded51-v2" });
            expect(after.candidates.map(c => [c.index, c.spent])).toEqual([[0, true], [3, false]]);
            for (const change of [{ ordinaryNullifiers: [] }, { ordinaryNullifiers: [spent, spent] },
                { claims: [certified.claims[0], { ...certified.claims[1], index: 2 }] }]) {
                await expect(scanDcmArchive(keys, ...archiveFixture({ ...certified, ...change }))).rejects.toThrow(/archive/);
            }
        } finally { dispose50(keys); }
    });

    it("pins the exact lab export and rejects substitutions even with the same note root", async () => {
        const keys = await keys50(root(1), domain);
        try {
            const raw = Buffer.alloc(1181, 0xa5);
            raw[0] = 1;
            const { denomination, nullifier, cm } = delivery;
            const row = { index: 0, height: 4, valueId: "44".repeat(32), denomination, nullifier, cm,
                delivery: raw.toString("base64"), deliveryCommitment: dcmDeliveryCommitment(domain, delivery, raw) };
            const tip = { height: 5, id: "55".repeat(32) };
            const archive = { version: 1, domain, profile: "33".repeat(32), tip, claims: [row],
                root: (await call50(5, { leaves: [cm] })).root };
            const [pin, bytes] = archiveFixture(archive);
            expect((await scanDcmArchive(keys, pin, bytes)).candidates).toEqual([]);
            for (const change of [{ profile: otherDomain }, { domain: otherDomain }, { tip: { ...tip, height: 6 } },
                { tip: { ...tip, id: row.valueId } }, { digest: zero }]) {
                await expect(scanDcmArchive(keys, { ...pin, ...change }, bytes)).rejects.toThrow(/archive/);
            }
            for (const change of [{ height: 3 }, { valueId: tip.id }, { nullifier: zero }, { denomination: 10_000_000 },
                { delivery: undefined, deliveryCommitment: undefined }]) {
                const [, changed] = archiveFixture({ ...archive, claims: [{ ...row, ...change }] });
                await expect(scanDcmArchive(keys, pin, changed)).rejects.toThrow(/digest mismatch/);
            }
            for (const change of [{ height: 6 }, { height: 5 }, { index: 1 }, { delivery: undefined },
                { deliveryCommitment: undefined }, { delivery: changeCipher(row.delivery, 1180) }, { nullifier: zero }]) {
                const bad = archiveFixture({ ...archive, claims: [{ ...row, ...change }] });
                await expect(scanDcmArchive(keys, ...bad)).rejects.toThrow(/archive/);
            }
            await expect(scanDcmArchive(keys, pin, bytes.subarray(0, -1))).rejects.toThrow(/digest/);
            await expect(scanDcmArchive(keys, pin, new Uint8Array(10 * 1024 * 1024 + 1))).rejects.toThrow(/size/);
        } finally { dispose50(keys); }
    });

    it("commits the exact raw envelope using the DCMR v2 field layout", () => {
        // Same fields and ciphertext as the native format test.
        const ciphertext = Buffer.alloc(1181, 0xa5);
        ciphertext[0] = 1;
        const amount = Buffer.from("40420f0000000000", "hex");
        const input = Buffer.concat([Buffer.from(domain, "hex"), amount,
            Buffer.from(delivery.nullifier + delivery.cm, "hex"), ciphertext]);
        const expected = Buffer.from(blake3(input, { context: new TextEncoder().encode("LOGOS/DCM/delivery/v1") })).toString("hex");
        expect(expected).toBe("f7e092f0efb3a59818b9001a57e2736150a02255c3a666b866905c20ad89cac3");
        expect(dcmDeliveryCommitment(domain, delivery, ciphertext)).toBe(expected);
        expect(dcmDeliveryCommitment(domain, delivery, ciphertext.toString("base64"))).toBe(expected);
        expect(dcmDeliveryCommitment(domain, delivery, ciphertext.subarray(0, 1180))).toBeNull();
    });

    it("builds a depth-32 witness from a pinned, ordered capsule prefix", async () => {
        const keys = await keys50(root(1), domain);
        try {
            const ids = dcmCapsuleIdentifiers(domain, capsule);
            const commitments = ["ab".repeat(32), ids.capsuleCommitment, "cd".repeat(32)];
            const anchor = capsuleAnchor(commitments);
            const address = await createDcmRecipientAddress(root(1), domain);
            const built = prepareDcmClaim(domain, capsule, anchor, address);
            expect(built.anchor).toEqual({ network: domain, denomination: capsule.denomination, root: anchor.root });
            expect(built.witness).toMatchObject({ index: 1, secret: capsule.ownerSecret, apk: keys.apk, rcm: built.delivery.rcm,
                capsule: { network: domain, denomination: capsule.denomination, rho: capsule.rho } });
            expect(built.witness.siblings).toHaveLength(32);
            expect(built.witness.siblings.slice(0, 2)).toEqual([commitments[0], merkleNode(commitments[2], zero)]);
            expect(built.claim).toEqual({ nullifier: ids.nullifier, cm: built.delivery.cm });
            expect(deriveDcmClaimOutput(ids.nullifier, capsule.denomination, keys.apk, built.witness.rcm)).toEqual(built.delivery);
            for (const wrong of [{ root: zero }, { commitments: [...commitments].reverse() }, { network: otherDomain },
                { denomination: 10_000_000 }, { commitments: [commitments[0], commitments[2]] },
                { commitments: [...commitments, commitments[0]] }, { commitments: [...commitments, zero] }]) {
                expect(() => prepareDcmClaim(domain, capsule, { ...anchor, ...wrong }, address)).toThrow();
            }
        } finally { dispose50(keys); }
    });

    it("rejects other-network recipients and signed address tampering before preparing or sealing", async () => {
        const keys = await keys50(root(1), domain), other = await keys50(root(1), otherDomain);
        try {
            const address = await createDcmRecipientAddress(root(1), domain);
            const wrong = await createDcmRecipientAddress(root(1), otherDomain);
            expect(validateDcmRecipient(domain, address)).toEqual(parseAddress50(keys.address));
            expect(validateDcmRecipient(otherDomain, wrong)).toEqual(parseAddress50(other.address));
            expect(() => parseAddress50(address)).toThrow();
            const ids = dcmCapsuleIdentifiers(domain, capsule);
            const anchor = capsuleAnchor([ids.capsuleCommitment, "ab".repeat(32)]);
            const built = prepareDcmClaim(domain, capsule, anchor, address);
            const ciphertext = await sealDcmDelivery(domain, built.delivery, address);
            const snapshot = await snapshotFor(built.delivery, { delivery: ciphertext });
            expect((await scanDcmClaims(keys, snapshot)).recoveryRecords).toEqual([built.delivery]);

            // Make the note commitment match the other-network keys to isolate the network check.
            const otherOpening = deriveDcmClaimOutput(ids.nullifier, capsule.denomination, other.apk, built.delivery.rcm);
            const [prefix, payload] = wrong.split(".");
            const tampered = Buffer.from(payload, "base64");
            tampered.set(Buffer.from(domain, "hex"));
            const [ownPrefix, ownPayload] = address.split(".");
            const swappedKeys = Buffer.from(ownPayload, "base64");
            // Swap in a different ordinary address with a valid ordinary checksum.
            swappedKeys.set(Buffer.from(other.address.split(".")[1], "base64"), 64);
            for (const [invalid, error] of [
                [wrong, /network mismatch/],
                [`${prefix}.${tampered.toString("base64")}`, /signature/],
                [`${ownPrefix}.${swappedKeys.toString("base64")}`, /signature/],
            ]) {
                expect(() => prepareDcmClaim(domain, capsule, anchor, invalid)).toThrow(error);
                await expect(sealDcmCapsule(domain, capsule, invalid)).rejects.toThrow(error);
                await expect(sealDcmDelivery(domain, otherOpening, invalid)).rejects.toThrow(error);
            }
        } finally { dispose50(keys); dispose50(other); }
    });

    it("requires an explicit authenticated address and network pair for legacy recipients", async () => {
        const keys = await keys50(root(1), domain), other = await keys50(root(1), otherDomain);
        try {
            const { address } = keys;
            const anchor = capsuleAnchor([dcmCapsuleIdentifiers(domain, capsule).capsuleCommitment, "ab".repeat(32)]);
            const options = { authenticatedLegacyRecipient: { address, domain } };
            const { delivery } = prepareDcmClaim(domain, capsule, anchor, address, options);
            expect(validateDcmRecipient(domain, address, options)).toEqual(parseAddress50(address));
            const handoff = await sealDcmCapsule(domain, capsule, address, options);
            expect(await openDcmCapsule(keys, domain, handoff)).toEqual(capsule);
            const ciphertext = await sealDcmDelivery(domain, delivery, address, options);
            expect(await openDcmDelivery(keys, domain, delivery, ciphertext)).toEqual(delivery);

            for (const invalid of [undefined, { authenticatedLegacyRecipient: { domain } },
                { authenticatedLegacyRecipient: { address, domain: otherDomain } },
                { authenticatedLegacyRecipient: { address: other.address, domain } }]) {
                expect(() => validateDcmRecipient(domain, address, invalid)).toThrow(/authenticated/);
                expect(() => prepareDcmClaim(domain, capsule, anchor, address, invalid)).toThrow(/authenticated/);
                await expect(sealDcmCapsule(domain, capsule, address, invalid)).rejects.toThrow(/authenticated/);
                await expect(sealDcmDelivery(domain, delivery, address, invalid)).rejects.toThrow(/authenticated/);
            }
            const otherPin = { authenticatedLegacyRecipient: { address: other.address, domain: otherDomain } };
            expect(() => validateDcmRecipient(domain, other.address, otherPin)).toThrow(/network match/);
        } finally { dispose50(keys); dispose50(other); }
    });

    it("binds private capsule handoff and claim delivery to the intended recipient and context", async () => {
        const alice = await keys50(root(1), domain), bob = await keys50(root(2), domain);
        const other = await keys50(root(1), otherDomain);
        try {
            const aliceAddress = await createDcmRecipientAddress(root(1), domain);
            const bobAddress = await createDcmRecipientAddress(root(2), domain);
            const handoff = await sealDcmCapsule(domain, capsule, aliceAddress);
            expect(handoff.ciphertext).not.toEqual((await sealDcmCapsule(domain, capsule, aliceAddress)).ciphertext);
            expect(await openDcmCapsule(alice, domain, handoff)).toEqual(capsule);
            expect(await openDcmCapsule(bob, domain, handoff)).toBeNull();
            expect(await openDcmCapsule(other, otherDomain, handoff)).toBeNull();
            for (const changes of [{ capsuleCommitment: "01".repeat(32) }, { denomination: 10_000_000 },
                { ciphertext: changeCipher(handoff.ciphertext, 1133) }]) {
                expect(await openDcmCapsule(alice, domain, { ...handoff, ...changes })).toBeNull();
            }
            const local = deriveDcmClaimOutput(delivery.nullifier, delivery.denomination, alice.apk, delivery.rcm);
            const ciphertext = await sealDcmDelivery(domain, local, aliceAddress);
            const commitment = dcmDeliveryCommitment(domain, local, ciphertext);
            const fetched = Buffer.from(ciphertext, "base64");
            expect(await openCommittedDcmDelivery(alice, domain, local, commitment, fetched)).toEqual(local);
            expect(await openCommittedDcmDelivery(bob, domain, local, commitment, fetched)).toBeNull();
            expect(await openCommittedDcmDelivery(alice, domain, local, changeByte(commitment), fetched)).toBeNull();
            expect(await openCommittedDcmDelivery(alice, domain, { ...local, nullifier: changeByte(local.nullifier) }, commitment, fetched)).toBeNull();
            for (const invalid of [changeCipher(ciphertext, 0), changeCipher(ciphertext, 1180), ciphertext.slice(4)]) {
                expect(await openCommittedDcmDelivery(alice, domain, local, commitment, invalid)).toBeNull();
            }
            expect(await openDcmDelivery(alice, domain, local, ciphertext)).toEqual(local);
            expect(await openDcmDelivery(bob, domain, local, ciphertext)).toBeNull();
            expect(await openDcmDelivery(other, otherDomain, local, ciphertext)).toBeNull();
            expect(await openDcmDelivery(alice, domain, local, handoff.ciphertext)).toBeNull();
            for (const changes of [{ nullifier: changeByte(local.nullifier) }, { cm: limb(1) }, { denomination: 10_000_000 }]) {
                expect(await openDcmDelivery(alice, domain, { ...local, ...changes }, ciphertext)).toBeNull();
            }
            for (const invalid of [changeCipher(ciphertext, 0), changeCipher(ciphertext, 33),
                changeCipher(ciphertext, 1121), changeCipher(ciphertext, 1180), ciphertext.slice(4), ` ${ciphertext.slice(1)}`]) {
                expect(await openDcmDelivery(alice, domain, local, invalid)).toBeNull();
            }
            const amount = Buffer.alloc(8);
            amount.writeBigUInt64LE(BigInt(local.denomination));
            const context = Buffer.concat([Buffer.from("LOGOS/DCM/wallet-envelope/delivery/v1\0"),
                Buffer.from(domain, "hex"), amount, Buffer.from(local.nullifier + local.cm, "hex")]);
            const wrongOpening = await sealDcmOpening(parseAddress50(alice.address), context, Buffer.from(limb(3), "hex"));
            expect(await openDcmDelivery(alice, domain, local, wrongOpening)).toBeNull();
            // Consensus can commit a well-formed envelope that does not open this note.
            const wrongDigest = dcmDeliveryCommitment(domain, local, wrongOpening);
            expect(wrongDigest).not.toBeNull();
            expect(await openCommittedDcmDelivery(alice, domain, local, wrongDigest, wrongOpening)).toBeNull();
            await expect(sealDcmDelivery(domain, local, bobAddress)).rejects.toThrow(/commitment/);
            await expect(sealDcmDelivery(domain, { ...local, rho: limb(9) }, aliceAddress)).rejects.toThrow(/commitment/);
        } finally { dispose50(alice); dispose50(bob); dispose50(other); }
    });

    it("checks ordered claim positions and root, verifies ownership, and deduplicates local and delivered openings", async () => {
        const keys = await keys50(root(1), domain);
        try {
            const local = deriveDcmClaimOutput(delivery.nullifier, delivery.denomination, keys.apk, delivery.rcm);
            const address = await createDcmRecipientAddress(root(1), domain);
            const ciphertext = await sealDcmDelivery(domain, local, address);
            const snapshot = await snapshotFor(local, { delivery: ciphertext });
            const [claim] = snapshot.claims;
            const view = await scanDcmClaims(keys, snapshot, [local, local]);
            expect(view.candidates).toEqual([expect.objectContaining({ index: 1, height: 7, cm: local.cm, value: local.denomination,
                rho: local.rho, rcm: local.rcm, spent: false })]);
            expect((await scanDcmClaims(keys, snapshot)).candidates).toEqual(view.candidates);
            const bare = { ...snapshot, claims: [{ ...claim, delivery: undefined }] };
            expect((await scanDcmClaims(keys, bare, [capsule])).candidates).toEqual([]);
            for (const changes of [{ cm: limb(4) }, { nullifier: "fe".repeat(32) }, { denomination: 10_000_000 },
                { rho: limb(2) }, { rcm: limb(9) }]) {
                expect((await scanDcmClaims(keys, bare, [{ ...local, ...changes }])).candidates).toEqual([]);
            }
            expect((await scanDcmClaims(keys, { ...snapshot, claims: [{ ...claim, delivery: "invalid" }] })).candidates).toEqual([]);
            await expect(scanDcmClaims(keys, { ...snapshot, domain: otherDomain })).rejects.toThrow(/snapshot/);
            await expect(scanDcmClaims(keys, { ...snapshot, version: 2 })).rejects.toThrow(/snapshot/);
            await expect(scanDcmClaims(keys, { ...snapshot, root: limb(9) })).rejects.toThrow(/snapshot root/);
            const different = { ...claim, nullifier: changeByte(claim.nullifier), cm: snapshot.leaves[0], index: 0 };
            for (const claims of [[{ ...claim, index: 0 }], [claim, claim], [claim, different],
                [{ ...different, height: 8 }, claim], [{ ...different, nullifier: claim.nullifier }, claim]]) {
                await expect(scanDcmClaims(keys, { ...snapshot, claims })).rejects.toThrow(/claim leaf/);
            }
        } finally { dispose50(keys); }
    });

    it("restores a DCM-derived note on a fresh device and proves an ordinary spend", async () => {
        const mnemonic = entropyToMnemonic(new Uint8Array(32).fill(1));
        const original = secretsFromMnemonic(mnemonic);
        const alice = await keys50(original, domain), bob = await keys50(root(2), domain);
        let restored;
        try {
            const { nullifier } = dcmCapsuleIdentifiers(domain, capsule);
            const local = deriveDcmClaimOutput(nullifier, capsule.denomination, alice.apk, delivery.rcm);
            const address = await createDcmRecipientAddress(original, domain);
            const ciphertext = await sealDcmDelivery(domain, local, address);
            const snapshot = await snapshotFor(local);
            const withCipher = { ...snapshot, claims: [{ ...snapshot.claims[0], delivery: ciphertext }] };
            const received = await scanDcmClaims(alice, withCipher);
            expect(received.recoveryRecords).toEqual([local]);
            await saveDcmRecovery(original, domain, received.recoveryRecords[0]);
            const backup = JSON.parse(JSON.stringify(await exportDcmBackup(original, domain)));
            dispose50(alice);
            await destroyState();
            const fresh = secretsFromMnemonic(mnemonic);
            expect(await loadDcmRecovery(fresh, domain)).toEqual([]);
            expect(await createDcmRecipientAddress(fresh, domain)).toBe(address);
            restored = await keys50(fresh, domain);
            const id = "11".repeat(32);
            const row = { ...withCipher.claims[0], index: 0, valueId: id,
                deliveryCommitment: dcmDeliveryCommitment(domain, local, ciphertext) };
            const archive = archiveFixture({ version: 1, domain, profile: "33".repeat(32),
                tip: { height: 7, id }, claims: [row], root: (await call50(5, { leaves: [local.cm] })).root });
            expect((await scanDcmArchive(restored, ...archive)).recoveryRecords).toEqual([local]);
            expect((await scanDcmArchive(bob, ...archive)).candidates).toEqual([]);
            expect((await scanDcmClaims(restored, snapshot)).candidates).toEqual([]);
            const fetchedOpening = await openCommittedDcmDelivery(restored, domain, snapshot.claims[0],
                dcmDeliveryCommitment(domain, local, ciphertext), Buffer.from(ciphertext, "base64"));
            expect(fetchedOpening).toEqual(local);
            expect((await scanDcmClaims(restored, snapshot, [fetchedOpening])).recoveryRecords).toEqual([local]);
            await restoreDcmBackup(fresh, domain, backup);
            const records = await loadDcmRecovery(fresh, domain);
            const view = await scanDcmClaims(restored, snapshot, records);
            const [note] = view.candidates;
            const payable = note.value - FEE50;
            expect((await scanDcmClaims(restored, withCipher)).candidates).toEqual([note]);
            expect((await scanDcmClaims(bob, withCipher, records)).candidates).toEqual([]);
            const lab = await scanDcmClaims(restored, { ...snapshot, fee: undefined }, records);
            await expect(prepareDcmTransfer(restored, lab, lab.candidates[0], bob.address, payable)).rejects.toThrow(/комиссию/);

            const built = await prepareDcmTransfer(restored, view, note, bob.address, payable);
            expect(built.op.nf[0]).toBe(note.nf);
            expect(built.op.nf[0]).not.toBe(local.nullifier);
            expect(await call50(7, { network: domain, op: built.op })).toMatchObject({ ok: true, kind: "transfer" });
            const replay = await scanDcmClaims(restored, { ...snapshot, ordinaryNullifiers: built.op.nf }, records);
            expect(replay.candidates[0].spent).toBe(true);
            await expect(prepareDcmTransfer(restored, replay, replay.candidates[0], bob.address, payable))
                .rejects.toThrow(/already published/);
        } finally {
            dispose50(alice);
            dispose50(bob);
            dispose50(restored);
        }
    }, 60_000);
});
