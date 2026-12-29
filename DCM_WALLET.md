# Offline DCM delivery and recovery

[`src/dcm_wallet.js`](src/dcm_wallet.js) exposes offline wallet primitives for `dcm-lab`. B1 remains open. The caller handles native proving. The [lab observer](../core/source/lrb_core/DCM_ROUND.md#pinned-recipient-archive) provides certified history verification and transport. All 32-byte values in API fields use lowercase hex. Denominations are 1, 10, 100 or 1000 LGN expressed in integer micro-LGN.

## Recipient addresses

The recipient calls `await createDcmRecipientAddress(rootSecrets, domain)` with their unlocked wallet and shares the resulting `lrbdcm1.` address through an authenticated channel. The sender supplies the operation's expected network separately. `validateDcmRecipient(domain, address)` checks the encoding, network and signature and returns the ordinary shielded public keys. Claim preparation, capsule handoff and delivery sealing perform the same check before building a witness or encrypting. The signature authenticates the binding under the embedded Ed25519 key. The sender authenticates the complete address or its signing key to establish which recipient issued it.

The prefix is followed by canonical padded Base64 of `network[32] || signing_key[32] || shielded_address_bytes[1252] || signature[64]`. The shielded bytes are the decoded `lrbz50.` payload, including its checksum. The signature covers the UTF-8 label `LOGOS/DCM/recipient/v1\0` followed by the network, signing key and shielded bytes. The Ed25519 signing seed is a keyed BLAKE3 hash of the UTF-8 string `LOGOS/DCM/recipient/v1/signing-key/${domain}` using the wallet's Ed25519 seed as key. The same wallet and network reproduce the address during recovery.

Ordinary shielded sends and receives continue to use `lrbz50.` addresses. For a legacy DCM recipient, obtain their exact ordinary address and its network together through an independent authenticated channel. Pass that pair as the last argument to `validateDcmRecipient`, `prepareDcmClaim`, `sealDcmCapsule` or `sealDcmDelivery`. Both values must match the operation.

```js
const options = { authenticatedLegacyRecipient: trustedRecipient }; // { address, domain }
validateDcmRecipient(expectedDomain, legacyAddress, options);
const prepared = prepareDcmClaim(expectedDomain, capsule, anchor, legacyAddress, options);
const ciphertext = await sealDcmDelivery(expectedDomain, prepared.delivery, legacyAddress, options);
```

The legacy encoding carries no network identifier. The compatibility check depends on the independently authenticated pair, so obtain that pair separately from the operation's address and expected network.

## Capsule handoff and private claim witness

1. Generate independent, random 32-byte values for `ownerSecret` and `rho`. Form `{ kind: "capsule", denomination, ownerSecret, rho }`. Use `dcmCapsuleIdentifiers(domain, capsule)` for the BLAKE3 deposit commitment `capsuleCommitment` and DCM claim `nullifier`. Keep the nullifier private until claim publication.
2. Save the capsule opening with `saveDcmRecovery(rootSecrets, domain, capsule)` before funding. To hand it to another claimant, call `sealDcmCapsule(domain, capsule, address)` with their authenticated DCM address. Give the claimant the returned `{ denomination, capsuleCommitment, ciphertext }` privately. They can call `openDcmCapsule(keys, domain, envelope)`, verify the deposit against their authenticated history, and save the recovered record. The sender retains knowledge of the opening and can claim first. Keep capsule and handoff data away from claim publication.
3. Call `prepareDcmClaim(domain, capsule, anchor, address)` with an authenticated `{ network, denomination, root, commitments }` for the complete eligible deposit prefix in that pool. `commitments` starts at index zero and follows deposit order. Download or reconstruct the entire prefix locally, without querying for the selected capsule. The function checks the prefix against the pinned anchor root, constructs the depth-32 BLAKE3 path, and chooses a fresh canonical note blinder. The caller verifies anchor eligibility and freshness.
4. Back up the private `delivery` record with `saveDcmRecovery` and an independent encrypted backup before submission. It contains `{ kind: "delivery", denomination, nullifier, cm, rho, rcm }`. `deriveDcmClaimOutput(nullifier, denomination, apk, rcm)` derives the same record using the [claim AIR](../core/source/shielded/DCM_CLAIM_AIR.md) rho and ordinary asset-zero note commitment.
5. For a delivery-bearing claim, call `sealDcmDelivery(domain, delivery, address)` **before proving**. Give a trusted local native prover the resulting raw `dcmDeliveryBytes(ciphertext)`, anchor and private witness. Convert hex to byte arrays or canonical KoalaBear digests for `Opening` and `Capsule`. Call `claim::prove_delivery` and check its public nullifier, commitment and delivery digest against `claim.nullifier`, `claim.cm` and `dcmDeliveryCommitment(domain, delivery, ciphertext)`. Submit those exact bytes with the proof. Resealing requires a new proof.
6. Reserve `claim::prove` for v1 claims with private out-of-band delivery. Never publish the witness or issue competing proofs for the same capsule. Keep the opening until the recipient confirms recovery.

## Recipient envelope v1

The standard padded Base64 string encodes `u8(1) || ephemeral_x25519_pk[32] || ml_kem_768_ct[1088] || nonce[12] || aes_gcm_ciphertext_and_tag`. It uses the wallet's X25519, ML-KEM-768 and AES-256-GCM wrappers. The HKDF-SHA-512 input is the ML-KEM secret followed by the X25519 secret. The salt is SHA-256 of the associated data. The info is `LOGOS/DCM/wallet-envelope/v1/X25519+ML-KEM-768/AES-256-GCM\0`.

Associated data, in order, is the UTF-8 label `LOGOS/DCM/wallet-envelope/{kind}/v1\0`, network[32], denomination as u64 LE, the kind-specific identifiers below, recipient apk[32], and the entire envelope header through the nonce. The `\0` denotes a single zero byte.

| Kind | Identifiers | Plaintext | Raw envelope size |
| --- | --- | --- | --- |
| `capsule` | Capsule commitment | Owner secret[32], capsule rho[32] | 1,213 bytes |
| `delivery` | DCM nullifier, note commitment | Note rcm[32] | 1,181 bytes |

Opening a capsule recomputes its capsule commitment. Opening a delivery recomputes claim rho and the note commitment with the recipient apk. A malformed envelope, failed authentication or nonmatching opening yields `null`. These envelopes provide recipient confidentiality and context binding. Anyone with the recipient address can create a ciphertext, so the caller authenticates the deposit or claim source and delivery association. Height and index are assigned later and come from the authenticated feed.

## Recover from the lab delivery archive

Run the [pinned observer](../core/source/lrb_core/DCM_ROUND.md#pinned-recipient-archive) with an independently authenticated, fresh target and profile. It replays every certificate and state transition, retains the ledger, and exports every claim with its value ID and any committed delivery bytes. Repeat with the same pins to regenerate a lost export offline.

Obtain `pin = { domain, profile, tip: { height, id }, digest }` from the trusted local client's successful `dcm-archived` event. The tip ID here is hex. Check the event against your expected network, profile and fresh target. Keep the pin independent of the file source. A remote operator who can choose both file and digest could invent a history. The JavaScript wallet relies on the native verifier for quorum authentication.

Read the exact `claims.json` bytes as a `Uint8Array`, enforcing 10 MiB before buffering. Do not parse and reserialize the file. The lab export supports up to 4,096 note positions.

```js
const view = await scanDcmArchive(keys, pin, bytes, await loadDcmRecovery(rootSecrets, pin.domain));
for (const record of view.recoveryRecords) {
    await saveDcmRecovery(rootSecrets, pin.domain, record);
}
```

`scanDcmArchive` checks the domain-separated file digest, profile, target, global note positions, increasing heights, delivery commitments and recomputed note root. It opens matching deliveries locally. Private v1 deliveries need a saved opening. Version 1 is a claim-only recovery view. The [mixed profile](../core/source/lrb_core/DCM_ROUND.md#mixed-fixed-committee-lab) exports version 2 with all commitments and both ordinary input nullifiers per spend. The scanner preserves gaps for ordinary pairs, checks their counts, marks spent claims and supplies the fixed v2 fee and format for transfer preparation. Ordinary output discovery still needs the ciphertexts from certified history. Keep the mnemonic and an encrypted backup. Retain the intended opening until you confirm the certified envelope opens.

### Single-envelope alternative

If you already have independently authenticated metadata, you can still fetch one ciphertext. This discloses the requested height to the server.

1. Seal the note with `sealDcmDelivery(domain, delivery, address)`. Compute the intended digest with `dcmDeliveryCommitment(domain, delivery, ciphertext)`. The `delivery` record from `prepareDcmClaim` includes the denomination, nullifier and cm needed for this call. Use `dcmDeliveryBytes(ciphertext)` from `src/dcm_envelope.js` to pass the exact raw bytes with the native claim to the [v2 lab round codec](../core/source/lrb_core/DCM_ROUND.md#delivery-bearing-claims). Expect the certified claim to carry that digest.
2. Obtain the expected network, claim `{ denomination, nullifier, cm }`, height, value ID and digest from certified history anchored at a fresh independent tip or from an authenticated export. Find the claim's note index from the same history. The delivery response contains only the ciphertext.
3. Use a pinned lab mTLS client to request `/dcm/v2/delivery/<height>/<lowercase hex value ID>`. Bound the response at 1,181 bytes before buffering and reject short, long or failed responses. A client with the pinned observer credential can retrieve delivery. Existing decision relay access requires a voting credential. A recipient can also receive the raw envelope from an operator of the authenticated archive.
4. Pass the fetched `Uint8Array` and authenticated digest to `openCommittedDcmDelivery(keys, domain, claim, digest, bytes)`. It validates the exact ciphertext digest, opens the envelope, derives the note rho and checks the commitment under the recipient's apk. A mismatch or envelope for a different recipient yields `null`. Save the recovered record with `saveDcmRecovery` or pass it to `scanDcmClaims(keys, snapshot, [record])` with the authenticated snapshot. Newly derived recipient keys from the same mnemonic can repeat this recovery.

`dcmDeliveryCommitment` and `openCommittedDcmDelivery` also accept the canonical padded Base64 form. The digest covers the raw bytes in both cases. Read retries do not consume the note or change the archive. If the digest matches but the envelope fails to open, recover the saved opening privately and check it against the certified claim. Finality consumes the nullifier even if recovery fails.

## Scan an authenticated claim feed

Call `scanDcmClaims(keys, snapshot, records = [])` with `keys50(rootSecrets, domain)`, optional local openings, and a complete snapshot pre-authenticated by the caller.

```js
{
    version: 1,
    domain, root,
    leaves,             // all commitment hex values in note-tree order
    claims,             // { index, height, denomination, nullifier, cm, delivery? } rows
    ordinaryNullifiers, // all ordinary spend nullifiers at this tip
    fee, format,        // from the authenticated ordinary pool, when available
}
```

Authenticate the expected network and profile, a pinned fresh tip, the full ordered history, claim validity and metadata, positions, exact delivery bytes, and the ordinary spent index and pool rules at that tip. The wallet recomputes the ordinary commitment root and checks positions, uniqueness and ordering. The root covers only the ordered commitments. A claim-only snapshot with no ciphertext may omit `version`. Claim rows are in increasing note index order with nondecreasing heights. An authenticated claim can omit its delivery field when the opening arrives privately.

The scan checks that each recovered or saved opening matches the claim relation and the wallet's apk, then derives the ordinary nullifier using the pinned ordinary planner. It returns at most one candidate per claim, with `nf` and `spent` from the ordinary spent index. The DCM nullifier serves a separate purpose. `view.recoveryRecords` contains the validated openings for local saving and export. A capsule alone supplies neither rcm nor the recipient. Skipped ciphertext may belong to a different wallet, be damaged, or open to a different commitment.

`prepareDcmTransfer(keys, view, candidate, recipient, value, memo)` uses the ordinary shielded transfer builder. The builder recomputes the input commitment with the actual spender key and checks it at the claimed index. Preparation checks both ordinary proof nullifiers against the snapshot. A spend-capable profile with an authenticated ordinary fee and format is required. The API returns a proof and does not submit it.

## Fresh-device backup and restore

Each wallet and network has a seed-derived IndexedDB scope and AES-256-GCM key under separate `LOGOS/DCM/wallet-recovery/v1` labels. `saveDcmRecovery` is idempotent and uses compare-and-swap to preserve concurrent records. `loadDcmRecovery` reads after unlock. Wallet deletion clears local envelopes with wallet state.

Call `exportDcmBackup(rootSecrets, domain)` after saving the required records, then retain the JSON `{ version: 1, nonce, cipher }` separately from the mnemonic. The backup uses AES-256-GCM with a fresh 12-byte nonce, a BLAKE3 keyed hash of the Ed25519 seed under `LOGOS/DCM/wallet-backup/v1/key/${domain}`, and UTF-8 AAD `LOGOS/DCM/wallet-backup/v1/${domain}`. Nonce and ciphertext with tag are lowercase hex. The ciphertext is bounded at 4 MiB.

On a fresh device, unlock the same wallet from its mnemonic, call `restoreDcmBackup(rootSecrets, domain, backup)`, load the records, and scan authenticated history. Restore authenticates and validates the whole backup before atomically merging it with existing records. Retrying preserves concurrent saves. A mnemonic also regenerates recipient decryption keys for rescanning an authenticated feed that retained the ciphertext. Independently generated openings require a retained backup or an available delivery envelope. The backup has no freshness or rollback protection.

## Remaining integration

- Production delivery needs independent freshness and pin distribution, compact inclusion proofs, monitored replica availability, authenticated submission and recipient addresses, and handling for a certified envelope that fails to open.
- The mixed lab requires externally certified fixed rounds and a fresh observer pin. Autonomous spend submission and ordinary recipient ciphertext scanning from this archive remain open.
- The wallet prepares a native claim witness. The rotating replay and wallet tests share a [frozen delivery vector](../core/source/node/tests/fixtures/dcm_delivery.json). An integrated local claim prover and a test through fresh-device restore and finalized spend application on the same ledger remain open. The DCM-only JavaScript Poseidon2 arithmetic is a compatibility implementation without side-channel qualification. The envelope and complete protocol still require independent review.
- The Node tests check DCM vectors against the pinned KoalaBear compression and verify an ordinary proof spending a DCM-derived opening at a synthetic claim position. The Vitest suite exercises recipient network and signature checks, explicit legacy validation, capsule witness construction, committed delivery bytes, envelope context and ownership, feed checks, backup merge, fresh-device recovery and the ordinary spend boundary.

```sh
cd wallet
node --test test/dcm_note.test.mjs
npm test -- test/dcm_wallet.test.js test/shielded50.test.js test/wallet_store.test.js
```
