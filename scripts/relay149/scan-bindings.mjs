// Laboratory contract for a mutable, owner-authorized scan-key directory.
// Registration QC authenticates the signing keys, not scan keys. An operator
// supplies the accepted generation and digest independently of the records.
// The relay cannot determine freshness from an owner signature alone.
import { timingSafeEqual } from "node:crypto";
import { bytesToHex } from "@noble/hashes/utils";
import { checkedScanKeys, scanDigest, scanMessage } from "../../src/messenger/registered_keys.js";
import { sign as signML } from "../../src/crypto/ml_dsa.js";
import { sign as signEd } from "../../src/crypto/ed25519.js";
import { publicKeyFromSecret } from "../../src/crypto/x25519.js";
import { encapsulate,decapsulate } from "../../src/crypto/ml_kem.js";

function requireBinding(ok) {
    if (!ok) throw Error("Scan key binding refused");
}

// Called by the synthetic account holder only. The local KEM round trip
// checks that the key being published belongs to the available private key.
// The relay sees neither the private keys nor this local check.
export function signScanBinding(account,user,{generation,validFrom,expires}) {
    requireBinding(timingSafeEqual(user.x25519ScanPub,publicKeyFromSecret(user.x25519ScanSecret)));
    const {cipherText,sharedSecret} = encapsulate(user.mlKemPk);
    requireBinding(timingSafeEqual(sharedSecret,decapsulate(cipherText,user.mlKemSk)));
    const record = {generation,validFrom,expires,x:bytesToHex(user.x25519ScanPub),kem:bytesToHex(user.mlKemPk)};
    const data = scanMessage(account,record);
    record.ed = bytesToHex(signEd(data,user.ed25519Seed));
    record.ml = bytesToHex(signML(data,user.mlDsaSk));
    const pin = {generation,digest:scanDigest(account,record)};
    return {record,pin};
}

// Keep the accepted lower bound across restarts. Equality is allowed only
// for the exact same statement. An old clock or failed write stops use.
export function scanDirectory({database,lookupRegistered,readRecord,approvedPin,
    now=()=>Math.floor(Date.now()/1000)}) {
    requireBinding([lookupRegistered,readRecord,approvedPin,now].every(f=>typeof f==="function"));
    database.exec(`
        CREATE TABLE IF NOT EXISTS mb2_scan_floor (
            domain TEXT NOT NULL, owner TEXT NOT NULL, generation INTEGER NOT NULL,
            digest TEXT NOT NULL, checked INTEGER NOT NULL,
            PRIMARY KEY(domain,owner)
        ) WITHOUT ROWID;
    `);
    const advance = database.prepare(`
        INSERT INTO mb2_scan_floor VALUES(?,?,?,?,?)
        ON CONFLICT(domain,owner) DO UPDATE SET
          generation=excluded.generation, digest=excluded.digest, checked=excluded.checked
        WHERE checked<=excluded.checked AND (generation<excluded.generation OR
            (generation=excluded.generation AND digest=excluded.digest))
    `);
    function checkedRow(owner, time) {
        const account = lookupRegistered(owner);
        requireBinding(account && account.owner===owner);
        const pin = structuredClone(approvedPin(owner));
        const record = structuredClone(readRecord(owner));
        const keys = checkedScanKeys(account, record, pin, time);
        return {domain:account.domain, owner, record, keys, pin, time};
    }
    function persist({domain, owner, pin, time}) {
        requireBinding(advance.run(domain,owner,pin.generation,pin.digest,time).changes===1);
    }
    function resolve(owner) {
        const row = checkedRow(owner, now());
        persist(row);
        return row.keys;
    }
    // The full list also covers senders that never poll this relay. Check
    // the operator's batch against the independent local approvals, then
    // advance the same durable floors as registryGet in one transaction.
    function recordsFor(owners, pins) {
        requireBinding(Array.isArray(owners) && owners.length > 0 &&
            Array.isArray(pins) && pins.length === owners.length);
        const time = now();
        const rows = owners.map((owner, i) => {
            const row = checkedRow(owner, time);
            const pin = pins[i];
            requireBinding((i === 0 || owners[i-1] < owner) && Array.isArray(pin) &&
                pin.length === 3 && pin[0] === owner && pin[1] === row.pin.generation && pin[2] === row.pin.digest);
            return row;
        });
        database.exec("BEGIN IMMEDIATE");
        try {
            for (const row of rows) persist(row);
            database.exec("COMMIT");
        } catch (error) {
            database.exec("ROLLBACK");
            throw error;
        }
        return rows.map(row => row.record);
    }
    // A rotating off-chain record is not an immutable on-chain V2 record.
    return Object.freeze({requireFreshChatKeys:true, registryGet:resolve, recordsFor});
}
