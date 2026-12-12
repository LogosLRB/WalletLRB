import { describe, expect, it } from "vitest";
import bs58 from "bs58";
import { ed25519 } from "@noble/curves/ed25519";
import { checkedRecipient, paymentAddress, paymentAddressCode } from "../src/payment_recipient.js";
import { _internal, confirmAction } from "../src/ui/verify.js";
import { deferredFeeFromRefusal, transferDebit } from "../src/fees.js";

const address = (length, fill) => bs58.encode(new Uint8Array(length).fill(fill));

describe("payment recipient", () => {
    it("validates the full decoded length, canonical text and payment mode", () => {
        const rid = address(32, 255);
        const bytes = new Uint8Array(64).fill(255);
        bytes.set(ed25519.getPublicKey(new Uint8Array(32).fill(1)));
        const hybrid = "lrbpq1_" + bs58.encode(bytes);
        expect(paymentAddress("lrbpq1_" + address(64, 255))).toBe(null);
        expect(paymentAddress(" \n" + rid + "\t")).toEqual({ address: rid, hybrid: false });
        expect(paymentAddress(hybrid)).toEqual({ address: hybrid, hybrid: true });
        expect(paymentAddress(hybrid, { allowHybrid: false })).toBe(null);
        for (const invalid of [address(31, 255), address(33, 1), "1" + hybrid, rid + "\u200b", rid + "\u202e", rid.slice(0, 4) + " " + rid.slice(4)]) {
            expect(paymentAddress(invalid)).toBe(null);
        }
    });

    it("does not accept a replacement with matching visible ends", () => {
        const rid = address(32, 16);
        const replacement = rid.slice(0, 20) + (rid[20] === "2" ? "3" : "2") + rid.slice(21);
        const pinned = { address: rid, label: "synthetic contact" };
        expect(paymentAddress(replacement)).not.toBe(null);
        expect(checkedRecipient(replacement, pinned).error).toBeTruthy();
        expect(checkedRecipient(rid, pinned).contact).toBe(pinned);
        expect(paymentAddressCode(replacement)).not.toEqual(paymentAddressCode(rid));
    });

    it("requires the complete confirmed address and rejects stale dialogs", async () => {
        const a = address(32, 1);
        const b = address(32, 2);
        const old = confirmAction({ requiredText: a });
        const oldRequest = _internal.getCurrent().req;
        const next = confirmAction({ requiredText: b });
        expect(await old).toBe(false);
        _internal.accept(a, oldRequest);
        _internal.accept(b.slice(0, 10));
        expect(_internal.getCurrent()).not.toBe(null);
        _internal.accept(b);
        expect(await next).toBe(true);
    });
});

describe("effective transfer debit", () => {
    it("uses the floor on zero and low wire fees without narrowing the total", () => {
        expect(transferDebit(100n, 0n)).toEqual({ fee: 783n, total: 883n });
        expect(transferDebit(100n, 782n)).toEqual({ fee: 783n, total: 883n });
        expect(transferDebit(100n, 3915n)).toEqual({ fee: 3915n, total: 4015n });
        expect(transferDebit(18446744073709551615n, 0n).total).toBe(18446744073709552398n);
    });

    it("recognizes only a valid refusal that quotes an exact fee", () => {
        expect(deferredFeeFromRefusal({ ok: false, info: "deferred minimum signed fee 1566 microLGN" })).toBe(1566n);
        expect(deferredFeeFromRefusal({ ok: true, info: "deferred minimum signed fee 1566 microLGN" })).toBe(null);
        expect(deferredFeeFromRefusal({ ok: false, info: "deferred minimum signed fee 18446744073709551616 microLGN" })).toBe(null);
    });
});
