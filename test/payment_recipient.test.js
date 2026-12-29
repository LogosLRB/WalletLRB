import { paymentFailure, paymentOutcomeUnknown } from "../src/payment_policy.js";
import { ChainClient, RpcHttpError } from "../src/rpc.js";
import { describe, expect, it, vi } from "vitest";
import bs58 from "bs58";
import { ed25519 } from "@noble/curves/ed25519";
import { checkedRecipient, paymentAddress, paymentAddressCode } from "../src/payment_recipient.js";
import { address51 } from "../src/receipt51.js";
import { _internal, confirmAction } from "../src/ui/verify.js";
import { deferredFeeFromRefusal, transferDebit, transferableBalance } from "../src/fees.js";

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

    it("accepts a canonical KHE recipient only for the active network", () => {
        const domain = "ab".repeat(32);
        const khe = address51(new Uint8Array(32).fill(7), new Uint8Array(1952).fill(9), domain);
        expect(paymentAddress(khe)).toBe(null);
        expect(paymentAddress(khe, { networkDomain: domain })).toEqual({ address: khe, hybrid: true });
        expect(checkedRecipient(khe, null, { networkDomain: domain }).address).toBe(khe);
        expect(paymentAddress(khe, { networkDomain: "cd".repeat(32) })).toBe(null);
        expect(paymentAddress(khe.slice(0, -1) + "1", { networkDomain: domain })).toBe(null);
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

    it("confirms exactly one immutable preview and rejects a replaced dialog", async () => {
        const form = { fields: [{ label: "Recipient", value: address(32, 1) }] };
        const old = confirmAction(form);
        const oldRequest = _internal.getCurrent().req;
        const next = confirmAction(form);
        const shown = _internal.getCurrent().req;
        form.fields[0].value = address(32, 2);
        expect(shown.fields[0].value).toBe(address(32, 1));
        expect(Object.isFrozen(shown.fields[0])).toBe(true);
        expect(await old).toBe(false);
        _internal.accept(oldRequest);
        expect(_internal.getCurrent()?.req).toBe(shown);
        _internal.accept(shown);
        expect(await next).toBe(true);
        expect(_internal.getCurrent()).toBe(null);
    });
});

describe("effective transfer debit", () => {
    it("reserves the network fee, including when the account cannot cover it", () => {
        expect(transferableBalance(100000000, 783)).toBe(99999217n);
        expect(transferableBalance(784n, 0)).toBe(1n);
        expect(transferableBalance(783, 783)).toBe(0n);
        expect(transferableBalance(1, 783)).toBe(0n);
        expect(() => transferableBalance(-1, 783)).toThrow();
    });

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

describe("ordinary payment dispatch", () => {
    it("reads status after lost acknowledgement or mismatched txid", () => {
        for (const err of [{status:503},{status:408},{kind:"network"},{wrongId:true},{kind:"parse"}])
            expect(paymentOutcomeUnknown(err)).toBe(true);
    });
    it("keeps explicit refusals separate from missing acknowledgements", () => {
        for (const err of [{status:422},{status:409},{status:429},{refused:true}])
            expect(paymentOutcomeUnknown(err)).toBe(false);
    });
});

describe.each([false, true])("Testnet D payment failure, once=%s", (once) => {
    const invalid = { ok: false, txid: null, error: "invalid_payment", info: "invalid_payment" };
    const note = (status, body) => paymentFailure(new RpcHttpError(status, body), once);

    it("keeps wrong_network distinct from other conflicts without quoting the server", () => {
        const body = { error: "wrong_network", network_domain: "UNTRUSTED", info: "UNTRUSTED" };
        const wrong = note(409, body);
        expect(wrong.check).toBeNull();
        expect(wrong.message).toMatch(/409.*сети/);
        expect(wrong.message).not.toContain("UNTRUSTED");
        const other = note(409, { error: "UNTRUSTED", info: "wrong_network" });
        expect(other.check).toBeNull();
        expect(other.message).toContain("конфликт");
        expect(other.message).not.toMatch(/сети|UNTRUSTED/);
    });

    it("never guesses the offending field from empty, malformed or unrelated refusals", async () => {
        const transport = vi.fn(async () => new Response(null, { status: 422 }));
        vi.stubGlobal("fetch", transport);
        try {
            const rpc = new ChainClient("https://offline.invalid/api");
            const failure = await rpc.submitTxFull({}).catch(e => paymentFailure(e, once));
            expect(transport).toHaveBeenCalledTimes(1);
            expect(transport.mock.calls[0][1].method).toBe("POST");
            expect(failure.check).toBeNull();
            expect(failure.message).toMatch(/422.*неизвестна/);
            for (const body of ["nonce", { issues: ["amount"] }, { ...invalid, issues: "fee" },
                { ...invalid, issues: ["UNTRUSTED", { amount: 1 }] }, { ...invalid, ok: true, issues: ["nonce"] }]) {
                expect(note(422, body)).toEqual(failure);
            }
        } finally {
            vi.unstubAllGlobals();
        }
    });

    it("renders only recognized fields and keeps zero wire fee valid", () => {
        const known = {
            from_address: "отправителя lrbpq2_", to_address: "получателем полный адрес lrbpq2_",
            address_checksum: "контрольную сумму", same_address: "различаться",
            amount: "целым числом микроединиц", nonce: "nonce", fee: "комиссию",
            payload: "payload", stealth_meta: "stealth_meta", format: "формат запроса",
        };
        for (const [code, hint] of Object.entries(known)) {
            const failure = note(422, { ...invalid, issues: [code, code, "UNTRUSTED"], from: "UNTRUSTED" });
            expect(failure.check).toBeNull();
            expect(failure.message.split(hint)).toHaveLength(2);
            expect(failure.message).not.toContain("UNTRUSTED");
            if (code === "fee") expect(failure.message).not.toMatch(/положительн|больше нуля/);
        }
        const message = note(422, { ...invalid, issues: ["amount", "nonce"] }).message;
        expect(message).toMatch(/микроединиц.*nonce/);
        expect(message).not.toMatch(/комисси|lrbpq2_/);
    });

    it("continues receipt reads on ambiguous outcomes without changing the lookup mode", () => {
        for (const error of [{ status: 503 }, { status: 408 }, { kind: "network" }, { wrongId: true }]) {
            const failure = paymentFailure(error, once);
            expect(failure.check).toBe(once ? "blocks" : "txid");
            expect(failure.message).toContain("Не повторяйте");
        }
    });
});
