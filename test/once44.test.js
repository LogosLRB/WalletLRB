import { it, expect, vi, afterEach } from "vitest";
import { generateMnemonic, secretsFromMnemonic } from "../src/derive.js";
import { committedPaymentRid, isCommittedPaymentRid } from "../src/tx.js";
import { address27, lastIssued27, reserve27 } from "../src/stealth27.js";
import { stealthRid, readStealthRid, reserveSend44 } from "../src/once44.js";
import { paymentAddress } from "../src/payment_recipient.js";
import { signPinnedPayment, checkSignedPayment } from "../src/payment_policy.js";

const sender = secretsFromMnemonic(generateMnemonic()), receiver = secretsFromMnemonic(generateMnemonic());
const domain = "ab".repeat(32), other = "bb".repeat(32);
const chain = "logos-lrb21-test-" + "aa".repeat(16);
const addr = address27(receiver,domain,1), rid = stealthRid(addr,domain);
afterEach(() => vi.unstubAllEnvs());

it("accepts a pasted single RID only on its network, never as an ordinary contact", () => {
    expect(readStealthRid("  " + rid + "\n",domain)).toEqual({address:addr,raw:rid});
    expect(isCommittedPaymentRid(rid)).toBe(false);
    expect(paymentAddress(rid)).toBeNull();
    expect(readStealthRid(addr,domain)).toBeNull();
    expect(readStealthRid(rid,other)?.error).toBeTruthy();
    expect(rid).not.toContain(committedPaymentRid(receiver.ed25519Pub,receiver.mlDsaPk));
    for (const bad of [rid.slice(0,-1),rid+"a",rid.replace("_","_0"),rid.slice(0,-3)+" ",rid+"\u200b"]) {
        expect(readStealthRid(bad,domain)?.error).toBeTruthy();
        expect(paymentAddress(bad)).toBeNull();
    }
});
it("never resets or increments the issuing counter on a read, including a recovered counter",async () => {
    expect(await lastIssued27(receiver,domain)).toBe(0);
    expect(await reserve27(receiver,domain,36)).toBe(37);
    expect(await lastIssued27(receiver,domain)).toBe(37);
    expect(await reserve27(receiver,domain,0)).toBe(38);
    expect(await lastIssued27(receiver,other)).toBe(0);
});
it("limits dispatch to one attempt in competing tabs and after a reload",async () => {
    const attempts = await Promise.allSettled(Array.from({length:5},()=>reserveSend44(sender,domain,addr)));
    expect(attempts.filter(x => x.status === "fulfilled")).toHaveLength(1);
    await expect(reserveSend44(sender,domain,addr)).rejects.toThrow("попытка отправки");
    await reserveSend44(sender,domain,address27(receiver,domain,2));
});
it("preserves both signature checks for ordinary and one-time payments, even when only chain_id changes",() => {
    vi.stubEnv("VITE_LOGOS_TESTNET21","1");
    vi.stubEnv("VITE_BOUND_PAYMENT_DOMAIN",domain);
    vi.stubEnv("VITE_BOUND_PAYMENT_CHAIN_ID",chain);
    const head={threshold:3,testnet:true,synthetic_only:true,height:7,signed_blocks:7,finalized:7,
        committed_payment_addresses:true,payment_network_domain:domain,chain_id:chain,operations:["hybrid_payment"]};
    const from = committedPaymentRid(sender.ed25519Pub,sender.mlDsaPk);
    for(const to of [committedPaymentRid(receiver.ed25519Pub,receiver.mlDsaPk),readStealthRid(rid,domain).address]) {
        const f={from,to,amount:42,nonce:1,fee:783};
        const tx=signPinnedPayment(head,domain,sender,f,domain);
        checkSignedPayment(tx,f,domain);
        expect(tx.pq_sig_hex.length).toBe(6618);
        expect(tx.sig_hex.length).toBe(128);
        expect(tx.to).toBe(to);
        for (const k of ["pq_sig_hex","sig_hex"]) {
            expect(()=>checkSignedPayment({...tx,[k]:"0".repeat(tx[k].length)},f,domain)).toThrow();
        }
        expect(()=>signPinnedPayment({...head,chain_id:chain.slice(0,-1)+"b"},domain,sender,f,domain)).toThrow();
    }
});
it("shares the one-time reservation between local senders but keeps networks separate",async () => {
    const otherSender=secretsFromMnemonic(generateMnemonic());
    const dest=address27(receiver,domain,41);
    const jobs=await Promise.allSettled([sender,otherSender].map(s=>reserveSend44(s,domain,dest)));
    expect(jobs.filter(j=>j.status==="fulfilled")).toHaveLength(1);
    expect(jobs.find(j=>j.status==="rejected").reason.message).toMatch(/попытка отправки/);
    await expect(reserveSend44(otherSender,domain,dest)).rejects.toThrow("попытка отправки");
    await reserveSend44(otherSender,other,dest);
    await reserveSend44(otherSender,domain,address27(receiver,domain,42));
});
