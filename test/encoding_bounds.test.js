import {expect, it} from "vitest";
import {asU64, asJsonU64} from "../src/uint.js";
import {canonicalForSigning, stealthMetaCanonicalRepr, stealthIdentityCanonicalBytes} from "../src/canonical.js";
import {txToWireJson, signLgnTransferV559} from "../src/tx.js";
import {publishStealthIdentity} from "../src/registry_flow.js";
import {delegate, stakeCanonicalV2} from "../src/staking.js";
import {validateAmount} from "../src/bridge.js";

const tx = {from:"sender", to:"recipient", amount:1n, nonce:1n, fee:0n};
const meta = {version:2, ephemeral_x25519:new Uint8Array(32), mlkem_ct:new Uint8Array(1088)};
const identity={version:2, mode:"Stealth", spend_pub:new Uint8Array(32), scan_pub_x25519:new Uint8Array(32), scan_pub_mlkem:new Uint8Array(1184)};

it("accepts exact u64 boundaries and narrows only exact JSON integers",()=>{
    for(const n of [0n,1n,2n**53n-1n,2n**53n,2n**64n-1n]){
        expect(asU64(n.toString())).toBe(n);
        expect(canonicalForSigning({...tx,nonce:n})).toHaveLength(32);
    }
    expect(asJsonU64(2n**53n-1n)).toBe(Number.MAX_SAFE_INTEGER);
    expect(()=>asJsonU64(2n**53n)).toThrow();
});
it("refuses ambiguous numeric fields in transfers, wire output and staking",()=>{
    for(const bad of [2n**64n,-1n,Number.MAX_SAFE_INTEGER+1,1.5,NaN,true,"","1e4"]){
        for(const field of ["amount","nonce","fee"]){
            expect(()=>canonicalForSigning({...tx,[field]:bad})).toThrow();
            expect(()=>txToWireJson({...tx,[field]:bad})).toThrow();
        }
        expect(()=>stakeCanonicalV2({action:"delegate",rid:"from",validator:"to",amount:bad,stake_nonce:1})).toThrow();
    }
    let signed=false;
    expect(()=>signLgnTransferV559({...tx, amount:2n**53n, signMessage:()=>{signed=true;}})).toThrow();
    expect(signed).toBe(false);
});
it("rejects narrowing of version tags, byte arrays and contradictory scan-key fields",()=>{
    for(const version of [0,3,257,-255,null]) {
        expect(()=>stealthMetaCanonicalRepr({...meta,version})).toThrow();
        expect(()=>stealthIdentityCanonicalBytes({...identity,version})).toThrow();
    }
    for(const value of [-1,256,1.5,NaN]) {
        expect(()=>stealthMetaCanonicalRepr({...meta,ephemeral_x25519:[value,...Array(31).fill(0)]})).toThrow();
    }
    for(const patch of [{spend_pub:[1]},{version:1},{mode:"Transparent"},{transparent_scan_sk_x25519:new Uint8Array(32)}]){
        expect(()=>stealthIdentityCanonicalBytes({...identity,...patch})).toThrow();
    }
});
it("rejects every all-zero spelling in the withdrawal amount",()=>{
    for(const value of ["0","00","000.00","0.000000"])expect(()=>validateAmount(value)).toThrow();
    expect(()=>validateAmount("000.010000")).not.toThrow();
});

it("checks registry and staking wire integers before accessing keys or the node", async () => {
    const tooLarge = 2n ** 53n;
    for (const opts of [{amount: tooLarge}, {fee: tooLarge}]) {
        await expect(publishStealthIdentity({}, {}, opts)).rejects.toThrow(RangeError);
    }
    await expect(delegate({}, {}, {validator: "", amount_micro: tooLarge})).rejects.toThrow(RangeError);
});
