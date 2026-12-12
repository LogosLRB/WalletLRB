// Offline NIST ACVP-Server vectors. Files named <group>-{prompt,expectedResults}.json
// from github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files/<group>.
// Run: node scripts/acvp.mjs /absolute/path/to/fixtures
import {readFileSync} from "node:fs";
import {join} from "node:path";
import {createHash} from "node:crypto";
import {strict as assert} from "node:assert";
import {ml_dsa65} from "@noble/post-quantum/ml-dsa";
import * as dsa from "../src/crypto/ml_dsa.js";
import * as kem from "../src/crypto/ml_kem.js";

const hex = s => new Uint8Array(Buffer.from(s, "hex"));
const files = new Map();
for (const row of readFileSync(new URL("./acvp.sha256", import.meta.url), "utf8").trim().split("\n")) {
    const [sha, name] = row.split(/\s+/);
    const bytes=readFileSync(join(process.argv[2],name));
    assert.equal(createHash("sha256").update(bytes).digest("hex"),sha);
    files.set(name,JSON.parse(bytes));
}
function pairs(id, set, accept = () => true) {
    const input=files.get(id+"-prompt.json"),output=files.get(id+"-expectedResults.json");
    const cases=[];
    for(const g of input.testGroups.filter(g=>g.parameterSet===set && accept(g))){
        const expected=output.testGroups.find(x=>x.tgId===g.tgId);
        assert.equal(expected.tests.length,g.tests.length);
        for(const t of g.tests) cases.push([t,expected.tests.find(x=>x.tcId===t.tcId)]);
    }
    return cases;
}
const results={};
for(const [id,set,mod] of [["ML-KEM-keyGen-FIPS203","ML-KEM-768",kem],["ML-DSA-keyGen-FIPS204","ML-DSA-65",dsa]]){
    const cases=pairs(id,set);
    assert.equal(cases.length,25);
    for(const [t,e] of cases){
        const seed=hex(t.seed ?? (t.d+t.z));
        const kp=mod.keygen(seed);
        try {
            // Do not dump private bytes on mismatch.
            assert.ok(Buffer.from(kp.publicKey).equals(hex(e.pk??e.ek)),id+" public "+t.tcId);
            assert.ok(Buffer.from(kp.secretKey).equals(hex(e.sk??e.dk)),id+" private "+t.tcId);
        } finally { kp.secretKey.fill(0);seed.fill(0); }
    }
    results[id]=cases.length;
}
const pure=pairs("ML-DSA-sigVer-FIPS204","ML-DSA-65",g=>g.preHash==="pure"&&g.signatureInterface==="external");
assert.equal(pure.length,15);
let valid=0,empty=0;
for(const [t,r] of pure){
    const [pk,msg,sig,ctx]=[t.pk,t.message,t.signature,t.context].map(hex);
    assert.equal(ml_dsa65.verify(pk,msg,sig,ctx),r.testPassed);
    if(r.testPassed) valid++;
    if(ctx.length===0) empty++;
    // LOGOS uses the empty FIPS context and binds its network in signed bytes.
    assert.equal(dsa.verify(sig,msg,pk),ctx.length===0 && r.testPassed);
}
assert.ok(valid>0 && valid<pure.length && empty>0);
console.log(JSON.stringify({...results,external_pure:pure.length,valid,empty,logos_context_checks:pure.length}));
