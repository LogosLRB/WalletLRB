// Synthetic quorum fixture only. Uses the same registration signer and
// block precommit format as the wallet's Testnet D finality tests.
import bs58 from "bs58";
import { blake3 } from "@noble/hashes/blake3";
import { bytesToHex } from "@noble/hashes/utils";
import { keygen as classical,sign as signEd } from "../../src/crypto/ed25519.js";
import { keygen as postQuantum,sign as signML } from "../../src/crypto/ml_dsa.js";
import { committedPaymentRid } from "../../src/tx.js";
import { signRegistration } from "../../src/registration33.js";
import { campaign,micro,limit } from "../../src/grant_message.js";

const wire = obj => new TextEncoder().encode(JSON.stringify(obj));
const keys = () => ({ed:classical(),pq:postQuantum()});
const pub = key => ({ed:[...key.ed.publicKey],ml:[...key.pq.publicKey]});
const chain = "logos-lrb21-test-" + "bc".repeat(16);

export function syntheticNetwork() {
    const voters = Array.from({length:4},keys);
    const members = voters.map(pub);
    const allocation = {chain_id:chain,validators:voters.map(user=>({pubkey_hex:bytesToHex(user.ed.publicKey)}))};
    const feed = {sources:Array.from({length:4},(_,group)=>({group,id:pub(keys())}))};
    const payer = keys();
    const profile = ["LOGOS/TESTNET21/GENESIS/v1","4/3+dual-from-1",allocation,members,feed,
        committedPaymentRid(payer.ed.publicKey,payer.pq.publicKey),true,0,8,0];
    const domainBytes = blake3(wire(profile)), domain = bytesToHex(domainBytes);

    function entry(user,height,edit = () => {}) {
        const owner = bs58.encode(user.ed25519Pub);
        const head = {testnet:true,synthetic_only:true,threshold:3,burned:0,chain_id:chain,
            height:height-1,signed_blocks:height-1,finalized:height-1,
            operations:["hybrid_payment","test_registration33"],supply:40_010_000_000,
            distribution:{campaign,micro,limit,issued:0},payment_network_domain:domain,
            committed_payment_addresses:true};
        const registration = signRegistration(head,domain,user);
        const rid = registration.rid;
        // Allow negative controls to be signed by a complete synthetic
        // committee, so an invalid applicant is tested independently.
        edit(registration);
        const block = {height,prev_hash:bytesToHex(blake3(wire(height-1))),
            block_hash:bytesToHex(blake3(wire(height))),timestamp_ms:height*1000,txs:[]};
        const proposal = {block,observations:[],registration};
        const context = [...blake3(wire(["LOGOS/LAB12/ROUND",[...domainBytes],members,feed,
            Math.floor(height/233),height,block.prev_hash]))];
        const value = [...blake3(wire(proposal))];
        const votes = voters.slice(0,3).map((v,voter)=>{
            const message = wire([context,7,"Precommit",value,voter]);
            return {round:7,step:"Precommit",value,voter,sig:{
                ed:[...signEd(message,v.ed.secretKey)],ml:[...signML(message,v.pq.secretKey)]}};
        });
        const proof = {format:"registration33-v1",genesis:JSON.stringify(profile),value:JSON.stringify(proposal),votes};
        return {owner,rid,height,record:{height,proof}};
    }
    return {chain,domain,entry};
}

// Reproducible synthetic pairs for key changes in the local directory.
import { publicKeyFromSecret } from "../../src/crypto/x25519.js";
import { keygen as kemPair } from "../../src/crypto/ml_kem.js";

export function syntheticScanKeys(index) {
    const scan = new Uint8Array(32).fill(11+index);
    const kem = kemPair(new Uint8Array(64).fill(31+index));
    return {x25519ScanSecret:scan,x25519ScanPub:publicKeyFromSecret(scan),
        mlKemSk:kem.secretKey,mlKemPk:kem.publicKey};
}
