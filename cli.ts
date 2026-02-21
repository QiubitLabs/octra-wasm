import fs from 'fs';
import path from 'path';
import readline from 'readline';
import crypto from 'crypto';
// @ts-ignore
import nacl from 'tweetnacl';
// @ts-ignore
import bs58 from 'bs58';
import createPvacModule from './pvac.js';
import { Worker } from 'worker_threads';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const μ = 1_000_000;
const HFHE_PREFIX = "hfhe_v1|";
const RP_PREFIX = "rp_v1|";
const ZP_PREFIX = "zp_v1|";
const ZKZP_PREFIX = "zkzp_v2|";

const STEALTH_TAG_DOMAIN = "OCTRA_STEALTH_TAG_V1";
const CLAIM_SECRET_DOMAIN = "OCTRA_CLAIM_SECRET_V1";
const CLAIM_BIND_DOMAIN = "OCTRA_CLAIM_BIND_V1";

// ── PvacClient (FHE WASM wrapper) ──────────────────────────────────────
export class PvacClient {
    public module: any;
    public pk: number;
    public sk: number;

    constructor(module: any, pk: number, sk: number) {
        this.module = module;
        this.pk = pk;
        this.sk = sk;
    }

    static async init(walletPrivB64: string): Promise<PvacClient> {
        const wasmModule: any = await createPvacModule();
        const rawPriv = Buffer.from(walletPrivB64, 'base64');
        const seedPtr = wasmModule._malloc(32);
        wasmModule.writeArrayToMemory(rawPriv.subarray(0, 32), seedPtr);
        const prm = wasmModule._pvac_default_params();
        const pkPtrBuf = wasmModule._malloc(4);
        const skPtrBuf = wasmModule._malloc(4);
        wasmModule._pvac_keygen_from_seed(prm, seedPtr, pkPtrBuf, skPtrBuf);
        const pk = wasmModule.getValue(pkPtrBuf, 'i32');
        const sk = wasmModule.getValue(skPtrBuf, 'i32');
        wasmModule._free(seedPtr);
        wasmModule._free(pkPtrBuf);
        wasmModule._free(skPtrBuf);
        wasmModule._pvac_free_params(prm);
        return new PvacClient(wasmModule, pk, sk);
    }

    encrypt(value: number | bigint, seed_bytes: Buffer): number {
        const seedPtr = this.module._malloc(32);
        this.module.writeArrayToMemory(seed_bytes.subarray(0, 32), seedPtr);
        const h = this.module._pvac_enc_value_seeded(this.pk, this.sk, BigInt(value), seedPtr);
        this.module._free(seedPtr);
        return h;
    }

    encrypt_zero(seed_bytes: Buffer): number {
        const seedPtr = this.module._malloc(32);
        this.module.writeArrayToMemory(seed_bytes.subarray(0, 32), seedPtr);
        const h = this.module._pvac_enc_zero_seeded(this.pk, this.sk, seedPtr);
        this.module._free(seedPtr);
        return h;
    }

    decrypt(ct_handle: number): bigint { return this.module._pvac_dec_value(this.pk, this.sk, ct_handle); }

    decrypt_fp(ct_handle: number): {lo: bigint, hi: bigint} {
        // HEAPU8 is undefined when WASM_BIGINT is enabled.
        // Use getValue('i8') which works correctly in all modes.
        const loPtr = this.module._malloc(8);
        const hiPtr = this.module._malloc(8);
        this.module._pvac_dec_value_fp(this.pk, this.sk, ct_handle, loPtr, hiPtr);

        let lo = 0n;
        for (let i = 7; i >= 0; i--) lo = (lo << 8n) | BigInt(this.module.getValue(loPtr + i, 'i8') & 0xFF);
        let hi = 0n;
        for (let i = 7; i >= 0; i--) hi = (hi << 8n) | BigInt(this.module.getValue(hiPtr + i, 'i8') & 0xFF);

        this.module._free(loPtr);
        this.module._free(hiPtr);
        return {lo, hi};
    }

    ct_add(a: number, b: number): number { return this.module._pvac_ct_add(this.pk, a, b); }
    ct_sub(a: number, b: number): number { return this.module._pvac_ct_sub(this.pk, a, b); }
    ct_sub_const(ct: number, v: number | bigint): number { return this.module._pvac_ct_sub_const(this.pk, ct, BigInt(v)); }

    commit(ct_handle: number): Buffer {
        const outPtr = this.module._malloc(32);
        this.module._pvac_commit_ct(this.pk, ct_handle, outPtr);
        const res = Buffer.alloc(32);
        for (let i = 0; i < 32; i++) res[i] = this.module.getValue(outPtr + i, 'i8') & 0xFF;
        this.module._free(outPtr);
        return res;
    }

    make_range_proof(ct: number, v: number | bigint): number {
        return this.module._pvac_make_range_proof(this.pk, this.sk, ct, BigInt(v));
    }

    make_zero_proof_bound(ct: number, amount: number | bigint, blinding: Buffer): number {
        const blindPtr = this.module._malloc(32);
        this.module.writeArrayToMemory(blinding.subarray(0, 32), blindPtr);
        const h = this.module._pvac_make_zero_proof_bound(this.pk, this.sk, ct, BigInt(amount), blindPtr);
        this.module._free(blindPtr);
        return h;
    }

    pedersen_commit(amount: number | bigint, blinding: Buffer): Buffer {
        const blindPtr = this.module._malloc(32);
        const outPtr = this.module._malloc(32);
        this.module.writeArrayToMemory(blinding.subarray(0, 32), blindPtr);
        this.module._pvac_pedersen_commit(BigInt(amount), blindPtr, outPtr);
        const res = Buffer.alloc(32);
        for (let i = 0; i < 32; i++) res[i] = this.module.getValue(outPtr + i, 'i8') & 0xFF;
        this.module._free(blindPtr);
        this.module._free(outPtr);
        return res;
    }

    private _serialize_ptr(func: string, handle: number): Buffer {
        const szPtr = this.module._malloc(4);
        const dataPtr = this.module[func](handle, szPtr);
        const sz = this.module.getValue(szPtr, 'i32');
        const data = Buffer.alloc(sz);
        for (let i = 0; i < sz; i++) data[i] = this.module.getValue(dataPtr + i, 'i8') & 0xFF;
        this.module._pvac_free_bytes(dataPtr);
        this.module._free(szPtr);
        return data;
    }

    serialize_cipher(ct: number): Buffer { return this._serialize_ptr('_pvac_serialize_cipher', ct); }
    deserialize_cipher(data: Buffer): number | null {
        const ptr = this.module._malloc(data.length);
        this.module.writeArrayToMemory(data, ptr);
        const r = this.module._pvac_deserialize_cipher(ptr, data.length);
        this.module._free(ptr);
        return r === 0 ? null : r;
    }
    serialize_pubkey(): Buffer { return this._serialize_ptr('_pvac_serialize_pubkey', this.pk); }
    serialize_range_proof(rp: number): Buffer { return this._serialize_ptr('_pvac_serialize_range_proof', rp); }
    serialize_zero_proof(zp: number): Buffer { return this._serialize_ptr('_pvac_serialize_zero_proof', zp); }

    encode_cipher(ct: number): string { return HFHE_PREFIX + this.serialize_cipher(ct).toString('base64'); }
    decode_cipher(s: string): number | null {
        if (!s.startsWith(HFHE_PREFIX)) return null;
        return this.deserialize_cipher(Buffer.from(s.substring(HFHE_PREFIX.length), 'base64'));
    }
    encode_range_proof(rp: number): string { return RP_PREFIX + this.serialize_range_proof(rp).toString('base64'); }
    encode_zero_proof(zp: number): string { return ZKZP_PREFIX + this.serialize_zero_proof(zp).toString('base64'); }

    free_cipher(h: number) { if (h) this.module._pvac_free_cipher(h); }
    free_range_proof(h: number) { if (h) this.module._pvac_free_range_proof(h); }
    free_zero_proof(h: number) { if (h) this.module._pvac_free_zero_proof(h); }

    get_balance(cipher_str: string): number {
        if (!cipher_str || cipher_str === "0" || cipher_str === "") return 0;
        const ct = this.decode_cipher(cipher_str);
        if (!ct) return 0;
        const {lo, hi} = this.decrypt_fp(ct);
        this.free_cipher(ct);
        if (hi === 0n) return Number(lo);
        const p = (1n << 127n) - 1n;
        const val = (hi << 64n) | lo;
        if (val > p / 2n) return -Number(p - val);
        return Number(val);
    }
}

// ── Crypto helpers ─────────────────────────────────────────────────────
function sha256(data: Buffer | string): Buffer { return crypto.createHash('sha256').update(data).digest(); }
function sha512(data: Buffer | string): Buffer { return crypto.createHash('sha512').update(data).digest(); }
function sha256_double(data: Buffer | string): Buffer { return sha256(sha256(data)); }

function derive_view_keypair(priv_b64: string): {view_sk: Buffer, view_pub: Buffer} {
    const seed = Buffer.from(priv_b64, 'base64').subarray(0, 32);
    const h = sha512(seed);
    const vpriv = Buffer.from(h.subarray(0, 32));
    vpriv[0] &= 248;
    vpriv[31] &= 127;
    vpriv[31] |= 64;

    const x25519key = crypto.createPrivateKey({
        key: Buffer.concat([Buffer.from('302e020100300506032b656e04220420', 'hex'), vpriv]),
        format: 'der', type: 'pkcs8'
    });
    const view_pub = crypto.createPublicKey(x25519key).export({type: 'spki', format: 'der'}).subarray(12);
    return {view_sk: vpriv, view_pub};
}

function ecdh_shared_secret(our_sk: Buffer, their_pub: Buffer): Buffer {
    const privateKey = crypto.createPrivateKey({
        key: Buffer.concat([Buffer.from('302e020100300506032b656e04220420', 'hex'), our_sk.subarray(0, 32)]),
        format: 'der', type: 'pkcs8'
    });
    const publicKey = crypto.createPublicKey({
        key: Buffer.concat([Buffer.from('302a300506032b656e032100', 'hex'), their_pub.subarray(0, 32)]),
        format: 'der', type: 'spki'
    });
    return sha256(crypto.diffieHellman({ privateKey, publicKey }));
}

function compute_stealth_tag(ss: Buffer): Buffer { return sha256(Buffer.concat([ss, Buffer.from(STEALTH_TAG_DOMAIN)])).subarray(0, 16); }
function compute_claim_secret(ss: Buffer): Buffer { return sha256(Buffer.concat([ss, Buffer.from(CLAIM_SECRET_DOMAIN)])); }
function compute_claim_pub(cs: Buffer, addr: string): Buffer { return sha256(Buffer.concat([cs, Buffer.from(addr), Buffer.from(CLAIM_BIND_DOMAIN)])); }

function encrypt_stealth_amount(ss: Buffer, amount: number | bigint, blinding: Buffer): string {
    const key = ss.subarray(0, 32);
    const nonce = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
    const payload = Buffer.alloc(40);
    payload.writeBigUInt64LE(BigInt(amount), 0);
    blinding.copy(payload, 8);
    const ct = Buffer.concat([cipher.update(payload), cipher.final(), cipher.getAuthTag()]);
    return Buffer.concat([nonce, ct]).toString('base64');
}

function decrypt_stealth_amount(ss: Buffer, enc_b64: string): {amount: number, blinding: Buffer} | {amount: 0, blinding: null} {
    try {
        const raw = Buffer.from(enc_b64, 'base64');
        const nonce = raw.subarray(0, 12);
        const ct = raw.subarray(12);
        const key = ss.subarray(0, 32);
        const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce);
        decipher.setAuthTag(ct.subarray(ct.length - 16));
        const plain = Buffer.concat([decipher.update(ct.subarray(0, ct.length - 16)), decipher.final()]);
        return {amount: Number(plain.readBigUInt64LE(0)), blinding: plain.subarray(8)};
    } catch { return {amount: 0, blinding: null}; }
}

// ── Global state ───────────────────────────────────────────────────────
let address = "";
let pubkey = "";
let privkey = "";
let rpc_endpoint = "https://devnet.octra.com/rpc";
let pvac: PvacClient | null = null;
let balanceNum = 0;
let nonceNum = 0;
let pending_encrypted_debits = 0;
let lastUpdate = 0;

function run_pvac_worker(method: string, params: any): Promise<string> {
    return new Promise((resolve, reject) => {
        const worker = new Worker(path.resolve(__dirname, 'pvac_worker.js'), {
            workerData: { method, params }
        });
        worker.on('message', (msg) => {
            if (msg.error) reject(new Error(msg.error));
            else resolve(msg.result);
        });
        worker.on('error', reject);
        worker.on('exit', (code) => { if (code !== 0) reject(new Error(`Worker stopped with code ${code}`)); });
    });
}

const rl = readline.createInterface({ input: process.stdin, output: process.stdout });

function ask(prompt: string): Promise<string> {
    return new Promise(resolve => rl.question(prompt, resolve));
}

function ed25519_sign(msg: Buffer, privkeyB64: string): string {
    const seed = Buffer.from(privkeyB64, 'base64').subarray(0, 32);
    const kp = nacl.sign.keyPair.fromSeed(seed);
    return Buffer.from(nacl.sign.detached(msg, kp.secretKey)).toString('base64');
}

// ── RPC ────────────────────────────────────────────────────────────────
let _rpc_id = 0;
async function rpc_call(method: string, params: any[] = [], t: number = 10): Promise<[boolean, any]> {
    try {
        _rpc_id++;
        const controller = new AbortController();
        const tid = setTimeout(() => controller.abort(), t * 1000);
        const res = await fetch(rpc_endpoint, {
            method: 'POST',
            body: JSON.stringify({ jsonrpc: "2.0", id: _rpc_id, method, params }),
            headers: {'Content-Type': 'application/json'},
            signal: controller.signal
        });
        clearTimeout(tid);
        const data: any = await res.json();
        if ("result" in data) return [true, data.result];
        if ("error" in data) return [false, data.error.message || "rpc error"];
        return [false, "unknown rpc response"];
    } catch (e: any) { return [false, e.message || "request failed"]; }
}

// ── State ──────────────────────────────────────────────────────────────
async function st(): Promise<[number, number]> {
    const now = Date.now() / 1000;
    if (balanceNum !== 0 && (now - lastUpdate) < 30) return [balanceNum, nonceNum];
    try {
        const [ok_b, b] = await rpc_call("octra_balance", [address]);
        const [ok_p, p] = await rpc_call("pool_view", [], 5);
        if (ok_b && b) {
            balanceNum = b.balance ? Math.floor(Number(b.balance) * μ) : 0;
            nonceNum = b.nonce ? parseInt(b.nonce) : 0;
            lastUpdate = now;
            pending_encrypted_debits = 0;
        }
        if (ok_p && p && p.transactions) {
            const our = p.transactions.filter((tx: any) => tx.from === address);
            if (our.length > 0) nonceNum = Math.max(nonceNum, Math.max(...our.map((tx: any) => parseInt(tx.nonce || 0))));
        }
    } catch {}
    return [balanceNum, nonceNum];
}

async function get_encrypted_balance(): Promise<any> {
    const msg = Buffer.from(`octra_encryptedBalance|${address}`);
    const sig_b64 = ed25519_sign(msg, privkey);
    const [ok, result] = await rpc_call('octra_encryptedBalance', [address, sig_b64, pubkey]);
    if (ok && result && result.cipher) {
        const cipher = result.cipher;
        if (pvac && cipher && cipher !== "0") {
            try {
                const dec = pvac.get_balance(cipher);
                return { cipher, decrypted: dec, formatted: `${(dec / μ).toFixed(6)} OCTRA` };
            } catch { return { cipher, decrypted: 0, formatted: "0.000000 OCTRA" }; }
        }
        return { cipher: "0", decrypted: 0, formatted: "0.000000 OCTRA" };
    }
    return null;
}

// ── Transaction building ───────────────────────────────────────────────
function mk(to: string, a: number, n: number, msg: string | null = null, op_type: string | null = null, encrypted_data: string | null = null, ou: string = "10000"): [any, string] {
    const timestamp = Date.now() / 1000;
    const tx: any = {
        from: address, to_: to, amount: Math.floor(a * μ).toString(),
        nonce: n, ou, timestamp,
        signature: "", op_type: op_type || "standard",
    };
    if (msg) tx.message = msg;
    if (encrypted_data) tx.encrypted_data = encrypted_data;

    const sf: any = { from: tx.from, to_: tx.to_, amount: tx.amount, nonce: tx.nonce, ou: tx.ou, timestamp: tx.timestamp, op_type: tx.op_type };
    if (tx.encrypted_data) sf.encrypted_data = tx.encrypted_data;
    if (tx.message) sf.message = tx.message;
    
    // Exact parity with Python separators=(',', ':')
    const msg_sign = JSON.stringify(sf, (k, v) => typeof v === 'bigint' ? v.toString() : v).replace(/":\s+/g, '":').replace(/,\s+/g, ',');
    return [tx, msg_sign];
}

async function snd(tx_obj: any): Promise<[boolean, string, number, any]> {
    const start = Date.now();
    const [ok, result] = await rpc_call("octra_submit", [tx_obj], 30);
    const dt = (Date.now() - start) / 1000;
    if (ok) return [true, result.tx_hash || "Accepted", dt, result];
    return [false, result, dt, result];
}

// ── PVAC registration ──────────────────────────────────────────────────
async function pvac_ensure_registered() {
    if (!pvac) return;
    const [ok_vp, vp] = await rpc_call('octra_viewPubkey', [address]);
    const need_pubkey = !(ok_vp && vp && vp.view_pubkey);
    let need_pvac = true;
    const [ok_ec, ec] = await rpc_call('octra_encryptedCipher', [address]);
    if (ok_ec && ec && ec.cipher_type === "hfhe_v1") { need_pvac = false; }
    else {
        const msg = Buffer.from(`octra_encryptedBalance|${address}`);
        const sig = ed25519_sign(msg, privkey);
        const [ok, r] = await rpc_call('octra_encryptedBalance', [address, sig, pubkey]);
        if (ok && r && r.has_pvac_pubkey) need_pvac = false;
    }
    if (need_pvac || need_pubkey) {
        try {
            console.log("[*] Registering PVAC keys...");
            const pk_b64 = pvac.serialize_pubkey().toString('base64');
            const reg_msg = Buffer.from(`register_pvac|${address}`);
            const reg_sig = ed25519_sign(reg_msg, privkey);
            const [ok, r] = await rpc_call('octra_registerPvacPubkey', [address, pk_b64, reg_sig, pubkey], 120);
            if (!ok) throw new Error(r);
            console.log("[+] PVAC registration successful.");
        } catch (e) { console.log(`[!] PVAC registration failed: ${e}`); }
        await ask("[enter] to continue...");
    }
}

// ── Send ───────────────────────────────────────────────────────────────
async function tx() {
    console.log("\n--- Send Transaction ---");
    const to = (await ask("to address: ")).trim();
    if (!to) return;
    if (!to.startsWith("oX") && !to.startsWith("oct")) {
        console.log("[!] invalid address format");
        return;
    }
    const aStr = await ask("amount (OCTRA): ");
    const a = parseFloat(aStr);
    if (isNaN(a) || a <= 0) { console.log("[!] invalid amount"); return; }

    const [_, nonce] = await st();
    if (a > balanceNum / μ) { console.log(`[!] insufficient balance (${(balanceNum / μ).toFixed(6)} < ${a})`); return; }

    console.log(`\nsend ${a.toFixed(6)} OCTRA to ${to.substring(0, 16)}...`);
    const confirm = (await ask("confirm? [y/n]: ")).trim().toLowerCase();
    if (confirm !== 'y') return;

    const [tx_obj, msg_sign] = mk(to, a, nonce + 1);
    tx_obj.signature = ed25519_sign(Buffer.from(msg_sign), privkey);
    tx_obj.public_key = pubkey;

    console.log("submitting...");
    const [ok, hs, dt] = await snd(tx_obj);
    if (ok) { console.log(`[+] accepted! tx: ${hs} (${dt.toFixed(2)}s)`); }
    else { console.log(`[!] failed: ${hs}`); }
    await ask("[enter] to continue...");
}

// ── Multi-send ─────────────────────────────────────────────────────────
async function multi() {
    console.log("\n--- Multi-Send ---");
    console.log("enter recipients: [address] [amount]  (empty line to finish)");
    const rcp: {to: string, a: number}[] = [];
    while (true) {
        const l = (await ask(`[${rcp.length + 1}] `)).trim();
        if (!l) break;
        const p = l.split(/\s+/);
        if (p.length === 2 && !isNaN(parseFloat(p[1]))) {
            rcp.push({ to: p[0], a: parseFloat(p[1]) });
        } else { console.log("  invalid format, use: oX... 1.5"); }
    }
    if (rcp.length === 0) return;
    const total = rcp.reduce((s, r) => s + r.a, 0);
    console.log(`\ntotal: ${total.toFixed(6)} OCTRA to ${rcp.length} addresses`);
    if ((await ask("confirm? [y/n]: ")).trim().toLowerCase() !== 'y') return;

    let [_, nonce] = await st();
    const batch_size = 5;
    let success = 0;

    for (let i = 0; i < rcp.length; i += batch_size) {
        const batch = rcp.slice(i, i + batch_size);
        const tasks = batch.map((r, bIdx) => {
            const [tx_obj, msg] = mk(r.to, r.a, nonce + 1 + i + bIdx);
            tx_obj.signature = ed25519_sign(Buffer.from(msg), privkey);
            tx_obj.public_key = pubkey;
            return snd(tx_obj);
        });

        const results = await Promise.all(tasks);
        results.forEach(res => { if (res[0]) success++; });
        process.stdout.write(`  sent ${Math.min(i + batch_size, rcp.length)}/${rcp.length}\r`);
    }
    console.log(`\n[+] batch done: ${success}/${rcp.length} successful`);
    await ask("[enter] to continue...");
}

// ── Encrypt (deposit) ──────────────────────────────────────────────────
async function encrypt_deposit_ui() {
    if (!pvac) { console.log("[!] PVAC not enabled"); return; }
    console.log("\n--- Encrypt (Deposit to Privacy Pool) ---");

    lastUpdate = 0; balanceNum = 0;
    const [_, bal_raw] = await st();  // force fresh
    const bal = balanceNum;
    console.log(`public balance: ${(bal / μ).toFixed(6)} OCTRA`);

    const ebal = await get_encrypted_balance();
    console.log(`encrypted balance: ${ebal ? ebal.formatted : '0 OCTRA'}`);

    const aStr = await ask("amount to encrypt: ");
    const a = parseFloat(aStr);
    if (isNaN(a) || a <= 0) return;
    const amount_raw = Math.floor(a * μ);
    if (amount_raw > bal) { console.log("[!] insufficient public balance"); return; }

    console.log(`\nencrypt ${a.toFixed(6)} OCTRA into privacy pool?`);
    if ((await ask("confirm? [y/n]: ")).trim().toLowerCase() !== 'y') return;

    console.log("encrypting (client-side FHE)...");
    try {
        // match Python exactly: encrypt + commit, NO range proof
        lastUpdate = 0;
        const [nonce] = await st();

        const seed = crypto.randomBytes(32);
        const ct_delta = pvac.encrypt(amount_raw, seed);
        const delta_cipher_str = pvac.encode_cipher(ct_delta);
        const commitment_bytes = pvac.commit(ct_delta);
        pvac.free_cipher(ct_delta);
        const commitment_b64 = commitment_bytes.toString('base64');

        // build tx exactly like Python
        const tx_obj: any = {
            from: address,
            to_: address,
            amount: amount_raw.toString(),
            nonce: nonceNum + 1,
            ou: "10000",
            timestamp: Date.now() / 1000,
            signature: "",
            op_type: "encrypt",
            encrypted_data: delta_cipher_str,
            message: commitment_b64,
        };

        // sign exactly like Python: compact JSON with separators=(',', ':')
        const sign_fields: any = {
            from: tx_obj.from, to_: tx_obj.to_, amount: tx_obj.amount,
            nonce: tx_obj.nonce, ou: tx_obj.ou, timestamp: tx_obj.timestamp,
            op_type: tx_obj.op_type,
        };
        if (tx_obj.encrypted_data) sign_fields.encrypted_data = tx_obj.encrypted_data;
        if (tx_obj.message) sign_fields.message = tx_obj.message;
        const msg_to_sign = JSON.stringify(sign_fields);

        tx_obj.signature = ed25519_sign(Buffer.from(msg_to_sign), privkey);
        tx_obj.public_key = pubkey;

        console.log("submitting encrypt tx...");
        const [ok, result] = await rpc_call("octra_submit", [tx_obj], 30);
        if (ok) {
            const tx_hash = result.tx_hash || '';
            console.log(`[+] encrypted ${a.toFixed(6)} OCTRA (client-side FHE)`);
            if (tx_hash) console.log(`tx: ${tx_hash}`);
            lastUpdate = 0;
        } else {
            console.log(`[!] error: ${result}`);
            lastUpdate = 0;
        }
    } catch (e: any) { console.log(`[!] exception: ${e.message}`); }
    await ask("[enter] to continue...");
}

// ── Decrypt (withdraw) ─────────────────────────────────────────────────
async function decrypt_withdraw_ui() {
    if (!pvac) { console.log("[!] PVAC not enabled"); return; }
    console.log("\n--- Decrypt (Withdraw from Privacy Pool) ---");
    const ebal = await get_encrypted_balance();
    const ebal_dec = ebal ? ebal.decrypted : 0;
    console.log(`encrypted balance: ${ebal ? ebal.formatted : '0 OCTRA'}`);
    if (ebal_dec === 0) { console.log("[!] no encrypted balance to withdraw"); await ask("[enter]"); return; }

    const aStr = await ask("amount to decrypt: ");
    const a = parseFloat(aStr);
    if (isNaN(a) || a <= 0) return;
    const amount_raw = Math.floor(a * μ);
    if (amount_raw > ebal_dec) { console.log("[!] insufficient encrypted balance"); return; }

    if ((await ask(`decrypt ${a.toFixed(6)} OCTRA? [y/n]: `)).trim().toLowerCase() !== 'y') return;

    console.log("decrypting (client-side FHE)...");
    try {
        // match Python exactly: encrypt + commit, NO range/zero proof
        const seed = crypto.randomBytes(32);
        const ct_delta = pvac.encrypt(amount_raw, seed);
        const delta_cipher_str = pvac.encode_cipher(ct_delta);
        const commitment_bytes = pvac.commit(ct_delta);
        pvac.free_cipher(ct_delta);
        const commitment_b64 = commitment_bytes.toString('base64');

        lastUpdate = 0;
        await st();

        const tx_obj: any = {
            from: address,
            to_: address,
            amount: amount_raw.toString(),
            nonce: nonceNum + 1,
            ou: "10000",
            timestamp: Date.now() / 1000,
            signature: "",
            op_type: "decrypt",
            encrypted_data: delta_cipher_str,
            message: commitment_b64,
        };

        const sign_fields: any = {
            from: tx_obj.from, to_: tx_obj.to_, amount: tx_obj.amount,
            nonce: tx_obj.nonce, ou: tx_obj.ou, timestamp: tx_obj.timestamp,
            op_type: tx_obj.op_type,
        };
        if (tx_obj.encrypted_data) sign_fields.encrypted_data = tx_obj.encrypted_data;
        if (tx_obj.message) sign_fields.message = tx_obj.message;
        const msg_to_sign = JSON.stringify(sign_fields);

        tx_obj.signature = ed25519_sign(Buffer.from(msg_to_sign), privkey);
        tx_obj.public_key = pubkey;

        console.log("submitting decrypt tx...");
        const [ok, result] = await rpc_call("octra_submit", [tx_obj], 30);
        if (ok) {
            const tx_hash = result.tx_hash || '';
            console.log(`[+] decrypted ${a.toFixed(6)} OCTRA to public`);
            if (tx_hash) console.log(`tx: ${tx_hash}`);
            lastUpdate = 0;
        } else {
            console.log(`[!] error: ${result}`);
            lastUpdate = 0;
        }
    } catch (e: any) { console.log(`[!] exception: ${e.message}`); }
    await ask("[enter] to continue...");
}

// ── Stealth transfer ───────────────────────────────────────────────────
async function stealth_tx() {
    if (!pvac) { console.log("[!] PVAC not enabled"); return; }
    console.log("\n--- Stealth Transfer (FHE) ---");
    const ebal = await get_encrypted_balance();
    const ebal_dec = ebal ? ebal.decrypted : 0;
    console.log(`encrypted balance: ${ebal ? ebal.formatted : '0 OCTRA'}`);
    if (ebal_dec === 0) { console.log("[!] no encrypted balance - encrypt (deposit) first"); return; }

    const to_addr = (await ask("recipient address: ")).trim();
    if (!to_addr) return;

    console.log("fetching recipient view pubkey...");
    const [ok_vp, vp] = await rpc_call("octra_viewPubkey", [to_addr]);
    if (!ok_vp || !vp.view_pubkey) { console.log("[!] recipient has no view pubkey"); return; }
    const recipient_view_pub = Buffer.from(vp.view_pubkey, 'base64');

    const amtStr = await ask("amount: ");
    const amountFloat = parseFloat(amtStr);
    if (isNaN(amountFloat) || amountFloat <= 0) return;
    const amount_raw = Math.floor(amountFloat * μ);
    const available = ebal_dec - pending_encrypted_debits;
    if (amount_raw > available) {
        console.log(`[!] insufficient encrypted balance (available: ${(available / μ).toFixed(6)})`);
        return;
    }

    if ((await ask(`stealth send ${amountFloat.toFixed(6)} OCTRA? [y/n]: `)).trim().toLowerCase() !== 'y') return;

    console.log("generating FHE proofs and stealth envelope...");
    try {
        const {view_sk} = derive_view_keypair(privkey);
        const eph_sk = crypto.randomBytes(32);
        const x25519key = crypto.createPrivateKey({
            key: Buffer.concat([Buffer.from('302e020100300506032b656e04220420', 'hex'), eph_sk]),
            format: 'der', type: 'pkcs8'
        });
        const eph_pub = crypto.createPublicKey(x25519key).export({type: 'spki', format: 'der'}).subarray(12);
        const shared = ecdh_shared_secret(eph_sk, recipient_view_pub);

        console.log("  [1/5] stealth tag + claim key");
        const tag_hex = compute_stealth_tag(shared).toString('hex');
        const claim_secret = compute_claim_secret(shared);
        const claim_pub_hex = compute_claim_pub(claim_secret, to_addr).toString('hex');
        const r_blind = crypto.randomBytes(32);
        const enc_amount = encrypt_stealth_amount(shared, amount_raw, r_blind);

        console.log("  [2/5] FHE encryption");
        const delta_seed = crypto.randomBytes(32);
        const ct_delta = pvac.encrypt(amount_raw, delta_seed);
        const delta_cipher_str = pvac.encode_cipher(ct_delta);
        const commitment_b64 = pvac.commit(ct_delta).toString('base64');

        console.log("  [3-4/5] generating range proofs in parallel (background threads)...");
        const current_ct = pvac.decode_cipher(ebal.cipher);
        if (!current_ct) throw new Error("cannot decode balance");
        const new_bal_ct = pvac.ct_sub(current_ct, ct_delta);
        const new_bal_cipher_str = pvac.encode_cipher(new_bal_ct);
        
        const [rp_delta_str, rp_balance_str] = await Promise.all([
            run_pvac_worker('make_range_proof', { priv: privkey, ct: delta_cipher_str, val: amount_raw }),
            run_pvac_worker('make_range_proof', { priv: privkey, ct: new_bal_cipher_str, val: ebal_dec - amount_raw })
        ]);

        console.log("  [5/5] Pedersen commitment");
        pvac.free_cipher(ct_delta);
        pvac.free_cipher(current_ct);
        pvac.free_cipher(new_bal_ct);
        const amount_commitment_b64 = pvac.pedersen_commit(amount_raw, r_blind).toString('base64');

        const stealth_data = {
            version: 5, delta_cipher: delta_cipher_str, commitment: commitment_b64,
            range_proof_delta: rp_delta_str, range_proof_balance: rp_balance_str,
            eph_pub: eph_pub.toString('base64'), stealth_tag: tag_hex,
            enc_amount, claim_pub: claim_pub_hex, amount_commitment: amount_commitment_b64
        };

        const [_, nonce] = await st();
        const [tx_obj, msg_sign] = mk("stealth", 0, nonce + 1, null, "stealth", JSON.stringify(stealth_data), "5000");
        tx_obj.signature = ed25519_sign(Buffer.from(msg_sign), privkey);
        tx_obj.public_key = pubkey;

        console.log("submitting stealth tx...");
        const [ok, result] = await rpc_call("octra_submit", [tx_obj], 30);
        if (ok) {
            console.log(`[+] stealth transfer accepted! tx: ${result.tx_hash}`);
            pending_encrypted_debits += amount_raw;
        }
        else { console.log(`[!] error: ${result}`); }
    } catch (e: any) { console.log(`[!] exception: ${e.message}`); }
    await ask("[enter] to continue...");
}

// ── Claim stealth ──────────────────────────────────────────────────────
async function claim() {
    if (!pvac) { console.log("[!] PVAC not enabled"); return; }
    console.log("\n--- Scan & Claim Stealth Outputs ---");
    console.log("scanning stealth outputs...");
    const [ok_h, h_result] = await rpc_call("octra_stealthOutputs", [0]);
    if (!ok_h) { console.log(`[!] error: ${h_result}`); return; }

    const {view_sk} = derive_view_keypair(privkey);
    let found = 0;
    const outputs = h_result.outputs || [];

    for (const out of outputs) {
        if (out.claimed !== 0) continue;
        try {
            const eph_pub = Buffer.from(out.eph_pub, 'base64');
            const shared = ecdh_shared_secret(view_sk, eph_pub);
            const my_tag = compute_stealth_tag(shared);

            if (my_tag.toString('hex') === out.stealth_tag) {
                const {amount, blinding} = decrypt_stealth_amount(shared, out.enc_amount);
                if (amount > 0 && blinding) {
                    found++;
                    console.log(`  [+] found: ${(amount / μ).toFixed(6)} OCTRA in tx ${out.tx_hash.substring(0, 12)}...`);
                    console.log("      generating claim proof...");

                    const seed = crypto.randomBytes(32);
                    const ct_claim = pvac.encrypt(amount, seed);
                    const zp = pvac.make_zero_proof_bound(ct_claim, amount, blinding);
                    const zp_str = pvac.encode_zero_proof(zp);
                    const ct_str = pvac.encode_cipher(ct_claim);
                    const commit_b64 = pvac.commit(ct_claim).toString('base64');
                    pvac.free_cipher(ct_claim);
                    pvac.free_zero_proof(zp);

                    const claim_data = {
                        version: 5, output_id: out.id || out.tx_hash, claim_cipher: ct_str,
                        commitment: commit_b64, claim_secret: compute_claim_secret(shared).toString('base64'),
                        zero_proof: zp_str
                    };

                    const [_, nonce] = await st();
                    const [tx_obj, msg_sign] = mk(address, 0, nonce + 1, null, "claim", JSON.stringify(claim_data), "3000");
                    tx_obj.signature = ed25519_sign(Buffer.from(msg_sign), privkey);
                    tx_obj.public_key = pubkey;

                    console.log("      submitting claim...");
                    const [ok_c, c_res] = await snd(tx_obj);
                    if (ok_c) { console.log(`      [+] claimed! tx: ${c_res}`); }
                    else { console.log(`      [!] failed: ${c_res}`); }
                }
            }
        } catch {}
    }
    if (found === 0) console.log("  no new stealth outputs found.");
    await ask("[enter] to continue...");
}

// ── History ────────────────────────────────────────────────────────────
async function hist() {
    console.log("\n--- Transaction History ---");
    const [ok, res] = await rpc_call("octra_account", [address, 20]);
    if (!ok) { console.log(`[!] error: ${res}`); await ask("[enter]"); return; }
    
    const refs = res.recent_txs || [];
    if (refs.length === 0) { console.log("  no transactions found."); await ask("[enter]"); return; }

    console.log(`${"type".padEnd(10)} ${"to/from".padEnd(20)} ${"amount".padEnd(15)} ${"hash"}`);
    console.log("-".repeat(70));

    const tx_results = await Promise.all(
        refs.map(async (ref: any) => {
            const [ok_t, tx] = await rpc_call("octra_transaction", [ref.hash], 5);
            return ok_t ? tx : null;
        })
    );

    for (const tx of tx_results) {
        if (!tx) continue;
        const type = tx.op_type || "standard";
        const peer = (tx.from === address ? tx.to_ : tx.from) || "";
        const amt = (parseInt(tx.amount || 0) / μ).toFixed(4);
        const hash = (tx.tx_hash || "").substring(0, 16);
        console.log(`${type.padEnd(10)} ${peer.substring(0, 19).padEnd(20)} ${amt.padEnd(15)} ${hash}...`);
    }
    await ask("\n[enter] to continue...");
}

// ── Export keys ─────────────────────────────────────────────────────────
async function exp() {
    console.log("\n--- Export Keys ---");
    console.log("  1. show private key");
    console.log("  2. save wallet to file");
    console.log("  3. show address & derived keys");
    console.log("  q. back");

    const cmd = (await ask("\n> ")).trim().toLowerCase();
    if (cmd === '1') {
        console.log(`\nPRIVATE KEY (KEEP SECRET!): ${privkey}`);
        console.log(`PUBLIC KEY: ${pubkey}`);
    } else if (cmd === '2') {
        const fn = `wallet_export_${Date.now()}.json`;
        const data = { addr: address, priv: privkey, rpc: rpc_endpoint.replace(/\/rpc$/, '') };
        fs.writeFileSync(fn, JSON.stringify(data, null, 2));
        console.log(`[+] saved to ${fn}`);
    } else if (cmd === '3') {
        console.log(`\nAddress     : ${address}`);
        if (pvac) console.log(`Spend Pubkey: ${pvac.serialize_pubkey().toString('base64')}`);
        const {view_sk, view_pub} = derive_view_keypair(privkey);
        console.log(`View Secret : ${view_sk.toString('base64')}`);
        console.log(`View Pubkey : ${view_pub.toString('base64')}`);
    }
    await ask("\n[enter] to continue...");
}

// ── Main ───────────────────────────────────────────────────────────────
async function main() {
    process.on('SIGINT', () => { rl.close(); process.exit(); });

    const wPath = path.join(process.cwd(), 'wallet.json');
    if (!fs.existsSync(wPath)) { console.log("[!] wallet.json not found"); process.exit(1); }
    const wData = JSON.parse(fs.readFileSync(wPath, 'utf8'));
    address = wData.addr;
    privkey = wData.priv;
    if (wData.rpc) rpc_endpoint = wData.rpc.replace(/\/$/, '') + '/rpc';

    // derive pubkey from privkey (same as Python: sk.verify_key)
    const seed = Buffer.from(privkey, 'base64').subarray(0, 32);
    const kp = nacl.sign.keyPair.fromSeed(seed);
    pubkey = Buffer.from(kp.publicKey).toString('base64');

    try { pvac = await PvacClient.init(privkey); } catch (e) { console.log(`[!] PVAC init failed: ${e}`); }
    if (pvac) await pvac_ensure_registered();

    while (true) {
        const [bal, nonce] = await st();
        console.log(`\n=== OCTRA CLI ===`);
        console.log(`address : ${address.substring(0, 20)}...`);
        console.log(`balance : ${(bal / μ).toFixed(6)} OCTRA (nonce: ${nonce})`);

        if (pvac) {
            const ebal = await get_encrypted_balance();
            if (ebal) console.log(`encrypted: ${ebal.formatted}`);
            else console.log(`encrypted: (not available)`);
        }

        console.log(`\n  1. Send`);
        console.log(`  2. Multi-send`);
        console.log(`  3. Encrypt (Deposit)`);
        console.log(`  4. Decrypt (Withdraw)`);
        console.log(`  5. Stealth Transfer`);
        console.log(`  6. Claim Stealth`);
        console.log(`  7. History`);
        console.log(`  8. Export Keys`);
        console.log(`  9. Refresh`);
        console.log(`  q. Exit`);

        const cmd = (await ask("\n> ")).trim().toLowerCase();
        if (cmd === '1') await tx();
        else if (cmd === '2') await multi();
        else if (cmd === '3') await encrypt_deposit_ui();
        else if (cmd === '4') await decrypt_withdraw_ui();
        else if (cmd === '5') await stealth_tx();
        else if (cmd === '6') await claim();
        else if (cmd === '7') await hist();
        else if (cmd === '8') await exp();
        else if (cmd === '9') { lastUpdate = 0; balanceNum = 0; }
        else if (cmd === '0' || cmd === 'q' || cmd === '') break;
    }

    rl.close();
    process.exit(0);
}

main().catch(console.error);
