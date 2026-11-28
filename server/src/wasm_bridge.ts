/**
 * Stateless, trap-recovering synchronous binary bridge to `mp_wasm.wasm`.
 *
 * Zero JSON, zero `serde_wasm_bindgen`, zero persistent mutable state across calls.
 * On any `WebAssembly.RuntimeError` (trap), discards the poisoned instance and
 * re-instantiates cleanly from the compiled `WebAssembly.Module`.
 */

import mpWasmModule from "./wasm/mp_wasm.wasm";

interface MpWasmExports {
  memory: WebAssembly.Memory;
  mp_alloc(len: number): number;
  mp_dealloc(ptr: number, len: number): void;
  mp_result_ptr(): number;
  mp_result_len(): number;
  mp_validate_pubkey(ptr: number, len: number): number;
  mp_verify_ed25519_strict(ptr: number, len: number): number;
  mp_verify_cwt(ptr: number, len: number): number;
  mp_verify_rfc9421(ptr: number, len: number): number;
  mp_validate_handle(ptr: number, len: number): number;
  mp_validate_endpoint(ptr: number, len: number): number;
  mp_validate_mp1_frame(ptr: number, len: number): number;
  mp_validate_mp1_client_frame(ptr: number, len: number): number;
  mp_verify_iroh_relay_auth(ptr: number, len: number): number;
  mp_compute_safety_number(ptr: number, len: number): number;
  mp_validate_corporate_relay_url(ptr: number, len: number): number;
  mp_verify_enc_subkey_cert(ptr: number, len: number): number;
  mp_mls_verify_device_binding(ptr: number, len: number): number;
  mp_mls_verify_device_list(ptr: number, len: number): number;
  mp_mls_verify_root_rotation(ptr: number, len: number): number;
  mp_mls_ds_init_public_group(ptr: number, len: number): number;
  mp_mls_ds_validate_key_package(ptr: number, len: number): number;
  mp_mls_ds_sign_external_remove(ptr: number, len: number): number;
  mp_mls_ds_verify_commit(ptr: number, len: number): number;
  mp_mls_ds_verify_commit_ack(ptr: number, len: number): number;
  mp_mls_ds_inspect_app_aad(ptr: number, len: number): number;
}

const enc = new TextEncoder();
const dec = new TextDecoder();

let cachedExports: MpWasmExports | null = null;

function getExports(): MpWasmExports {
  if (cachedExports !== null) return cachedExports;
  let mem: WebAssembly.Memory | null = null;
  const imports: Record<string, Record<string, WebAssembly.ImportValue>> = {};
  for (const desc of WebAssembly.Module.imports(mpWasmModule)) {
    const mod = (imports[desc.module] ??= {});
    if (desc.module === "mp_host" && desc.name === "random_fill") {
      mod[desc.name] = (ptr: number, len: number): void => {
        if (mem === null) {
          throw new Error("wasm memory not initialized");
        }
        const start = ptr >>> 0;
        const total = len >>> 0;
        const view = new Uint8Array(mem.buffer, start, total);
        for (let off = 0; off < total; off += 65536) {
          crypto.getRandomValues(view.subarray(off, Math.min(off + 65536, total)));
        }
      };
    } else if (desc.module === "__wbindgen_placeholder__") {
      if (desc.name.startsWith("__wbg_now_")) {
        mod[desc.name] = (): number => Date.now();
      } else if (desc.name.startsWith("__wbg___wbindgen_throw_")) {
        mod[desc.name] = (ptr: number, len: number): never => {
          const msg =
            mem !== null
              ? dec.decode(new Uint8Array(mem.buffer, ptr >>> 0, len >>> 0))
              : "wasm-bindgen throw";
          throw new Error(msg);
        };
      } else {
        // Unreachable wasm-bindgen describe/JSPI stubs referenced only by unused metadata exports.
        mod[desc.name] = (): number => 0;
      }
    } else if (desc.module === "__wbindgen_externref_xform__") {
      // Unreachable wasm-bindgen externref stubs referenced only by unused metadata exports.
      mod[desc.name] = (): number => 0;
    } else {
      throw new Error(`unexpected wasm import: ${desc.module}.${desc.name}`);
    }
  }
  const inst = new WebAssembly.Instance(mpWasmModule, imports);
  const exports = inst.exports as unknown as MpWasmExports;
  mem = exports.memory;
  cachedExports = exports;
  return cachedExports;
}

export function resetWasmInstance(): void {
  cachedExports = null;
}

function callWithInput(
  fn: (exp: MpWasmExports, ptr: number, len: number) => number,
  input: Uint8Array,
): { code: number; result: Uint8Array } {
  const exp = getExports();
  let ptr = 0;
  let primaryErr: unknown = null;
  let hadPrimaryErr = false;
  try {
    if (input.byteLength > 0) {
      ptr = exp.mp_alloc(input.byteLength) >>> 0;
      if (ptr === 0) throw new Error("wasm alloc failed");
      new Uint8Array(exp.memory.buffer, ptr, input.byteLength).set(input);
    }
    const code = fn(exp, ptr, input.byteLength) >>> 0;
    let result = new Uint8Array(0);
    if (code === 0) {
      const rlen = exp.mp_result_len() >>> 0;
      if (rlen > 0) {
        const rptr = exp.mp_result_ptr() >>> 0;
        result = new Uint8Array(exp.memory.buffer, rptr, rlen).slice();
      }
    }
    return { code, result };
  } catch (err) {
    hadPrimaryErr = true;
    primaryErr = err;
    if (err instanceof WebAssembly.RuntimeError || err instanceof RangeError) {
      // Discard poisoned linear memory so next call starts fresh.
      resetWasmInstance();
    }
    throw err;
  } finally {
    if (ptr !== 0 && cachedExports === exp) {
      try {
        exp.mp_dealloc(ptr, input.byteLength);
      } catch (cleanupErr) {
        resetWasmInstance();
        if (!hadPrimaryErr) {
          throw cleanupErr;
        }
        void primaryErr;
      }
    }
  }
}

class BinWriter {
  private parts: Uint8Array[] = [];
  private total = 0;

  pushBytes(b: Uint8Array): void {
    this.parts.push(b);
    this.total += b.byteLength;
  }

  pushU8(v: number): void {
    this.pushBytes(new Uint8Array([v & 0xff]));
  }

  pushU16(v: number): void {
    const b = new Uint8Array(2);
    new DataView(b.buffer).setUint16(0, v, true);
    this.pushBytes(b);
  }

  pushU32(v: number): void {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, v >>> 0, true);
    this.pushBytes(b);
  }

  pushI64(v: number): void {
    const b = new Uint8Array(8);
    new DataView(b.buffer).setBigInt64(0, BigInt(Math.trunc(v)), true);
    this.pushBytes(b);
  }

  pushU64(v: number | bigint): void {
    const bi = typeof v === "bigint" ? v : BigInt(Math.trunc(v));
    if (bi < 0n || bi > 0xffff_ffff_ffff_ffffn) {
      throw new RangeError(`BinWriter u64 out of range: ${bi.toString()}`);
    }
    const b = new Uint8Array(8);
    new DataView(b.buffer).setBigUint64(0, bi, true);
    this.pushBytes(b);
  }

  pushU16Bytes(b: Uint8Array): void {
    if (b.byteLength > 0xffff) {
      throw new RangeError(`BinWriter u16 length overflow: ${b.byteLength}`);
    }
    this.pushU16(b.byteLength);
    this.pushBytes(b);
  }

  pushU16Str(s: string): void {
    this.pushU16Bytes(enc.encode(s));
  }

  pushU32Bytes(b: Uint8Array): void {
    this.pushU32(b.byteLength);
    this.pushBytes(b);
  }

  finish(): Uint8Array {
    const out = new Uint8Array(this.total);
    let offset = 0;
    for (const p of this.parts) {
      out.set(p, offset);
      offset += p.byteLength;
    }
    return out;
  }
}

export function wasmValidatePubkeyStrict(pk: Uint8Array): boolean {
  if (pk.byteLength !== 32) return false;
  return callWithInput((e, p, l) => e.mp_validate_pubkey(p, l), pk).code === 0;
}

export function wasmVerifyEd25519Strict(
  pk: Uint8Array,
  sig: Uint8Array,
  msg: Uint8Array,
): boolean {
  if (pk.byteLength !== 32 || sig.byteLength !== 64) return false;
  const w = new BinWriter();
  w.pushBytes(pk);
  w.pushBytes(sig);
  w.pushBytes(msg);
  return callWithInput((e, p, l) => e.mp_verify_ed25519_strict(p, l), w.finish()).code === 0;
}

export function wasmVerifyIrohRelayAuth(
  challenge: Uint8Array,
  pk: Uint8Array,
  sig: Uint8Array,
): boolean {
  if (challenge.byteLength !== 16 || pk.byteLength !== 32 || sig.byteLength !== 64) return false;
  const w = new BinWriter();
  w.pushBytes(challenge);
  w.pushBytes(pk);
  w.pushBytes(sig);
  return callWithInput((e, p, l) => e.mp_verify_iroh_relay_auth(p, l), w.finish()).code === 0;
}

export function wasmVerifyDeviceCwt(
  rootPubkey: Uint8Array,
  expectedDevicePubkey: Uint8Array | null,
  nowSec: number,
  cwtBytes: Uint8Array,
): { ok: true; expSec: number; iatSec: number; devicePubkey: Uint8Array } | { ok: false } {
  if (rootPubkey.byteLength !== 32 || cwtBytes.byteLength === 0 || cwtBytes.byteLength > 256) {
    return { ok: false };
  }
  const w = new BinWriter();
  w.pushBytes(rootPubkey);
  w.pushU8(expectedDevicePubkey ? 1 : 0);
  w.pushBytes(expectedDevicePubkey ?? new Uint8Array(32));
  w.pushI64(nowSec);
  w.pushU16Bytes(cwtBytes);
  const { code, result } = callWithInput((e, p, l) => e.mp_verify_cwt(p, l), w.finish());
  if (code !== 0 || result.byteLength !== 48) return { ok: false };
  const dv = new DataView(result.buffer, result.byteOffset, result.byteLength);
  const expBig = dv.getBigInt64(0, true);
  const iatBig = dv.getBigInt64(8, true);
  const maxSafe = BigInt(Number.MAX_SAFE_INTEGER);
  if (expBig < 0n || expBig > maxSafe || iatBig < 0n || iatBig > maxSafe) {
    return { ok: false };
  }
  return {
    ok: true,
    expSec: Number(expBig),
    iatSec: Number(iatBig),
    devicePubkey: result.slice(16, 48),
  };
}

export interface WasmRfc9421Input {
  pubkey: Uint8Array;
  nowSec: number;
  method: string;
  expectedAuthority: string;
  authority: string;
  path: string;
  query: string;
  contentType: string | null;
  contentDigest: string | null;
  hasContentEncoding: boolean;
  signatureInput: string;
  signatureHeader: string;
  body: Uint8Array;
}

export function wasmVerifyRfc9421(
  input: WasmRfc9421Input,
): { ok: true; retainUntilMs: number; nonce: string; keyid: string } | { ok: false; code: "clock_skew" | "expired" | "invalid" } {
  if (input.pubkey.byteLength !== 32) return { ok: false, code: "invalid" };
  const w = new BinWriter();
  w.pushBytes(input.pubkey);
  w.pushI64(input.nowSec);
  w.pushU16Str(input.method);
  w.pushU16Str(input.expectedAuthority);
  w.pushU16Str(input.authority);
  w.pushU16Str(input.path);
  w.pushU16Str(input.query);
  w.pushU8(input.contentType !== null ? 1 : 0);
  w.pushU16Str(input.contentType ?? "");
  w.pushU8(input.contentDigest !== null ? 1 : 0);
  w.pushU16Str(input.contentDigest ?? "");
  w.pushU8(input.hasContentEncoding ? 1 : 0);
  w.pushU16Str(input.signatureInput);
  w.pushU16Str(input.signatureHeader);
  w.pushU32Bytes(input.body);

  const { code, result } = callWithInput((e, p, l) => e.mp_verify_rfc9421(p, l), w.finish());
  if (code === 10) return { ok: false, code: "clock_skew" };
  if (code === 11) return { ok: false, code: "expired" };
  if (code !== 0 || result.byteLength < 12) return { ok: false, code: "invalid" };

  const dv = new DataView(result.buffer, result.byteOffset, result.byteLength);
  const retainBig = dv.getBigInt64(0, true);
  if (retainBig < 0n || retainBig > BigInt(Number.MAX_SAFE_INTEGER)) {
    return { ok: false, code: "invalid" };
  }
  const retainUntilMs = Number(retainBig);
  const nonceLen = dv.getUint16(8, true);
  const klenOff = 10 + nonceLen;
  if (klenOff + 2 > result.byteLength) return { ok: false, code: "invalid" };
  const nonce = dec.decode(result.subarray(10, klenOff));
  const keyidLen = dv.getUint16(klenOff, true);
  if (klenOff + 2 + keyidLen !== result.byteLength) return { ok: false, code: "invalid" };
  const keyid = dec.decode(result.subarray(klenOff + 2, klenOff + 2 + keyidLen));
  return { ok: true, retainUntilMs, nonce, keyid };
}

export function wasmValidateHandle(
  raw: string,
): { ok: true; normalized: string } | { ok: false; reserved: boolean } {
  const bytes = enc.encode(raw);
  const { code, result } = callWithInput((e, p, l) => e.mp_validate_handle(p, l), bytes);
  if (code === 0) return { ok: true, normalized: dec.decode(result) };
  return { ok: false, reserved: code === 3 };
}

export function wasmValidateEndpoint(
  relayPolicy: number,
  pinnedRelayUrl: string,
  epBytes: Uint8Array,
): boolean {
  const w = new BinWriter();
  w.pushU8(relayPolicy);
  w.pushU16Str(pinnedRelayUrl);
  w.pushU16Bytes(epBytes);
  return callWithInput((e, p, l) => e.mp_validate_endpoint(p, l), w.finish()).code === 0;
}

export function wasmValidateMp1Frame(
  bytes: Uint8Array,
): { ok: true; opcode: number; seq: number } | { ok: false } {
  if (bytes.byteLength < 16 || bytes.byteLength > 8192) return { ok: false };
  const { code, result } = callWithInput((e, p, l) => e.mp_validate_mp1_frame(p, l), bytes);
  if (code !== 0 || result.byteLength !== 6) return { ok: false };
  const dv = new DataView(result.buffer, result.byteOffset, result.byteLength);
  return {
    ok: true,
    opcode: dv.getUint16(0, true),
    seq: dv.getUint32(2, true),
  };
}

/** Validates an inbound client-originated MP1 frame with socket role (1=Account, 2=Party). */
export function wasmValidateMp1ClientFrame(
  socketRole: 1 | 2,
  bytes: Uint8Array,
): { ok: true; opcode: number; seq: number } | { ok: false; forbiddenOpcode: boolean } {
  if (bytes.byteLength < 16 || bytes.byteLength > 8192) {
    return { ok: false, forbiddenOpcode: false };
  }
  const buf = new Uint8Array(1 + bytes.byteLength);
  buf[0] = socketRole;
  buf.set(bytes, 1);
  const { code, result } = callWithInput((e, p, l) => e.mp_validate_mp1_client_frame(p, l), buf);
  if (code === 3) return { ok: false, forbiddenOpcode: true };
  if (code !== 0 || result.byteLength !== 6) {
    return { ok: false, forbiddenOpcode: false };
  }
  const dv = new DataView(result.buffer, result.byteOffset, result.byteLength);
  return {
    ok: true,
    opcode: dv.getUint16(0, true),
    seq: dv.getUint32(2, true),
  };
}

export function wasmComputeSafetyNumber(accountId: number, rootPubkey: Uint8Array): string | null {
  if (
    !Number.isSafeInteger(accountId) ||
    accountId < 1 ||
    accountId > Number.MAX_SAFE_INTEGER ||
    rootPubkey.byteLength !== 32
  ) {
    return null;
  }
  const buf = new Uint8Array(40);
  new DataView(buf.buffer).setBigUint64(0, BigInt(accountId), true);
  buf.set(rootPubkey, 8);
  const { code, result } = callWithInput((e, p, l) => e.mp_compute_safety_number(p, l), buf);
  if (code !== 0 || result.byteLength !== 39) return null;
  return dec.decode(result);
}

export function wasmValidateCorporateRelayUrl(url: string): boolean {
  if (!url || url.length > 100) return false;
  const bytes = enc.encode(url);
  return callWithInput((e, p, l) => e.mp_validate_corporate_relay_url(p, l), bytes).code === 0;
}

export function wasmVerifyEncSubkeyCert(params: {
  expectedAccountId: number;
  expectedDeviceId: number;
  expectedRootPubkey: Uint8Array;
  expectedDevicePubkey: Uint8Array;
  nowSec: number;
  cert: Uint8Array;
}): { ok: true; iatSec: number; expSec: number; encPk: Uint8Array } | { ok: false; weakKey: boolean } {
  if (
    params.expectedRootPubkey.byteLength !== 32 ||
    params.expectedDevicePubkey.byteLength !== 32 ||
    params.cert.byteLength !== 161
  ) {
    return { ok: false, weakKey: false };
  }
  const w = new BinWriter();
  w.pushI64(params.expectedAccountId);
  w.pushI64(params.expectedDeviceId);
  w.pushBytes(params.expectedRootPubkey);
  w.pushBytes(params.expectedDevicePubkey);
  w.pushI64(params.nowSec);
  w.pushBytes(params.cert);
  const { code, result } = callWithInput((e, p, l) => e.mp_verify_enc_subkey_cert(p, l), w.finish());
  if (code !== 0 || result.byteLength !== 48) {
    return { ok: false, weakKey: code === 3 };
  }
  const dv = new DataView(result.buffer, result.byteOffset, result.byteLength);
  return {
    ok: true,
    iatSec: Number(dv.getBigInt64(0, true)),
    expSec: Number(dv.getBigInt64(8, true)),
    encPk: result.slice(16, 48),
  };
}

// ============================================================================
// Stateless `mp-mls` Delivery Service (`PartyDO`) & Identity Bridge (§2A)
// ============================================================================

export type MlsWasmErrorCode =
  | "bad_input"
  | "invalid_codec"
  | "weak_key"
  | "invalid_sig"
  | "not_valid_now"
  | "policy_rejected"
  | "state_error"
  | "openmls_error";

function mapMlsWasmError(code: number): MlsWasmErrorCode {
  switch (code) {
    case 1:
      return "bad_input";
    case 2:
      return "invalid_codec";
    case 3:
      return "weak_key";
    case 4:
      return "invalid_sig";
    case 5:
      return "not_valid_now";
    case 6:
      return "policy_rejected";
    case 7:
      return "state_error";
    default:
      return "openmls_error";
  }
}

const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);

function isNonNegativeSafeInt(v: number): boolean {
  return Number.isSafeInteger(v) && v >= 0 && v <= Number.MAX_SAFE_INTEGER;
}

class BinReader {
  private readonly dv: DataView;
  private pos = 0;

  constructor(private readonly buf: Uint8Array) {
    this.dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  }

  get remaining(): number {
    return this.buf.byteLength - this.pos;
  }

  u8(): number | null {
    if (this.pos + 1 > this.buf.byteLength) return null;
    const v = this.dv.getUint8(this.pos);
    this.pos += 1;
    return v;
  }

  bool(): boolean | null {
    const v = this.u8();
    if (v === 0) return false;
    if (v === 1) return true;
    return null;
  }

  u16(): number | null {
    if (this.pos + 2 > this.buf.byteLength) return null;
    const v = this.dv.getUint16(this.pos, true);
    this.pos += 2;
    return v;
  }

  u32(): number | null {
    if (this.pos + 4 > this.buf.byteLength) return null;
    const v = this.dv.getUint32(this.pos, true);
    this.pos += 4;
    return v;
  }

  u64Safe(): number | null {
    if (this.pos + 8 > this.buf.byteLength) return null;
    const v = this.dv.getBigUint64(this.pos, true);
    this.pos += 8;
    if (v > MAX_SAFE_BIGINT) return null;
    return Number(v);
  }

  fixed(n: number): Uint8Array | null {
    if (this.pos + n > this.buf.byteLength) return null;
    const out = this.buf.slice(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }

  bytesU32(): Uint8Array | null {
    const n = this.u32();
    if (n === null) return null;
    return this.fixed(n);
  }
}

export interface VerifiedMlsDeviceBinding {
  version: number;
  accountId: number;
  rootGen: number;
  deviceId: number;
  deviceGen: number;
  clientClass: number;
  agentCapable: boolean;
  custodyMode: number;
  iatSec: number;
  expSec: number;
  rootPubkey: Uint8Array;
  mlsSigPubkey: Uint8Array;
}

export interface VerifiedMlsDeviceListEntry {
  deviceId: number;
  deviceGen: number;
  mlsSigPubkey: Uint8Array;
}

export interface VerifiedMlsDeviceList {
  version: number;
  accountId: number;
  rootGen: number;
  listVersion: number;
  iatSec: number;
  expSec: number;
  listHash: Uint8Array;
  entries: VerifiedMlsDeviceListEntry[];
}

export interface VerifiedMlsRootRotation {
  version: number;
  accountId: number;
  oldRootGen: number;
  newRootGen: number;
  oldCustodyMode: number;
  newCustodyMode: number;
  oldRootPubkey: Uint8Array;
  newRootPubkey: Uint8Array;
  rotatedAtSec: number;
}

export interface MlsDsMember {
  leafIndex: number;
  accountId: number;
  deviceId: number;
  deviceGen: number;
  clientClass: number;
  agentCapable: boolean;
  custodyMode: number;
  mlsSigPubkey: Uint8Array;
}

function readDsMembers(r: BinReader): MlsDsMember[] | null {
  const count = r.u16();
  if (count === null) return null;
  const members: MlsDsMember[] = [];
  for (let i = 0; i < count; i++) {
    const leafIndex = r.u32();
    const accountId = r.u64Safe();
    const deviceId = r.u64Safe();
    const deviceGen = r.u32();
    const clientClass = r.u8();
    const agentCapable = r.bool();
    const custodyMode = r.u8();
    const mlsSigPubkey = r.fixed(32);
    if (
      leafIndex === null ||
      accountId === null ||
      deviceId === null ||
      deviceGen === null ||
      clientClass === null ||
      agentCapable === null ||
      custodyMode === null ||
      mlsSigPubkey === null
    ) {
      return null;
    }
    members.push({
      leafIndex,
      accountId,
      deviceId,
      deviceGen,
      clientClass,
      agentCapable,
      custodyMode,
      mlsSigPubkey,
    });
  }
  return members;
}

export function wasmMlsVerifyDeviceBinding(params: {
  bindingBytes: Uint8Array;
  nowSec?: number;
}): { ok: true; binding: VerifiedMlsDeviceBinding } | { ok: false; code: MlsWasmErrorCode } {
  const checkTime = params.nowSec !== undefined;
  if (checkTime && !isNonNegativeSafeInt(params.nowSec!)) {
    return { ok: false, code: "bad_input" };
  }
  const w = new BinWriter();
  w.pushU8(checkTime ? 1 : 0);
  w.pushU64(checkTime ? params.nowSec! : 0);
  w.pushU32Bytes(params.bindingBytes);
  const { code, result } = callWithInput(
    (e, p, l) => e.mp_mls_verify_device_binding(p, l),
    w.finish(),
  );
  if (code !== 0) return { ok: false, code: mapMlsWasmError(code) };
  const r = new BinReader(result);
  const version = r.u8();
  const accountId = r.u64Safe();
  const rootGen = r.u32();
  const deviceId = r.u64Safe();
  const deviceGen = r.u32();
  const clientClass = r.u8();
  const agentCapable = r.bool();
  const custodyMode = r.u8();
  const iatSec = r.u64Safe();
  const expSec = r.u64Safe();
  const rootPubkey = r.fixed(32);
  const mlsSigPubkey = r.fixed(32);
  if (
    version === null ||
    accountId === null ||
    rootGen === null ||
    deviceId === null ||
    deviceGen === null ||
    clientClass === null ||
    agentCapable === null ||
    custodyMode === null ||
    iatSec === null ||
    expSec === null ||
    rootPubkey === null ||
    mlsSigPubkey === null ||
    r.remaining !== 0
  ) {
    return { ok: false, code: "invalid_codec" };
  }
  return {
    ok: true,
    binding: {
      version,
      accountId,
      rootGen,
      deviceId,
      deviceGen,
      clientClass,
      agentCapable,
      custodyMode,
      iatSec,
      expSec,
      rootPubkey,
      mlsSigPubkey,
    },
  };
}

export function wasmMlsVerifyDeviceList(params: {
  expectedRootPubkey: Uint8Array;
  listBytes: Uint8Array;
  nowSec?: number;
}): { ok: true; list: VerifiedMlsDeviceList } | { ok: false; code: MlsWasmErrorCode } {
  if (params.expectedRootPubkey.byteLength !== 32) {
    return { ok: false, code: "bad_input" };
  }
  const checkTime = params.nowSec !== undefined;
  if (checkTime && !isNonNegativeSafeInt(params.nowSec!)) {
    return { ok: false, code: "bad_input" };
  }
  const w = new BinWriter();
  w.pushBytes(params.expectedRootPubkey);
  w.pushU8(checkTime ? 1 : 0);
  w.pushU64(checkTime ? params.nowSec! : 0);
  w.pushU32Bytes(params.listBytes);
  const { code, result } = callWithInput(
    (e, p, l) => e.mp_mls_verify_device_list(p, l),
    w.finish(),
  );
  if (code !== 0) return { ok: false, code: mapMlsWasmError(code) };
  const r = new BinReader(result);
  const version = r.u8();
  const accountId = r.u64Safe();
  const rootGen = r.u32();
  const listVersion = r.u64Safe();
  const iatSec = r.u64Safe();
  const expSec = r.u64Safe();
  const listHash = r.fixed(32);
  const count = r.u16();
  if (
    version === null ||
    accountId === null ||
    rootGen === null ||
    listVersion === null ||
    iatSec === null ||
    expSec === null ||
    listHash === null ||
    count === null
  ) {
    return { ok: false, code: "invalid_codec" };
  }
  const entries: VerifiedMlsDeviceListEntry[] = [];
  for (let i = 0; i < count; i++) {
    const deviceId = r.u64Safe();
    const deviceGen = r.u32();
    const mlsSigPubkey = r.fixed(32);
    if (deviceId === null || deviceGen === null || mlsSigPubkey === null) {
      return { ok: false, code: "invalid_codec" };
    }
    entries.push({ deviceId, deviceGen, mlsSigPubkey });
  }
  if (r.remaining !== 0) return { ok: false, code: "invalid_codec" };
  return {
    ok: true,
    list: {
      version,
      accountId,
      rootGen,
      listVersion,
      iatSec,
      expSec,
      listHash,
      entries,
    },
  };
}

export function wasmMlsVerifyRootRotation(
  stmtBytes: Uint8Array,
): { ok: true; rotation: VerifiedMlsRootRotation } | { ok: false; code: MlsWasmErrorCode } {
  const w = new BinWriter();
  w.pushU32Bytes(stmtBytes);
  const { code, result } = callWithInput(
    (e, p, l) => e.mp_mls_verify_root_rotation(p, l),
    w.finish(),
  );
  if (code !== 0) return { ok: false, code: mapMlsWasmError(code) };
  const r = new BinReader(result);
  const version = r.u8();
  const accountId = r.u64Safe();
  const oldRootGen = r.u32();
  const newRootGen = r.u32();
  const oldCustodyMode = r.u8();
  const newCustodyMode = r.u8();
  const oldRootPubkey = r.fixed(32);
  const newRootPubkey = r.fixed(32);
  const rotatedAtSec = r.u64Safe();
  if (
    version === null ||
    accountId === null ||
    oldRootGen === null ||
    newRootGen === null ||
    oldCustodyMode === null ||
    newCustodyMode === null ||
    oldRootPubkey === null ||
    newRootPubkey === null ||
    rotatedAtSec === null ||
    r.remaining !== 0
  ) {
    return { ok: false, code: "invalid_codec" };
  }
  return {
    ok: true,
    rotation: {
      version,
      accountId,
      oldRootGen,
      newRootGen,
      oldCustodyMode,
      newCustodyMode,
      oldRootPubkey,
      newRootPubkey,
      rotatedAtSec,
    },
  };
}

export function wasmMlsDsInitPublicGroup(params: {
  partyId: number;
  expectedGroupId: Uint8Array;
  /** Deprecated & ignored in Spec v3.1 Snapshot v2 (ds_privkey is never stored in publicGroupBlob). */
  dsPrivkey?: Uint8Array;
  dsPubkey: Uint8Array;
  groupInfoBytes: Uint8Array;
}):
  | {
      ok: true;
      epoch: number;
      confirmedTranscriptHash: Uint8Array;
      interimTranscriptHash: Uint8Array;
      members: MlsDsMember[];
      publicGroupBlob: Uint8Array;
    }
  | { ok: false; code: MlsWasmErrorCode } {
  if (
    !isNonNegativeSafeInt(params.partyId) ||
    params.partyId < 1 ||
    params.expectedGroupId.byteLength !== 24 ||
    params.dsPubkey.byteLength !== 32
  ) {
    return { ok: false, code: "bad_input" };
  }
  const w = new BinWriter();
  w.pushU64(params.partyId);
  w.pushBytes(params.expectedGroupId);
  w.pushBytes(params.dsPubkey);
  w.pushU32Bytes(params.groupInfoBytes);
  const { code, result } = callWithInput(
    (e, p, l) => e.mp_mls_ds_init_public_group(p, l),
    w.finish(),
  );
  if (code !== 0) return { ok: false, code: mapMlsWasmError(code) };
  const r = new BinReader(result);
  const epoch = r.u64Safe();
  const confirmedTranscriptHash = r.bytesU32();
  const interimTranscriptHash = r.fixed(32);
  const members = readDsMembers(r);
  const publicGroupBlob = r.bytesU32();
  if (
    epoch === null ||
    confirmedTranscriptHash === null ||
    interimTranscriptHash === null ||
    members === null ||
    publicGroupBlob === null ||
    r.remaining !== 0
  ) {
    return { ok: false, code: "invalid_codec" };
  }
  return {
    ok: true,
    epoch,
    confirmedTranscriptHash,
    interimTranscriptHash,
    members,
    publicGroupBlob,
  };
}

export function wasmMlsDsValidateKeyPackage(params: {
  publicGroupBlob: Uint8Array;
  keyPackageBytes: Uint8Array;
  nowSec: number;
}):
  | {
      ok: true;
      kpRef: Uint8Array;
      accountId: number;
      rootGen: number;
      deviceId: number;
      deviceGen: number;
      clientClass: number;
      agentCapable: boolean;
      custodyMode: number;
      iatSec: number;
      expSec: number;
      listVersion: number;
      rootPubkey: Uint8Array;
      mlsSigPubkey: Uint8Array;
      listHash: Uint8Array;
    }
  | { ok: false; code: MlsWasmErrorCode } {
  if (!isNonNegativeSafeInt(params.nowSec)) {
    return { ok: false, code: "bad_input" };
  }
  const w = new BinWriter();
  w.pushU64(params.nowSec);
  w.pushU32Bytes(params.publicGroupBlob);
  w.pushU32Bytes(params.keyPackageBytes);
  const { code, result } = callWithInput(
    (e, p, l) => e.mp_mls_ds_validate_key_package(p, l),
    w.finish(),
  );
  if (code !== 0) return { ok: false, code: mapMlsWasmError(code) };
  const r = new BinReader(result);
  const kpRef = r.fixed(32);
  const accountId = r.u64Safe();
  const rootGen = r.u32();
  const deviceId = r.u64Safe();
  const deviceGen = r.u32();
  const clientClass = r.u8();
  const agentCapable = r.bool();
  const custodyMode = r.u8();
  const iatSec = r.u64Safe();
  const expSec = r.u64Safe();
  const listVersion = r.u64Safe();
  const rootPubkey = r.fixed(32);
  const mlsSigPubkey = r.fixed(32);
  const listHash = r.fixed(32);
  if (
    kpRef === null ||
    accountId === null ||
    rootGen === null ||
    deviceId === null ||
    deviceGen === null ||
    clientClass === null ||
    agentCapable === null ||
    custodyMode === null ||
    iatSec === null ||
    expSec === null ||
    listVersion === null ||
    rootPubkey === null ||
    mlsSigPubkey === null ||
    listHash === null ||
    r.remaining !== 0
  ) {
    return { ok: false, code: "invalid_codec" };
  }
  return {
    ok: true,
    kpRef,
    accountId,
    rootGen,
    deviceId,
    deviceGen,
    clientClass,
    agentCapable,
    custodyMode,
    iatSec,
    expSec,
    listVersion,
    rootPubkey,
    mlsSigPubkey,
    listHash,
  };
}

export function wasmMlsDsSignExternalRemove(params: {
  publicGroupBlob: Uint8Array;
  targetLeafIndex: number;
  /** Required 32-byte Ed25519 DS private key (Spec v3.1 Snapshot v2 no longer embeds ds_privkey). Fails closed with bad_input if absent. */
  dsPrivkey?: Uint8Array;
}):
  | {
      ok: true;
      epoch: number;
      proposalRef: Uint8Array;
      proposalBlob: Uint8Array;
      updatedPublicGroupBlob: Uint8Array;
    }
  | { ok: false; code: MlsWasmErrorCode } {
  if (
    !Number.isInteger(params.targetLeafIndex) ||
    params.targetLeafIndex < 0 ||
    params.targetLeafIndex > 0xffff_ffff ||
    !params.dsPrivkey ||
    params.dsPrivkey.byteLength !== 32
  ) {
    return { ok: false, code: "bad_input" };
  }
  const w = new BinWriter();
  w.pushU32Bytes(params.publicGroupBlob);
  w.pushU32(params.targetLeafIndex);
  w.pushBytes(params.dsPrivkey);
  const { code, result } = callWithInput(
    (e, p, l) => e.mp_mls_ds_sign_external_remove(p, l),
    w.finish(),
  );
  if (code !== 0) return { ok: false, code: mapMlsWasmError(code) };
  const r = new BinReader(result);
  const epoch = r.u64Safe();
  const proposalRef = r.bytesU32();
  const proposalBlob = r.bytesU32();
  const updatedPublicGroupBlob = r.bytesU32();
  if (
    epoch === null ||
    proposalRef === null ||
    proposalBlob === null ||
    updatedPublicGroupBlob === null ||
    r.remaining !== 0
  ) {
    return { ok: false, code: "invalid_codec" };
  }
  return {
    ok: true,
    epoch,
    proposalRef,
    proposalBlob,
    updatedPublicGroupBlob,
  };
}

export function wasmMlsDsVerifyCommit(params: {
  publicGroupBlob: Uint8Array;
  committerDeviceId: number;
  commitBytes: Uint8Array;
  /** Wall-clock Unix seconds for Add/Update/path admission checks; defaults to `Math.floor(Date.now() / 1000)`. */
  nowSec?: number;
}):
  | {
      ok: true;
      parentEpoch: number;
      newEpoch: number;
      commitSha256: Uint8Array;
      confirmedTranscriptHash: Uint8Array;
      interimTranscriptHash: Uint8Array;
      mlsRekeyRequired: boolean;
      members: MlsDsMember[];
      nextPublicGroupBlob: Uint8Array;
    }
  | { ok: false; code: MlsWasmErrorCode } {
  const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);
  if (
    !isNonNegativeSafeInt(params.committerDeviceId) ||
    params.committerDeviceId < 1 ||
    !isNonNegativeSafeInt(nowSec)
  ) {
    return { ok: false, code: "bad_input" };
  }
  const w = new BinWriter();
  w.pushU32Bytes(params.publicGroupBlob);
  w.pushU64(params.committerDeviceId);
  w.pushU64(nowSec);
  w.pushU32Bytes(params.commitBytes);
  const { code, result } = callWithInput(
    (e, p, l) => e.mp_mls_ds_verify_commit(p, l),
    w.finish(),
  );
  if (code !== 0) return { ok: false, code: mapMlsWasmError(code) };
  const r = new BinReader(result);
  const parentEpoch = r.u64Safe();
  const newEpoch = r.u64Safe();
  const commitSha256 = r.fixed(32);
  const confirmedTranscriptHash = r.bytesU32();
  const interimTranscriptHash = r.fixed(32);
  const mlsRekeyRequired = r.bool();
  const members = readDsMembers(r);
  const nextPublicGroupBlob = r.bytesU32();
  if (
    parentEpoch === null ||
    newEpoch === null ||
    commitSha256 === null ||
    confirmedTranscriptHash === null ||
    interimTranscriptHash === null ||
    mlsRekeyRequired === null ||
    members === null ||
    nextPublicGroupBlob === null ||
    r.remaining !== 0
  ) {
    return { ok: false, code: "invalid_codec" };
  }
  return {
    ok: true,
    parentEpoch,
    newEpoch,
    commitSha256,
    confirmedTranscriptHash,
    interimTranscriptHash,
    mlsRekeyRequired,
    members,
    nextPublicGroupBlob,
  };
}

export function wasmMlsDsVerifyCommitAck(params: {
  publicGroupBlob: Uint8Array;
  expectedGroupId: Uint8Array;
  expectedParentEpoch: number;
  expectedTargetEpoch: number;
  expectedCommitSha256: Uint8Array;
  accountId: number;
  deviceId: number;
  status: 1 | 2;
  epochAuthHash: Uint8Array | null;
  ackSig: Uint8Array;
}):
  | {
      ok: true;
      leafIndex: number;
      status: 1 | 2;
      mlsSigPubkey: Uint8Array;
    }
  | { ok: false; code: MlsWasmErrorCode } {
  if (
    params.expectedGroupId.byteLength !== 24 ||
    !isNonNegativeSafeInt(params.expectedParentEpoch) ||
    !isNonNegativeSafeInt(params.expectedTargetEpoch) ||
    params.expectedCommitSha256.byteLength !== 32 ||
    !isNonNegativeSafeInt(params.accountId) ||
    params.accountId < 1 ||
    !isNonNegativeSafeInt(params.deviceId) ||
    params.deviceId < 1 ||
    (params.epochAuthHash !== null && params.epochAuthHash.byteLength !== 32) ||
    params.ackSig.byteLength !== 64
  ) {
    return { ok: false, code: "bad_input" };
  }
  const w = new BinWriter();
  w.pushU32Bytes(params.publicGroupBlob);
  w.pushBytes(params.expectedGroupId);
  w.pushU64(params.expectedParentEpoch);
  w.pushU64(params.expectedTargetEpoch);
  w.pushBytes(params.expectedCommitSha256);
  w.pushU64(params.accountId);
  w.pushU64(params.deviceId);
  w.pushU8(params.status);
  w.pushU8(params.epochAuthHash !== null ? 1 : 0);
  w.pushBytes(params.epochAuthHash ?? new Uint8Array(32));
  w.pushBytes(params.ackSig);
  const { code, result } = callWithInput(
    (e, p, l) => e.mp_mls_ds_verify_commit_ack(p, l),
    w.finish(),
  );
  if (code !== 0) return { ok: false, code: mapMlsWasmError(code) };
  const r = new BinReader(result);
  const leafIndex = r.u32();
  const status = r.u8();
  const mlsSigPubkey = r.fixed(32);
  if (
    leafIndex === null ||
    (status !== 1 && status !== 2) ||
    mlsSigPubkey === null ||
    r.remaining !== 0
  ) {
    return { ok: false, code: "invalid_codec" };
  }
  return {
    ok: true,
    leafIndex,
    status,
    mlsSigPubkey,
  };
}

export function wasmMlsDsInspectAppAad(params: {
  mlsMessageBytes: Uint8Array;
  expectedGroupId?: Uint8Array;
}):
  | {
      ok: true;
      groupId: Uint8Array;
      partyId: number;
      mlsEpoch: number;
      senderDeviceId: number;
      deviceEpochSeq: number;
      msgClass: number;
      wireBucketLen: number;
    }
  | { ok: false; code: MlsWasmErrorCode } {
  const hasExpectedGid = params.expectedGroupId !== undefined;
  if (hasExpectedGid && params.expectedGroupId!.byteLength !== 24) {
    return { ok: false, code: "bad_input" };
  }
  const w = new BinWriter();
  w.pushU8(hasExpectedGid ? 1 : 0);
  w.pushBytes(params.expectedGroupId ?? new Uint8Array(24));
  w.pushU32Bytes(params.mlsMessageBytes);
  const { code, result } = callWithInput(
    (e, p, l) => e.mp_mls_ds_inspect_app_aad(p, l),
    w.finish(),
  );
  if (code !== 0) return { ok: false, code: mapMlsWasmError(code) };
  const r = new BinReader(result);
  const groupId = r.fixed(24);
  const partyId = r.u64Safe();
  const mlsEpoch = r.u64Safe();
  const senderDeviceId = r.u64Safe();
  const deviceEpochSeq = r.u64Safe();
  const msgClass = r.u32();
  const wireBucketLen = r.u32();
  if (
    groupId === null ||
    partyId === null ||
    mlsEpoch === null ||
    senderDeviceId === null ||
    deviceEpochSeq === null ||
    msgClass === null ||
    wireBucketLen === null ||
    r.remaining !== 0
  ) {
    return { ok: false, code: "invalid_codec" };
  }
  return {
    ok: true,
    groupId,
    partyId,
    mlsEpoch,
    senderDeviceId,
    deviceEpochSeq,
    msgClass,
    wireBucketLen,
  };
}
