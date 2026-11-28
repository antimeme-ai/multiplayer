"use strict";
/**
 * Isolated E2EE MLS Worker (`room.multiplayer.tech`).
 *
 * Runs as a `SharedWorker` on desktop browsers and as a dedicated per-tab `Worker`
 * (serialized inside the worker via `navigator.locks`) on mobile browsers lacking `SharedWorker`.
 *
 * Security invariants (Spec v3.1 §8 + Fable JSMNTL review fixes):
 * - Validates `WASM_SRI` format (`/^sha384-[A-Za-z0-9+/]{64}$/`) BEFORE fetching,
 *   fetches with `{ integrity: WASM_SRI }`, AND independently verifies
 *   `crypto.subtle.digest("SHA-384", verifiedBuf)` before `WebAssembly.compile`/`instantiate`.
 * - Strict WASM import allowlist: throws immediately on any unrecognized `getRandomValues`
 *   signature or any unexpected WASM import (zero fail-open stubs!).
 * - Sole owner of IndexedDB with enforced `tx.durability === "strict"` on write transactions
 *   (aborts and refuses to transmit if engine downgrades durability!).
 * - Strictly awaits `tx.oncomplete` BEFORE transmitting any frame on WebSocket;
 *   never holds `navigator.locks` across network I/O or re-entrantly (zero deadlock on 409!).
 * - Persists `last_epoch` in IndexedDB (`meta` store) for restart catch-up.
 * - Enforces `500`-frame PCS self-Update trigger, `900`-frame hard send cap per epoch,
 *   and `30 s` `PastEpochDeletion(120s)` wall-clock timer.
 * - Automatic bounded-backoff WS reconnect, clean `liveQueue` draining even on catchup error,
 *   and same-epoch outbox flush + `409 mls_epoch_stale` requeue preserving `inner_msg_id[16]`.
 */

const WASM_URL = "__MP_WASM_URL__";
const WASM_SRI = "__MP_WASM_SRI__";
const SRI_SHA384_RE = /^sha384-[A-Za-z0-9+/]{64}$/;

const DB_NAME = "mp2-e2ee-room-v1";
const DB_VERSION = 1;
const STORE_SNAPSHOTS = "snapshots";
const STORE_OUTBOX = "outbox";
const STORE_META = "meta";

const PCS_UPDATE_THRESHOLD = 500;
const EPOCH_FRAME_HARD_CAP = 900;
const PAST_EPOCH_RETENTION_SECS = 120;
const PAST_EPOCH_TIMER_MS = 30_000;
const WS_RECONNECT_BASE_MS = 1_000;
const WS_RECONNECT_MAX_MS = 15_000;
const MAX_MLS_CATCHUP_EPOCHS = 2_000;
const CATCHUP_PAGE_LIMIT = 32;

const ERR_EPOCH_FRAME_HARD_CAP = 10;
const ERR_CLONE_SUSPECTED = 11;
const ERR_INVITER_UNCONFIRMED = 12;
const ERR_OWN_ECHO_MESSAGE = 13;

const textEnc = new TextEncoder();
const textDec = new TextDecoder();

/** @type {Set<MessagePort>} */
const connectedPorts = new Set();

/** @type {Promise<WebAssembly.Exports> | null} */
let wasmReadyPromise = null;
/** @type {WebAssembly.Exports | null} */
let wasmExports = null;
/** @type {Promise<IDBDatabase> | null} */
let dbPromise = null;

/**
 * Per-party runtime state (ephemeral coordination only; durable state lives in IndexedDB).
 */
const roomSessions = new Map();

function broadcast(msg) {
  if (connectedPorts.size > 0) {
    for (const port of connectedPorts) {
      try {
        port.postMessage(msg);
      } catch {
        connectedPorts.delete(port);
      }
    }
  } else if (typeof self.postMessage === "function") {
    self.postMessage(msg);
  }
}

// ---------------------------------------------------------------------------
// Base64 / Base64url & Binary Framing Helpers (zero JSON inside WASM boundary)
// ---------------------------------------------------------------------------

function bytesToB64(u8) {
  let bin = "";
  for (let i = 0; i < u8.byteLength; i++) bin += String.fromCharCode(u8[i]);
  return btoa(bin);
}

function bytesToB64u(u8) {
  return bytesToB64(u8).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64uToBytes(str) {
  const clean = String(str || "").trim();
  if (!clean || !/^[A-Za-z0-9_-]+$/.test(clean)) return null;
  const pad = (4 - (clean.length % 4)) % 4;
  const bin = atob(clean.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(pad));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function b64AnyToBytes(str) {
  const clean = String(str || "").trim();
  if (!clean) return null;
  if (/^[A-Za-z0-9_-]+$/.test(clean)) return b64uToBytes(clean);
  if (!/^[A-Za-z0-9+/]+=*$/.test(clean)) return null;
  try {
    const bin = atob(clean);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

function b64uToB64(str) {
  const clean = String(str || "").trim();
  const pad = (4 - (clean.length % 4)) % 4;
  return clean.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(pad);
}

class BinWriter {
  constructor() {
    this.parts = [];
    this.total = 0;
  }
  pushRaw(u8) {
    this.parts.push(u8);
    this.total += u8.byteLength;
  }
  pushU8(v) {
    this.pushRaw(new Uint8Array([v & 0xff]));
  }
  pushU32Be(v) {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, v >>> 0, false);
    this.pushRaw(b);
  }
  pushU64Be(v) {
    const b = new Uint8Array(8);
    new DataView(b.buffer).setBigUint64(0, BigInt(v), false);
    this.pushRaw(b);
  }
  pushBytesU32(u8) {
    this.pushU32Be(u8.byteLength);
    this.pushRaw(u8);
  }
  pushStrU32(s) {
    this.pushBytesU32(textEnc.encode(s));
  }
  finish() {
    const out = new Uint8Array(this.total);
    let off = 0;
    for (const p of this.parts) {
      out.set(p, off);
      off += p.byteLength;
    }
    return out;
  }
}

class BinReader {
  constructor(buf) {
    this.buf = buf;
    this.dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    this.pos = 0;
  }
  take(n) {
    if (this.pos + n > this.buf.byteLength) throw new RangeError("truncated wasm output");
    const slice = this.buf.subarray(this.pos, this.pos + n);
    this.pos += n;
    return slice;
  }
  u8() {
    return this.take(1)[0];
  }
  bool() {
    return this.u8() !== 0;
  }
  u32Be() {
    const v = this.dv.getUint32(this.pos, false);
    this.pos += 4;
    return v;
  }
  u64Be() {
    const v = this.dv.getBigUint64(this.pos, false);
    this.pos += 8;
    return Number(v);
  }
  bytesU32() {
    const n = this.u32Be();
    return this.take(n).slice();
  }
  strU32() {
    return textDec.decode(this.bytesU32());
  }
}

function readRoomStatus(r) {
  const groupId = r.take(24).slice();
  const epoch = r.u64Be();
  const trustTier = r.u8();
  const hasAgent = r.bool();
  const inviterUnconfirmed = r.bool();
  const hasPendingRemovals = r.bool();
  const clonedSuspected = r.bool();
  const occupiedLeafCount = r.u32Be();
  const epochAuthenticatorB32 = r.strU32();
  return {
    groupIdB64u: bytesToB64u(groupId),
    epoch,
    trustTier,
    hasAgent,
    inviterUnconfirmed,
    hasPendingRemovals,
    clonedSuspected,
    occupiedLeafCount,
    epochAuthenticatorB32,
  };
}

// ---------------------------------------------------------------------------
// Strict Fail-Closed SRI + Allowlisted WASM Import Bridge (Bugs 3 & 7)
// ---------------------------------------------------------------------------

const ALLOWED_EXTERNREF_IMPORTS = new Set([
  "__wbindgen_externref_table_grow",
  "__wbindgen_externref_table_set_null",
  "__wbindgen_externref_statics_end",
]);

function buildWasmImports(mod) {
  const heap = new Array(128).fill(undefined);
  heap.push(undefined, null, true, false);
  let heapNext = heap.length;

  function addHeapObject(obj) {
    if (heapNext === heap.length) heap.push(heap.length + 1);
    const idx = heapNext;
    heapNext = heap[idx];
    heap[idx] = obj;
    return idx;
  }
  function getObject(idx) {
    return heap[idx];
  }
  function dropObject(idx) {
    if (idx < 132) return;
    heap[idx] = heapNext;
    heapNext = idx;
  }

  const ph = {};
  const ext = {};

  for (const imp of WebAssembly.Module.imports(mod)) {
    if (imp.module === "__wbindgen_externref_xform__") {
      if (!ALLOWED_EXTERNREF_IMPORTS.has(imp.name)) {
        throw new Error(`wasm_disallowed_import:${imp.module}::${imp.name}`);
      }
      if (imp.name === "__wbindgen_externref_table_set_null") {
        ext[imp.name] = () => {};
      } else {
        ext[imp.name] = () => 0;
      }
      continue;
    }

    if (imp.module !== "__wbindgen_placeholder__") {
      throw new Error(`wasm_disallowed_import_module:${imp.module}::${imp.name}`);
    }

    const n = imp.name;
    if (n.startsWith("__wbg_getRandomValues_")) {
      // Fail closed on ANY unrecognized signature so RNG can NEVER silently yield zeros or
      // overwrite arbitrary linear memory! Chunk in <= 64 KiB slices per WebCrypto limit.
      const fillRandomChunked = (arr) => {
        const MAX_CHUNK = 65536;
        for (let off = 0; off < arr.byteLength; off += MAX_CHUNK) {
          const end = Math.min(off + MAX_CHUNK, arr.byteLength);
          crypto.getRandomValues(arr.subarray(off, end));
        }
      };
      ph[n] = (arg0, arg1) => {
        const obj0 = typeof arg0 === "number" ? getObject(arg0) : undefined;
        const obj1 = typeof arg1 === "number" ? getObject(arg1) : undefined;
        if (obj0 === crypto && obj1 instanceof Uint8Array) {
          fillRandomChunked(obj1);
          return;
        }
        if (obj0 instanceof Uint8Array && arg1 === undefined) {
          fillRandomChunked(obj0);
          return;
        }
        throw new Error(`wasm_getRandomValues_unrecognized_signature:${n}`);
      };
    } else if (n.startsWith("__wbg_crypto_")) {
      ph[n] = () => addHeapObject(crypto);
    } else if (n.startsWith("__wbg_now_")) {
      ph[n] = () => Date.now();
    } else if (n.startsWith("__wbg_static_accessor_")) {
      ph[n] = () => addHeapObject(globalThis);
    } else if (n.startsWith("__wbg_new_with_length_")) {
      ph[n] = (len) => addHeapObject(new Uint8Array(len >>> 0));
    } else if (n.startsWith("__wbg_subarray_")) {
      ph[n] = (idx, start, end) => {
        const arr = getObject(idx);
        if (!(arr instanceof Uint8Array)) throw new Error("wasm_subarray_invalid_target");
        return addHeapObject(arr.subarray(start >>> 0, end >>> 0));
      };
    } else if (n.startsWith("__wbg_length_")) {
      ph[n] = (idx) => {
        const arr = getObject(idx);
        if (!(arr instanceof Uint8Array)) throw new Error("wasm_length_invalid_target");
        return arr.length;
      };
    } else if (n.startsWith("__wbg_prototypesetcall_")) {
      ph[n] = (ptr, len, idx) => {
        if (!wasmExports || !wasmExports.memory) throw new Error("wasm_memory_not_ready");
        const src = getObject(idx);
        if (!(src instanceof Uint8Array)) throw new Error("wasm_prototypesetcall_invalid_src");
        new Uint8Array(wasmExports.memory.buffer, ptr >>> 0, len >>> 0).set(src);
      };
    } else if (n.startsWith("__wbg___wbindgen_is_object_")) {
      ph[n] = (idx) => {
        const v = getObject(idx);
        return typeof v === "object" && v !== null ? 1 : 0;
      };
    } else if (n.startsWith("__wbg___wbindgen_is_function_")) {
      ph[n] = (idx) => (typeof getObject(idx) === "function" ? 1 : 0);
    } else if (n.startsWith("__wbg___wbindgen_is_string_")) {
      ph[n] = (idx) => (typeof getObject(idx) === "string" ? 1 : 0);
    } else if (n.startsWith("__wbg___wbindgen_is_undefined_")) {
      ph[n] = (idx) => (getObject(idx) === undefined ? 1 : 0);
    } else if (n === "__wbindgen_object_drop_ref") {
      ph[n] = (idx) => dropObject(idx);
    } else if (n === "__wbindgen_object_clone_ref") {
      ph[n] = (idx) => addHeapObject(getObject(idx));
    } else if (n.startsWith("__wbg___wbindgen_throw_")) {
      ph[n] = (ptr, len) => {
        const msg =
          wasmExports && wasmExports.memory
            ? textDec.decode(new Uint8Array(wasmExports.memory.buffer, ptr >>> 0, len >>> 0))
            : "wasm_throw";
        throw new Error(msg);
      };
    } else if (
      n.startsWith("__wbg_process_") ||
      n.startsWith("__wbg_versions_") ||
      n.startsWith("__wbg_node_") ||
      n.startsWith("__wbg_msCrypto_")
    ) {
      // Browser environment probes emitted by getrandom 0.2/0.3: explicitly report absent.
      ph[n] = () => addHeapObject(undefined);
    } else if (
      n.startsWith("__wbg_require_") ||
      n.startsWith("__wbg_randomFillSync_") ||
      n.startsWith("__wbg_call_") ||
      n === "__wbindgen_describe" ||
      n === "__wbindgen_describe_generic_import" ||
      n.startsWith("__wbg___wbindgen_jspi_spawn_poll_")
    ) {
      // Never expected to execute in browser runtime; fail loudly if invoked!
      ph[n] = () => {
        throw new Error(`wasm_unexpected_runtime_import_call:${n}`);
      };
    } else {
      throw new Error(`wasm_disallowed_import:${imp.module}::${n}`);
    }
  }

  return {
    __wbindgen_placeholder__: ph,
    __wbindgen_externref_xform__: ext,
  };
}

async function ensureWasm() {
  if (wasmExports) return wasmExports;
  if (!wasmReadyPromise) {
    wasmReadyPromise = (async () => {
      // Bug 7: Fail closed BEFORE fetch if WASM_SRI is empty, unreplaced, or malformed!
      if (!SRI_SHA384_RE.test(WASM_SRI)) {
        throw new Error("invalid_wasm_sri_constant");
      }
      const resp = await fetch(WASM_URL, {
        credentials: "same-origin",
        integrity: WASM_SRI,
      });
      if (!resp.ok) {
        throw new Error(`wasm_fetch_failed:${resp.status}`);
      }
      const verifiedBuf = await resp.arrayBuffer();

      // Independent SHA-384 digest verification before compilation/instantiation!
      const digestBuf = await crypto.subtle.digest("SHA-384", verifiedBuf);
      const computedSri = `sha384-${bytesToB64(new Uint8Array(digestBuf))}`;
      if (computedSri !== WASM_SRI) {
        throw new Error("wasm_sri_digest_mismatch");
      }

      const mod = await WebAssembly.compile(verifiedBuf);
      const imports = buildWasmImports(mod);
      const inst = await WebAssembly.instantiate(mod, imports);
      wasmExports = inst.exports;
      return wasmExports;
    })().catch((err) => {
      wasmReadyPromise = null;
      throw err;
    });
  }
  return wasmReadyPromise;
}

async function callWasm(fnName, inputBytes) {
  const exp = await ensureWasm();
  let ptr = 0;
  try {
    if (inputBytes.byteLength > 0) {
      ptr = exp.mp_alloc(inputBytes.byteLength) >>> 0;
      if (ptr === 0) throw new Error("wasm_alloc_failed");
      new Uint8Array(exp.memory.buffer, ptr, inputBytes.byteLength).set(inputBytes);
    }
    const code = exp[fnName](ptr, inputBytes.byteLength) >>> 0;
    let out = new Uint8Array(0);
    if (code === 0) {
      const rlen = exp.mp_result_len() >>> 0;
      if (rlen > 0) {
        const rptr = exp.mp_result_ptr() >>> 0;
        out = new Uint8Array(exp.memory.buffer, rptr, rlen).slice();
      }
    }
    return { code, out };
  } catch (err) {
    if (err instanceof WebAssembly.RuntimeError || err instanceof RangeError) {
      wasmExports = null;
      wasmReadyPromise = null;
    }
    throw err;
  } finally {
    if (ptr !== 0 && wasmExports === exp) {
      try {
        exp.mp_dealloc(ptr, inputBytes.byteLength);
      } catch {
        wasmExports = null;
        wasmReadyPromise = null;
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Strict-Durability IndexedDB CAS Persistence (Bug 4 + Persisted last_epoch)
// ---------------------------------------------------------------------------

function openDb() {
  if (dbPromise) return dbPromise;
  dbPromise = new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_SNAPSHOTS)) {
        db.createObjectStore(STORE_SNAPSHOTS, { keyPath: "partyId" });
      }
      if (!db.objectStoreNames.contains(STORE_OUTBOX)) {
        const ob = db.createObjectStore(STORE_OUTBOX, { keyPath: "outboxKey" });
        ob.createIndex("byParty", "partyId", { unique: false });
      }
      if (!db.objectStoreNames.contains(STORE_META)) {
        db.createObjectStore(STORE_META, { keyPath: "key" });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error("indexeddb_open_failed"));
  });
  return dbPromise;
}

/**
 * Bug 4: Enforces `durability: "strict"` on all write transactions with ZERO silent downgrade.
 * If the browser/engine does not support or honor `durability === "strict"`, aborts and throws
 * `storage_durability_unsupported` so callers refuse to transmit.
 */
function makeStrictTx(db, stores, mode) {
  if (mode === "readwrite") {
    let tx;
    try {
      tx = db.transaction(stores, mode, { durability: "strict" });
    } catch {
      throw new Error("storage_durability_unsupported");
    }
    if (tx.durability !== "strict") {
      try {
        tx.abort();
      } catch {
        // ignore
      }
      throw new Error("storage_durability_unsupported");
    }
    return tx;
  }
  return db.transaction(stores, mode);
}

async function loadSnapshot(partyId) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = makeStrictTx(db, [STORE_SNAPSHOTS], "readonly");
    const req = tx.objectStore(STORE_SNAPSHOTS).get(partyId);
    req.onsuccess = () => resolve(req.result || null);
    req.onerror = () => reject(req.error || new Error("idb_read_failed"));
  });
}

async function loadPersistedLastEpoch(partyId) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = makeStrictTx(db, [STORE_META], "readonly");
    const req = tx.objectStore(STORE_META).get(`epoch:${partyId}`);
    req.onsuccess = () => {
      const val = req.result && Number.isSafeInteger(req.result.epoch) ? req.result.epoch : 0;
      resolve(val);
    };
    req.onerror = () => reject(req.error || new Error("idb_meta_read_failed"));
  });
}

/**
 * Atomically persists `{ partyId, rev: expectedRev + 1, blob, updatedAtMs }` plus optional
 * outbox record and optional `lastEpoch` in ONE `readwrite` (`durability: "strict"`) IndexedDB CAS tx.
 * Strictly awaits `tx.oncomplete` BEFORE returning (caller MUST NOT transmit on WS before this resolves!).
 */
async function commitSnapshotCas(partyId, expectedRev, nextBlob, opts = {}) {
  const { outboxRecord = null, lastEpoch = null } = opts;
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const stores = [STORE_SNAPSHOTS];
    if (outboxRecord) stores.push(STORE_OUTBOX);
    if (typeof lastEpoch === "number") stores.push(STORE_META);

    let tx;
    try {
      tx = makeStrictTx(db, stores, "readwrite");
    } catch (err) {
      reject(err);
      return;
    }

    let settled = false;
    const fail = (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    };
    tx.onabort = () => fail(tx.error || new Error("idb_tx_aborted"));
    tx.onerror = () => fail(tx.error || new Error("idb_tx_error"));
    tx.oncomplete = () => {
      if (!settled) {
        settled = true;
        resolve(expectedRev + 1);
      }
    };

    const snapStore = tx.objectStore(STORE_SNAPSHOTS);
    const getReq = snapStore.get(partyId);
    getReq.onsuccess = () => {
      const existing = getReq.result;
      const curRev = existing ? existing.rev : 0;
      if (curRev !== expectedRev) {
        try {
          tx.abort();
        } catch {
          // ignore
        }
        fail(new Error(`cas_revision_conflict:${curRev}:${expectedRev}`));
        return;
      }
      snapStore.put({
        partyId,
        rev: expectedRev + 1,
        blob: nextBlob.slice(),
        updatedAtMs: Date.now(),
      });
      if (outboxRecord) {
        tx.objectStore(STORE_OUTBOX).put(outboxRecord);
      }
      if (typeof lastEpoch === "number") {
        tx.objectStore(STORE_META).put({
          key: `epoch:${partyId}`,
          epoch: lastEpoch,
          updatedAtMs: Date.now(),
        });
      }
    };
  });
}

async function listOutbox(partyId) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = makeStrictTx(db, [STORE_OUTBOX], "readonly");
    const idx = tx.objectStore(STORE_OUTBOX).index("byParty");
    const req = idx.getAll(partyId);
    req.onsuccess = () => resolve(req.result || []);
    req.onerror = () => reject(req.error || new Error("idb_outbox_read_failed"));
  });
}

async function deleteOutboxEntry(outboxKey) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    let tx;
    try {
      tx = makeStrictTx(db, [STORE_OUTBOX], "readwrite");
    } catch (err) {
      reject(err);
      return;
    }
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error || new Error("idb_outbox_delete_failed"));
    tx.onabort = () => reject(tx.error || new Error("idb_outbox_delete_aborted"));
    tx.objectStore(STORE_OUTBOX).delete(outboxKey);
  });
}

async function listAllSnapshotPartyIds() {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = makeStrictTx(db, [STORE_SNAPSHOTS], "readonly");
    const req = tx.objectStore(STORE_SNAPSHOTS).getAllKeys();
    req.onsuccess = () => resolve(req.result || []);
    req.onerror = () => reject(req.error || new Error("idb_keys_failed"));
  });
}

/**
 * Serializes mutating read-modify-write IndexedDB cycles per party via Web Locks API.
 * NEVER acquire re-entrantly and NEVER hold across network I/O!
 */
async function withPartyLock(partyId, fn) {
  if (typeof navigator !== "undefined" && navigator.locks && typeof navigator.locks.request === "function") {
    return navigator.locks.request(`mp2-mls-${partyId}`, { mode: "exclusive" }, fn);
  }
  return fn();
}

// ---------------------------------------------------------------------------
// 30-Second PastEpochDeletion(120s) Forward-Secrecy Wall-Clock Timer
// ---------------------------------------------------------------------------

async function prunePastEpochsForParty(partyId) {
  await withPartyLock(partyId, async () => {
    const rec = await loadSnapshot(partyId);
    if (!rec || !(rec.blob instanceof Uint8Array)) return;
    const w = new BinWriter();
    w.pushBytesU32(rec.blob);
    w.pushU64Be(Math.floor(Date.now() / 1000));
    const { code, out } = await callWasm("mp_mls_web_prune_past_epochs", w.finish());
    if (code !== 0 || out.byteLength === 0) return;
    const r = new BinReader(out);
    const nextSnap = r.bytesU32();
    try {
      await commitSnapshotCas(partyId, rec.rev, nextSnap);
    } catch {
      // Concurrent epoch advance already wrote a newer rev; safe to skip this tick.
    }
  });
}

setInterval(() => {
  listAllSnapshotPartyIds()
    .then((ids) => {
      for (const pid of ids) {
        if (typeof pid === "number" && pid > 0) {
          prunePastEpochsForParty(pid).catch(() => {});
        }
      }
    })
    .catch(() => {});
}, PAST_EPOCH_TIMER_MS);

// ---------------------------------------------------------------------------
// High-Level E2EE Room Operations (Same-Origin `/api/v1/*` & `/ws/v2/*`)
// ---------------------------------------------------------------------------

function getOrCreateSession(partyId) {
  let s = roomSessions.get(partyId);
  if (!s) {
    s = {
      partyId,
      ws: null,
      lastSeq: 0,
      catchupComplete: false,
      catchupInFlight: false,
      liveQueue: [],
      pendingStatus: null,
      rekeyInFlight: false,
      pcsUpdateInFlight: false,
      reconnectAttempts: 0,
      reconnectTimer: null,
    };
    roomSessions.set(partyId, s);
  }
  return s;
}

/**
 * Generates an extractable Ed25519 keypair in WebCrypto for the browser's MLS leaf signing key
 * so we can sign the Spec v3.1 `device_pop_sig` during `/api/v1/accounts/me/mls/cloud-bind`
 * and pass the exact same 32-byte seed into `mp_mls_web_init_device`.
 */
async function generateBrowserMlsSigningKeypair() {
  const kp = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const publicKey = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", kp.privateKey));
  try {
    if (publicKey.byteLength !== 32 || pkcs8.byteLength < 32) {
      throw new Error("mls_keypair_export_failed");
    }
    const seed32 = pkcs8.slice(pkcs8.byteLength - 32);
    return { seed32, publicKey, privateKey: kp.privateKey };
  } finally {
    pkcs8.fill(0);
  }
}

/**
 * 2-step Spec v3.1 cloud-managed MLS device binding via same-origin `/api/v1/accounts/me/mls/cloud-bind`.
 * Runs strictly OUTSIDE `withPartyLock` (never holds Web Lock across network I/O!).
 * Verifies the server-computed `pop_message` against `b"mp-mls-dev-pop-v1:" || SHA-256(body || root_sig)`
 * before signing with the browser's MLS leaf key.
 */
async function requestCloudMlsBinding(publicKey, privateKey) {
  const mlsSigPubkeyB64 = bytesToB64(publicKey);
  const step1Resp = await fetch("/api/v1/accounts/me/mls/cloud-bind", {
    method: "POST",
    credentials: "same-origin",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      mls_sig_pubkey_b64: mlsSigPubkeyB64,
      client_class: 3,
      agent_capable: false,
    }),
  });
  const step1 = await step1Resp.json().catch(() => ({}));
  if (!step1Resp.ok || step1.step !== "sign_pop") {
    const errCode = typeof step1.error === "string" ? step1.error : `cloud_bind_step1_${step1Resp.status}`;
    throw new Error(errCode);
  }

  const bodyBytes = b64AnyToBytes(step1.body_b64);
  const rootSigBytes = b64AnyToBytes(step1.root_sig_b64);
  const serverPopMsg = b64AnyToBytes(step1.pop_message_b64u || step1.pop_message_b64);
  if (!bodyBytes || bodyBytes.byteLength !== 108 || !rootSigBytes || rootSigBytes.byteLength !== 64 || !serverPopMsg || serverPopMsg.byteLength !== 50) {
    throw new Error("cloud_bind_invalid_challenge");
  }

  const hashInput = new Uint8Array(108 + 64);
  hashInput.set(bodyBytes, 0);
  hashInput.set(rootSigBytes, 108);
  const popDigest = new Uint8Array(await crypto.subtle.digest("SHA-256", hashInput));
  const popDomain = textEnc.encode("mp-mls-dev-pop-v1:");
  const expectedPopMsg = new Uint8Array(popDomain.byteLength + 32);
  expectedPopMsg.set(popDomain, 0);
  expectedPopMsg.set(popDigest, popDomain.byteLength);
  for (let i = 0; i < expectedPopMsg.byteLength; i++) {
    if (expectedPopMsg[i] !== serverPopMsg[i]) {
      throw new Error("cloud_bind_pop_message_mismatch");
    }
  }

  const devicePopSig = new Uint8Array(
    await crypto.subtle.sign("Ed25519", privateKey, expectedPopMsg),
  );
  if (devicePopSig.byteLength !== 64) {
    throw new Error("cloud_bind_pop_sign_failed");
  }

  const step2Resp = await fetch("/api/v1/accounts/me/mls/cloud-bind", {
    method: "POST",
    credentials: "same-origin",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      mls_sig_pubkey_b64: mlsSigPubkeyB64,
      client_class: 3,
      agent_capable: false,
      iat_s: step1.iat_s,
      exp_s: step1.exp_s,
      device_sig_b64: bytesToB64(devicePopSig),
    }),
  });
  const step2 = await step2Resp.json().catch(() => ({}));
  if (!step2Resp.ok || !step2.ok) {
    const errCode = typeof step2.error === "string" ? step2.error : `cloud_bind_step2_${step2Resp.status}`;
    throw new Error(errCode);
  }

  const leafCredBytes = b64AnyToBytes(step2.leaf_cred_b64u || step2.leaf_cred_b64);
  const deviceListBytes = b64AnyToBytes(step2.device_list_b64u || step2.device_list_b64);
  if (!leafCredBytes || leafCredBytes.byteLength !== 276 || !deviceListBytes || deviceListBytes.byteLength === 0) {
    throw new Error("cloud_bind_invalid_artifacts");
  }
  return {
    leafCredBytes,
    deviceListBytes,
    accountId: step2.account_id || null,
    deviceId: step2.device_id || null,
    listVersion: step2.list_version || 1,
  };
}

/**
 * Bug 6: Safe idempotent device bootstrap — NEVER overwrites an existing persisted snapshot!
 * For cloud-managed (`custody_mode = 0`) browser sessions, calls `/api/v1/accounts/me/mls/cloud-bind`
 * outside `withPartyLock` to obtain a real Spec v3.1 276-byte `MpMlsLeafCredV1` + `AccountDeviceListV1`.
 */
async function handleInitDevice(partyId, leafCredB64u, deviceListB64u) {
  // Phase 1 (under lock): idempotent fast-path check.
  const already = await withPartyLock(partyId, async () => {
    const existing = await loadSnapshot(partyId);
    return Boolean(existing && existing.blob instanceof Uint8Array && existing.blob.byteLength > 0);
  });
  if (already) {
    return { alreadyInitialized: true };
  }

  // Phase 2 (outside lock): prepare seed + Spec v3.1 leaf credential & device list.
  let seed32 = null;
  let credBytes = null;
  let deviceListBytes = null;

  try {
    if (leafCredB64u && deviceListB64u) {
      credBytes = b64AnyToBytes(leafCredB64u);
      deviceListBytes = b64AnyToBytes(deviceListB64u);
      if (!credBytes || credBytes.byteLength !== 276 || !deviceListBytes || deviceListBytes.byteLength === 0) {
        throw new Error("invalid_leaf_cred_length");
      }
    } else {
      const kp = await generateBrowserMlsSigningKeypair();
      seed32 = kp.seed32;
      const bound = await requestCloudMlsBinding(kp.publicKey, kp.privateKey);
      credBytes = bound.leafCredBytes;
      deviceListBytes = bound.deviceListBytes;
    }

    // Phase 3 (under lock): race-safe re-check + WASM init + strict IndexedDB CAS commit.
    return await withPartyLock(partyId, async () => {
      const existing = await loadSnapshot(partyId);
      if (existing && existing.blob instanceof Uint8Array && existing.blob.byteLength > 0) {
        return { alreadyInitialized: true };
      }

      const w = new BinWriter();
      if (seed32) {
        w.pushU8(1);
        w.pushRaw(seed32);
      } else {
        w.pushU8(0); // generate fresh CSPRNG device signing key inside WASM
      }
      if (credBytes && deviceListBytes) {
        w.pushU8(1);
        w.pushRaw(credBytes);
        w.pushBytesU32(deviceListBytes);
      } else {
        w.pushU8(0);
      }
      const { code, out } = await callWasm("mp_mls_web_init_device", w.finish());
      if (code !== 0) throw new Error(`wasm_init_device_failed:${code}`);
      const r = new BinReader(out);
      const pubkey = r.take(32).slice();
      const snapBlob = r.bytesU32();
      await commitSnapshotCas(partyId, 0, snapBlob);
      return { alreadyInitialized: false, mlsSigPubkeyB64u: bytesToB64u(pubkey) };
    });
  } finally {
    if (seed32) seed32.fill(0);
  }
}

async function handlePrepareJoin(partyId, inviteFragmentB64u) {
  // Phase 1 (under lock): compute KeyPackage + join_proof & persist durably BEFORE upload!
  const prepared = await withPartyLock(partyId, async () => {
    const rec = await loadSnapshot(partyId);
    if (!rec) throw new Error("device_not_initialized");
    const w = new BinWriter();
    w.pushBytesU32(rec.blob);
    w.pushU64Be(partyId);
    w.pushStrU32(inviteFragmentB64u);
    const { code, out } = await callWasm("mp_mls_web_prepare_join", w.finish());
    if (code !== 0) throw new Error(`wasm_prepare_join_failed:${code}`);
    const r = new BinReader(out);
    const nextSnap = r.bytesU32();
    const inviteId = r.u64Be();
    const inviteEpoch = r.u64Be();
    const expiresAtS = r.u64Be();
    const policyBits = r.u8();
    const inviterRootPk = r.take(32).slice();
    const serverInviteToken = r.take(32).slice();
    const kpRef = r.take(32).slice();
    const joinProof = r.take(32).slice();
    const kpBytes = r.bytesU32();

    await commitSnapshotCas(partyId, rec.rev, nextSnap);
    return {
      inviteId,
      inviteEpoch,
      expiresAtS,
      policyBits,
      inviterRootPk,
      serverInviteToken,
      kpRef,
      joinProof,
      kpBytes,
    };
  });

  // Phase 2 (outside lock): network POST to same-origin gateway.
  const resp = await fetch(`/api/v1/parties/${partyId}/mls/join-request`, {
    method: "POST",
    credentials: "same-origin",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      invite_id: prepared.inviteId,
      invite_epoch: prepared.inviteEpoch,
      server_invite_token_b64u: bytesToB64u(prepared.serverInviteToken),
      kp_ref_b64u: bytesToB64u(prepared.kpRef),
      kp_blob_b64u: bytesToB64u(prepared.kpBytes),
      join_proof_b64u: bytesToB64u(prepared.joinProof),
    }),
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(typeof data.error === "string" ? data.error : `join_request_failed_${resp.status}`);
  }
  broadcast({
    type: "join_prepared",
    partyId,
    inviteId: prepared.inviteId,
    expiresAtS: prepared.expiresAtS,
    policyBits: prepared.policyBits,
    inviterRootPkB64u: bytesToB64u(prepared.inviterRootPk),
  });
  return data;
}

async function handleProcessWelcome(partyId, dsPubkeyB64u, welcomeB64u, welcomeAuthB64u) {
  const dsPk = b64uToBytes(dsPubkeyB64u);
  const welcomeBytes = b64uToBytes(welcomeB64u);
  const welcomeAuthBytes = b64uToBytes(welcomeAuthB64u);
  if (!dsPk || dsPk.byteLength !== 32 || !welcomeBytes || !welcomeAuthBytes) {
    throw new Error("invalid_welcome_payload");
  }

  // Phase 1 (under lock): isolated Welcome validation & atomic IDB commit BEFORE acking!
  const status = await withPartyLock(partyId, async () => {
    const rec = await loadSnapshot(partyId);
    if (!rec) throw new Error("snapshot_missing");

    const w = new BinWriter();
    w.pushBytesU32(rec.blob);
    w.pushU64Be(partyId);
    w.pushRaw(dsPk);
    w.pushBytesU32(welcomeBytes);
    w.pushBytesU32(welcomeAuthBytes);
    const { code, out } = await callWasm("mp_mls_web_process_welcome", w.finish());
    if (code !== 0) {
      throw new Error(`wasm_process_welcome_failed:${code}`);
    }
    const r = new BinReader(out);
    const nextSnap = r.bytesU32();
    const nextStatus = readRoomStatus(r);

    await commitSnapshotCas(partyId, rec.rev, nextSnap, { lastEpoch: nextStatus.epoch });
    return nextStatus;
  });

  // Phase 2 (outside lock): send idempotent Welcome ack.
  await fetch(`/api/v1/parties/${partyId}/mls/welcome/ack`, {
    method: "POST",
    credentials: "same-origin",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ epoch: status.epoch }),
  }).catch(() => {});

  const sess = getOrCreateSession(partyId);
  sess.pendingStatus = status;
  broadcast({ type: "room_status", partyId, status });
  return status;
}

/**
 * Bug 2 FIX: Never hold `withPartyLock` across network fetch or `catchupCommits`!
 * Release the Web Lock immediately after persisting the staged commit, then POST and
 * run `catchupCommits` outside the lock on `409`.
 */
async function triggerCommitUpdateOrAdd(partyId, mode, proposalsB64u = [], addOpts = null) {
  const stagedCommit = await withPartyLock(partyId, async () => {
    const rec = await loadSnapshot(partyId);
    if (!rec) return null;
    const nowS = Math.floor(Date.now() / 1000);
    const w = new BinWriter();
    w.pushBytesU32(rec.blob);
    w.pushU8(mode);
    w.pushU64Be(nowS);
    w.pushU32Be(proposalsB64u.length);
    for (const pB64 of proposalsB64u) {
      const pb = b64uToBytes(pB64);
      if (!pb) throw new Error("invalid_proposal_bytes");
      w.pushBytesU32(pb);
    }
    if (mode === 2 && addOpts) {
      const kp = b64uToBytes(addOpts.kpB64u);
      const macKey = b64uToBytes(addOpts.memberJoinMacKeyB64u);
      const jp = b64uToBytes(addOpts.joinProofB64u);
      if (!kp || !macKey || macKey.byteLength !== 32 || !jp || jp.byteLength !== 32) {
        throw new Error("invalid_add_opts");
      }
      w.pushBytesU32(kp);
      w.pushU64Be(addOpts.inviteId);
      w.pushU64Be(addOpts.inviteEpoch ?? 0);
      w.pushU64Be(addOpts.expiresAtS);
      w.pushRaw(macKey);
      w.pushRaw(jp);
    }
    const { code, out } = await callWasm("mp_mls_web_commit_update_or_add", w.finish());
    if (code !== 0) throw new Error(`wasm_commit_failed:${code}`);
    const r = new BinReader(out);
    const nextSnap = r.bytesU32();
    const commitBytes = r.bytesU32();
    const welcomeBytes = r.bytesU32();
    const welcomeAuthBytes = r.bytesU32();

    // Persist staged pending commit durably BEFORE sending over HTTPS!
    await commitSnapshotCas(partyId, rec.rev, nextSnap);
    return { commitBytes, welcomeBytes, welcomeAuthBytes };
  });

  if (!stagedCommit) return;

  // Lock is NOW RELEASED: perform network POST and optional 409 catch-up safely!
  const body = {
    commit_blob_b64u: bytesToB64u(stagedCommit.commitBytes),
  };
  if (stagedCommit.welcomeBytes.byteLength > 0) {
    body.welcome_blob_b64u = bytesToB64u(stagedCommit.welcomeBytes);
    body.welcome_auth_b64u = bytesToB64u(stagedCommit.welcomeAuthBytes);
  }
  const resp = await fetch(`/api/v1/parties/${partyId}/mls/commits`, {
    method: "POST",
    credentials: "same-origin",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!resp.ok && resp.status === 409) {
    await catchupCommits(partyId);
  }
}

function sendOutboxEntryOnWs(partyId, entry) {
  const sess = getOrCreateSession(partyId);
  if (sess.ws && sess.ws.readyState === WebSocket.OPEN) {
    sess.ws.send(
      JSON.stringify({
        v: 2,
        t: "send",
        client_msg_id: entry.innerMsgIdB64u,
        kind: entry.msgClass === 3 ? "e2ee_ephemeral" : "e2ee_app",
        target: "*",
        body_encoding: "opaque_b64",
        body: b64uToB64(entry.wireB64u),
      }),
    );
  }
}

async function handleEncryptAndSend(partyId, msgClass, plaintextStr, existingOutbox = null) {
  const plaintextBytes = existingOutbox
    ? b64uToBytes(existingOutbox.plaintextB64u)
    : textEnc.encode(String(plaintextStr || ""));
  if (!plaintextBytes) throw new Error("invalid_plaintext");

  let encrypted;
  try {
    encrypted = await withPartyLock(partyId, async () => {
      const rec = await loadSnapshot(partyId);
      if (!rec) throw new Error("room_not_joined");

      const w = new BinWriter();
      w.pushBytesU32(rec.blob);
      w.pushU8(msgClass);
      if (existingOutbox && existingOutbox.innerMsgIdB64u) {
        const mid = b64uToBytes(existingOutbox.innerMsgIdB64u);
        if (!mid || mid.byteLength !== 16) throw new Error("invalid_inner_msg_id");
        w.pushU8(1);
        w.pushRaw(mid);
      } else {
        w.pushU8(0);
      }
      w.pushBytesU32(plaintextBytes);
      w.pushU64Be(Math.floor(Date.now() / 1000));

      const { code, out } = await callWasm("mp_mls_web_encrypt_app", w.finish());
      if (code === ERR_EPOCH_FRAME_HARD_CAP) {
        throw new Error("epoch_frame_hard_cap_reached_900");
      }
      if (code === ERR_CLONE_SUSPECTED) {
        throw new Error("cloned_device_key_suspected");
      }
      if (code === ERR_INVITER_UNCONFIRMED) {
        throw new Error("inviter_unconfirmed_tier0_send_blocked");
      }
      if (code !== 0) {
        throw new Error(`wasm_encrypt_failed:${code}`);
      }

      const r = new BinReader(out);
      const nextSnap = r.bytesU32();
      const epoch = r.u64Be();
      const deviceEpochSeq = r.u64Be();
      const totalSentFrames = r.u64Be();
      const needsPcsUpdate = r.bool();
      const innerMsgId = r.take(16).slice();
      const wireBytes = r.bytesU32();

      const innerMsgIdB64u = bytesToB64u(innerMsgId);
      const outboxKey = `${partyId}:${innerMsgIdB64u}`;
      const outboxRecord = {
        outboxKey,
        partyId,
        innerMsgIdB64u,
        msgClass,
        plaintextB64u: bytesToB64u(plaintextBytes),
        sentEpoch: epoch,
        deviceEpochSeq,
        wireB64u: bytesToB64u(wireBytes),
        updatedAtMs: Date.now(),
      };

      // CRITICAL INVARIANT: await strict IndexedDB `tx.oncomplete` BEFORE transmitting on WS!
      // If `commitSnapshotCas` throws (durability downgrade / abort / QuotaExceededError),
      // `nextSnap` is discarded and WS transmit is suppressed!
      await commitSnapshotCas(partyId, rec.rev, nextSnap, { outboxRecord });

      return {
        outboxRecord,
        totalSentFrames,
        needsPcsUpdate,
      };
    });
  } catch (err) {
    const code = err instanceof Error ? err.message : "send_failed";
    broadcast({ type: "send_error", partyId, code });
    if (code === "epoch_frame_hard_cap_reached_900") {
      schedulePcsSelfUpdate(partyId);
    }
    return;
  }

  sendOutboxEntryOnWs(partyId, encrypted.outboxRecord);

  // Trigger mandatory 500-frame PCS self-Update Commit (exempt from voluntary rate limit).
  if (encrypted.needsPcsUpdate || encrypted.totalSentFrames >= PCS_UPDATE_THRESHOLD) {
    schedulePcsSelfUpdate(partyId);
  }
}

function schedulePcsSelfUpdate(partyId) {
  const sess = getOrCreateSession(partyId);
  if (sess.pcsUpdateInFlight) return;
  sess.pcsUpdateInFlight = true;
  triggerCommitUpdateOrAdd(partyId, 0)
    .catch(() => {
      broadcast({ type: "notice", partyId, level: "warn", code: "pcs_update_deferred" });
    })
    .finally(() => {
      sess.pcsUpdateInFlight = false;
    });
}

async function persistCloneSuspectedLocked(partyId, rec) {
  const mw = new BinWriter();
  mw.pushBytesU32(rec.blob);
  const { code, out } = await callWasm("mp_mls_web_mark_clone_suspected", mw.finish());
  if (code !== 0 || out.byteLength === 0) {
    throw new Error(`wasm_mark_clone_suspected_failed:${code}`);
  }
  const mr = new BinReader(out);
  const nextSnap = mr.bytesU32();
  const nextStatus = readRoomStatus(mr);
  await commitSnapshotCas(partyId, rec.rev, nextSnap, { lastEpoch: nextStatus.epoch });
  const sess = getOrCreateSession(partyId);
  sess.pendingStatus = nextStatus;
  broadcast({ type: "room_status", partyId, status: nextStatus });
}

async function handleInboundAppFrame(partyId, wireB64OrB64u, seq) {
  const wireBytes = b64AnyToBytes(wireB64OrB64u);
  if (!wireBytes) return;
  await withPartyLock(partyId, async () => {
    const rec = await loadSnapshot(partyId);
    if (!rec) return;
    const w = new BinWriter();
    w.pushBytesU32(rec.blob);
    w.pushBytesU32(wireBytes);
    const { code, out } = await callWasm("mp_mls_web_decrypt_app", w.finish());
    if (code === ERR_OWN_ECHO_MESSAGE) return;
    if (code === ERR_CLONE_SUSPECTED) {
      try {
        await persistCloneSuspectedLocked(partyId, rec);
      } finally {
        broadcast({ type: "security_alert", partyId, code: "CLONE_SUSPECTED" });
      }
      return;
    }
    if (code !== 0) {
      broadcast({ type: "notice", partyId, level: "warn", code: "decrypt_failed" });
      return;
    }

    const r = new BinReader(out);
    const nextSnap = r.bytesU32();
    const epoch = r.u64Be();
    const authAccountId = r.u64Be();
    const authDeviceId = r.u64Be();
    const deviceEpochSeq = r.u64Be();
    const msgClass = r.u8();
    const isDuplicate = r.bool();
    const senderClientClass = r.u8();
    const senderCustodyMode = r.u8();
    const senderAgentCapable = r.bool();
    const innerMsgId = r.take(16).slice();
    const bodyBytes = r.bytesU32();
    const status = readRoomStatus(r);

    await commitSnapshotCas(partyId, rec.rev, nextSnap, { lastEpoch: status.epoch });

    const sess = getOrCreateSession(partyId);
    if (typeof seq === "number" && seq > sess.lastSeq) sess.lastSeq = seq;
    sess.pendingStatus = status;
    broadcast({ type: "room_status", partyId, status });

    if (!isDuplicate) {
      broadcast({
        type: "decrypted_message",
        partyId,
        epoch,
        authAccountId,
        authDeviceId,
        deviceEpochSeq,
        msgClass,
        senderClientClass,
        senderCustodyMode,
        senderAgentCapable,
        innerMsgIdB64u: bytesToB64u(innerMsgId),
        text: textDec.decode(bodyBytes),
      });
    }
  });
}

async function handleTentativeCommit(partyId, msg) {
  const commitBytes = b64uToBytes(msg.commit_blob_b64u);
  if (!commitBytes) return;
  const proposals = Array.isArray(msg.proposals_b64u) ? msg.proposals_b64u : [];

  const ackPayload = await withPartyLock(partyId, async () => {
    const rec = await loadSnapshot(partyId);
    if (!rec) return null;

    const w = new BinWriter();
    w.pushBytesU32(rec.blob);
    w.pushU32Be(proposals.length);
    for (const pb64 of proposals) {
      const pb = b64uToBytes(pb64);
      if (!pb) return null;
      w.pushBytesU32(pb);
    }
    w.pushBytesU32(commitBytes);

    // Isolated validation: NEVER mutates live IndexedDB snapshot!
    const { code, out } = await callWasm("mp_mls_web_stage_tentative", w.finish());
    if (code !== 0 || out.byteLength === 0) return null;

    const r = new BinReader(out);
    const groupId = r.take(24).slice();
    const parentEpoch = r.u64Be();
    const targetEpoch = r.u64Be();
    const commitSha256 = r.take(32).slice();
    const accountId = r.u64Be();
    const deviceId = r.u64Be();
    const status = r.u8();
    const hasAuthHash = r.bool();
    const epochAuthHash = hasAuthHash ? r.take(32).slice() : null;
    const ackSig = r.take(64).slice();
    return {
      group_id_b64u: bytesToB64u(groupId),
      parent_epoch: parentEpoch,
      target_epoch: targetEpoch,
      commit_sha256_b64u: bytesToB64u(commitSha256),
      account_id: accountId,
      device_id: deviceId,
      status,
      epoch_auth_hash_b64u: epochAuthHash ? bytesToB64u(epochAuthHash) : null,
      ack_sig_b64u: bytesToB64u(ackSig),
    };
  });

  if (!ackPayload) return;

  await fetch(`/api/v1/parties/${partyId}/mls/commits/ack`, {
    method: "POST",
    credentials: "same-origin",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(ackPayload),
  }).catch(() => {});
}

async function handleFinalizedCommit(partyId, commitB64u, proposalsB64u = []) {
  const commitBytes = b64uToBytes(commitB64u);
  if (!commitBytes) return;

  let status;
  await withPartyLock(partyId, async () => {
    const rec = await loadSnapshot(partyId);
    if (!rec) return;
    const w = new BinWriter();
    w.pushBytesU32(rec.blob);
    w.pushU32Be(proposalsB64u.length);
    for (const pb64 of proposalsB64u) {
      const pb = b64uToBytes(pb64);
      if (!pb) throw new Error("invalid_proposal_bytes");
      w.pushBytesU32(pb);
    }
    w.pushBytesU32(commitBytes);
    w.pushU64Be(Math.floor(Date.now() / 1000));

    const { code, out } = await callWasm("mp_mls_web_finalize_commit", w.finish());
    if (code === ERR_CLONE_SUSPECTED) {
      try {
        await persistCloneSuspectedLocked(partyId, rec);
      } finally {
        broadcast({ type: "security_alert", partyId, code: "CLONE_SUSPECTED" });
      }
      return;
    }
    if (code !== 0) {
      broadcast({ type: "notice", partyId, level: "danger", code: "commit_apply_failed" });
      return;
    }
    const r = new BinReader(out);
    const nextSnap = r.bytesU32();
    status = readRoomStatus(r);
    await commitSnapshotCas(partyId, rec.rev, nextSnap, { lastEpoch: status.epoch });
  });

  if (status) {
    const sess = getOrCreateSession(partyId);
    sess.pendingStatus = status;
    broadcast({ type: "room_status", partyId, status });
    await flushAndRequeueOutbox(partyId, status.epoch);
  }
}

async function catchupCommits(partyId) {
  const sess = getOrCreateSession(partyId);
  if (sess.catchupInFlight) return;
  sess.catchupInFlight = true;
  try {
    const persistedEpoch = await loadPersistedLastEpoch(partyId).catch(() => 0);
    let nextFromEpoch =
      Math.max(sess.pendingStatus ? sess.pendingStatus.epoch : 0, persistedEpoch) + 1;
    let totalApplied = 0;

    while (totalApplied < MAX_MLS_CATCHUP_EPOCHS) {
      const remaining = MAX_MLS_CATCHUP_EPOCHS - totalApplied;
      const pageLimit = Math.min(CATCHUP_PAGE_LIMIT, remaining);
      const resp = await fetch(
        `/api/v1/parties/${partyId}/mls/commits?from_epoch=${nextFromEpoch}&limit=${pageLimit}`,
        { credentials: "same-origin" },
      );
      if (!resp.ok) return;
      const data = await resp.json().catch(() => ({}));
      const bundles = Array.isArray(data.commits) ? data.commits : [];
      if (bundles.length === 0) break;

      let highestSeenEpoch = nextFromEpoch - 1;
      for (const b of bundles) {
        await handleFinalizedCommit(partyId, b.commit_blob_b64u, b.proposals_b64u || []);
        totalApplied += 1;
        if (Number.isSafeInteger(b.epoch) && b.epoch > highestSeenEpoch) {
          highestSeenEpoch = b.epoch;
        }
      }

      if (bundles.length < CATCHUP_PAGE_LIMIT) break;

      const latestPersisted = await loadPersistedLastEpoch(partyId).catch(() => 0);
      const advancedTo = Math.max(
        highestSeenEpoch,
        sess.pendingStatus ? sess.pendingStatus.epoch : 0,
        latestPersisted,
      );
      if (advancedTo < nextFromEpoch) break;
      nextFromEpoch = advancedTo + 1;
    }
  } finally {
    sess.catchupInFlight = false;
    if (sess.catchupComplete && sess.liveQueue.length > 0) {
      await drainLiveQueue(partyId).catch(() => {});
    }
  }
}

/**
 * Flushes unacked outbox entries:
 * - Same-epoch (`sentEpoch === currentEpoch`): resends exact stored ciphertext bytes without advancing ratchet!
 * - Stale-epoch (`sentEpoch < currentEpoch`): re-encrypts keeping exact `inner_msg_id[16]` for dedup!
 */
async function flushAndRequeueOutbox(partyId, currentEpoch) {
  const entries = await listOutbox(partyId);
  for (const entry of entries) {
    if (entry.sentEpoch === currentEpoch) {
      sendOutboxEntryOnWs(partyId, entry);
    } else if (entry.sentEpoch < currentEpoch) {
      await handleEncryptAndSend(partyId, entry.msgClass, null, entry);
    }
  }
}

async function handleRekeyNeeded(partyId, msg) {
  const sess = getOrCreateSession(partyId);
  if (sess.rekeyInFlight) return;
  sess.rekeyInFlight = true;
  try {
    let proposals = Array.isArray(msg.proposals_b64u) ? msg.proposals_b64u : [];
    if (proposals.length === 0) {
      const resp = await fetch(`/api/v1/parties/${partyId}/mls/proposals/pending`, {
        credentials: "same-origin",
      });
      if (resp.ok) {
        const data = await resp.json().catch(() => ({}));
        proposals = Array.isArray(data.proposals_b64u) ? data.proposals_b64u : [];
      }
    }
    await triggerCommitUpdateOrAdd(partyId, 1, proposals);
  } catch {
    broadcast({ type: "notice", partyId, level: "warn", code: "rekey_deferred" });
  } finally {
    sess.rekeyInFlight = false;
  }
}

function liveQueuePriority(frame) {
  const t = frame && (frame.type || frame.t);
  if (t === "mls_welcome") return 0;
  if (t === "hello") return 1;
  if (t === "mls_commit_finalized") return 2;
  if (t === "mls_commit_tentative") return 3;
  return 4;
}

async function drainLiveQueue(partyId) {
  const sess = getOrCreateSession(partyId);
  sess.catchupComplete = true;
  while (sess.liveQueue.length > 0) {
    sess.liveQueue.sort((a, b) => {
      const pa = liveQueuePriority(a);
      const pb = liveQueuePriority(b);
      if (pa !== pb) return pa - pb;
      if (pa === 2) {
        return (a.epoch || 0) - (b.epoch || 0);
      }
      return (a.seq || 0) - (b.seq || 0);
    });
    const queued = sess.liveQueue.splice(0);
    for (const frame of queued) {
      await processWsPayload(partyId, frame).catch(() => {});
    }
  }
}

function scheduleReconnect(partyId) {
  const sess = getOrCreateSession(partyId);
  if (sess.reconnectTimer !== null) return;
  const delay = Math.min(WS_RECONNECT_MAX_MS, WS_RECONNECT_BASE_MS * Math.pow(2, sess.reconnectAttempts));
  sess.reconnectAttempts = Math.min(sess.reconnectAttempts + 1, 6);
  sess.reconnectTimer = setTimeout(() => {
    sess.reconnectTimer = null;
    connectRoomWebSocket(partyId);
  }, delay);
}

function connectRoomWebSocket(partyId) {
  const sess = getOrCreateSession(partyId);
  if (sess.ws && (sess.ws.readyState === WebSocket.OPEN || sess.ws.readyState === WebSocket.CONNECTING)) {
    return;
  }
  const wsUrl = `${self.location.origin.replace(/^https:/, "wss:")}/ws/v2/${partyId}`;
  const ws = new WebSocket(wsUrl, ["mp2"]);
  sess.ws = ws;
  sess.catchupComplete = false;
  sess.liveQueue = [];

  ws.addEventListener("open", () => {
    sess.reconnectAttempts = 0;
    broadcast({ type: "ws_state", partyId, state: "connected" });
    catchupCommits(partyId)
      .catch(() => {
        broadcast({ type: "notice", partyId, level: "warn", code: "catchup_failed" });
      })
      .finally(async () => {
        // Always drain liveQueue cleanly even if catchup failed!
        await drainLiveQueue(partyId);
        const persistedEpoch = await loadPersistedLastEpoch(partyId).catch(() => 0);
        const curEpoch = Math.max(sess.pendingStatus ? sess.pendingStatus.epoch : 0, persistedEpoch);
        if (curEpoch > 0) {
          await flushAndRequeueOutbox(partyId, curEpoch).catch(() => {});
        }
      });
  });

  ws.addEventListener("close", () => {
    if (sess.ws === ws) sess.ws = null;
    broadcast({ type: "ws_state", partyId, state: "disconnected" });
    scheduleReconnect(partyId);
  });

  ws.addEventListener("message", (ev) => {
    let payload;
    try {
      payload = JSON.parse(String(ev.data));
    } catch {
      return;
    }
    const msgType = payload.type || payload.t;
    if (
      (!sess.catchupComplete || sess.catchupInFlight) &&
      (msgType === "hello" ||
        msgType === "mls_commit_finalized" ||
        msgType === "mls_commit_tentative" ||
        msgType === "mls_welcome" ||
        msgType === "e2ee_app" ||
        msgType === "e2ee_ephemeral" ||
        (msgType === "event" && (payload.kind === "e2ee_app" || payload.kind === "e2ee_ephemeral")))
    ) {
      sess.liveQueue.push(payload);
      return;
    }
    processWsPayload(partyId, payload).catch(() => {
      broadcast({ type: "notice", partyId, level: "warn", code: "ws_frame_error" });
    });
  });
}

async function processWsPayload(partyId, payload) {
  if (!payload || typeof payload !== "object") return;
  const msgType = payload.type || payload.t;
  switch (msgType) {
    case "hello":
      if (Array.isArray(payload.members)) {
        broadcast({ type: "presence_update", partyId, members: payload.members, isInitial: true });
      }
      if (Array.isArray(payload.history)) {
        for (const h of payload.history) {
          if (h && (h.kind === "e2ee_app" || h.kind === "e2ee_ephemeral") && typeof h.body === "string") {
            await handleInboundAppFrame(partyId, h.body, h.seq);
          }
        }
      }
      break;
    case "presence":
      if (Array.isArray(payload.members)) {
        broadcast({ type: "presence_update", partyId, members: payload.members, isInitial: false });
      }
      break;
    case "event":
      if ((payload.kind === "e2ee_app" || payload.kind === "e2ee_ephemeral") && typeof payload.body === "string") {
        await handleInboundAppFrame(partyId, payload.body, payload.seq);
      }
      break;
    case "mls_commit_tentative":
      await handleTentativeCommit(partyId, payload);
      break;
    case "mls_commit_finalized":
      await handleFinalizedCommit(partyId, payload.commit_blob_b64u, payload.proposals_b64u || []);
      break;
    case "mls_rekey_needed":
      await handleRekeyNeeded(partyId, payload);
      break;
    case "mls_welcome":
      await handleProcessWelcome(
        partyId,
        payload.ds_pubkey_b64u,
        payload.welcome_blob_b64u,
        payload.welcome_auth_b64u,
      );
      break;
    case "e2ee_app":
    case "e2ee_ephemeral":
      await handleInboundAppFrame(partyId, payload.ciphertext_b64u || payload.body, payload.seq);
      break;
    case "ack":
      if (payload.client_msg_id) {
        await deleteOutboxEntry(`${partyId}:${payload.client_msg_id}`);
      }
      break;
    case "error":
      if (payload.status === 409 && payload.error === "mls_epoch_stale") {
        await catchupCommits(partyId);
        const sess = getOrCreateSession(partyId);
        const persistedEpoch = await loadPersistedLastEpoch(partyId).catch(() => 0);
        const targetEpoch = Math.max(
          sess.pendingStatus ? sess.pendingStatus.epoch : 0,
          persistedEpoch,
          Number(payload.current_epoch || 0),
        );
        await flushAndRequeueOutbox(partyId, targetEpoch);
      } else {
        // Bug 8: Emit static error code only — never forward raw server error text to UI!
        broadcast({ type: "notice", partyId, level: "warn", code: "room_ws_error" });
      }
      break;
    default:
      break;
  }
}

async function handleCommand(cmd, replyPort) {
  const send = (msg) => {
    if (replyPort) replyPort.postMessage(msg);
    else if (typeof self.postMessage === "function") self.postMessage(msg);
  };
  try {
    await ensureWasm();
    switch (cmd.type) {
      case "ping":
        send({ type: "pong", partyId: cmd.partyId || null, wasmReady: Boolean(wasmExports) });
        break;
      case "init_device": {
        const res = await handleInitDevice(
          cmd.partyId,
          cmd.leafCredB64u || null,
          cmd.deviceListB64u || null,
        );
        send({ type: "device_ready", partyId: cmd.partyId, ...res });
        break;
      }
      case "prepare_join": {
        const res = await handlePrepareJoin(cmd.partyId, cmd.fragmentB64u);
        send({ type: "join_submitted", partyId: cmd.partyId, result: res });
        break;
      }
      case "connect": {
        connectRoomWebSocket(cmd.partyId);
        await prunePastEpochsForParty(cmd.partyId);
        const sess = getOrCreateSession(cmd.partyId);
        if (sess.pendingStatus) {
          send({ type: "room_status", partyId: cmd.partyId, status: sess.pendingStatus });
        }
        break;
      }
      case "send_chat":
        await handleEncryptAndSend(cmd.partyId, 1, cmd.text);
        break;
      case "send_ephemeral":
        await handleEncryptAndSend(cmd.partyId, 3, cmd.text);
        break;
      case "request_pcs_update":
        schedulePcsSelfUpdate(cmd.partyId);
        break;
      default:
        break;
    }
  } catch (err) {
    send({
      type: "error",
      partyId: cmd.partyId || null,
      code: err instanceof Error ? err.message : "worker_error",
    });
  }
}

// SharedWorker entrypoint
if (typeof SharedWorkerGlobalScope !== "undefined" && self instanceof SharedWorkerGlobalScope) {
  self.onconnect = (ev) => {
    const port = ev.ports[0];
    if (!port) return;
    connectedPorts.add(port);
    port.onmessage = (msgEv) => {
      handleCommand(msgEv.data || {}, port);
    };
    port.start();
    port.postMessage({ type: "worker_attached", mode: "shared_worker" });
  };
} else {
  // Bug 6 FIX: Dedicated Worker fallback (mobile browsers) posts `worker_attached` on startup!
  self.onmessage = (msgEv) => {
    handleCommand(msgEv.data || {}, null);
  };
  self.postMessage({ type: "worker_attached", mode: "dedicated_worker" });
}
