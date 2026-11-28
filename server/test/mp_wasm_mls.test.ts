import { describe, expect, it } from "vitest";
import {
  resetWasmInstance,
  wasmComputeSafetyNumber,
  wasmMlsDsInitPublicGroup,
  wasmMlsDsInspectAppAad,
  wasmMlsDsSignExternalRemove,
  wasmMlsDsValidateKeyPackage,
  wasmMlsDsVerifyCommit,
  wasmMlsDsVerifyCommitAck,
  wasmMlsVerifyDeviceBinding,
  wasmMlsVerifyDeviceList,
  wasmMlsVerifyRootRotation,
  wasmValidateCorporateRelayUrl,
  wasmValidateHandle,
  wasmValidatePubkeyStrict,
  wasmVerifyDeviceCwt,
  wasmVerifyEd25519Strict,
} from "../src/wasm_bridge";

function b64(s: string): Uint8Array {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function flipByte(src: Uint8Array, index: number, mask: number): Uint8Array {
  const out = src.slice();
  out[index] = (out[index] ?? 0) ^ mask;
  return out;
}

function containsSubsequence(haystack: Uint8Array, needle: Uint8Array): boolean {
  if (needle.byteLength === 0 || needle.byteLength > haystack.byteLength) return false;
  outer: for (let i = 0; i <= haystack.byteLength - needle.byteLength; i++) {
    for (let j = 0; j < needle.byteLength; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return true;
  }
  return false;
}

// Cryptographic Spec v3.1 test vectors generated natively by `crates/mp-mls` (`openmls = "=0.9.2"`).
const FIXTURES = {
  nowSec: 1795500000,
  iatSec: 1795499940,
  expSec: 1796104800,
  partyId: 42001,
  groupId: b64("TVAyTUxTMgAAAAAAAACkEREiM0RVZneI"),
  dsPrivkey: b64("1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dU="),
  dsPubkey: b64("oRgEM1nny0Xqi7IB58i5Q/E0VsCk0bEdQ0OngoCJ+7o="),
  aliceRootPk: b64("vHy8tWNjdfodgkNNRmck2SN39TuYBpXdSdJtDOEiBaU="),
  aliceSigPk: b64("Zej5sLxurhJBafBXb5c2LSlajPX3cLReFDV85kfTPuw="),
  bobSigPk: b64("VRVPQgZepaG+oFRjgmviaE65LfksEAAnqrquV8pVQgc="),
  aliceBinding: b64(
    "AQAAAAAAAAPpAAAAAQAAAAAAABOJAAAAAQEAAQAAAABrBSekAAAAAGsOYmC8fLy1Y2N1+h2CQ01GZyTZI3f1O5gGld1J0m0M4SIFpWXo+bC8bq4SQWnwV2+XNi0pWoz193C0XhQ1fOZH0z7sDuRWhADPBjU3oaPdcMSFz2ZrxAOzVkXmJGow5aNXtOUJaf0Ghulxrj4qsyyXYCB3xsK4OBSdoyXNaqf2Q8+FDcfp4I7KdoFXQ6NJYdRqB/K70hGWyK120/S/QGQFjHcOrESwzqktjs3yD8ukW6kWRBeOZc+11PnD/qguAONIrg4=",
  ),
  aliceDeviceList: b64(
    "AQAAAAAAAAPpAAAAAQAAAAAAAAABAAAAAGsFJ6QAAAAAax+FpAABAAAAAAAAE4kAAAABZej5sLxurhJBafBXb5c2LSlajPX3cLReFDV85kfTPuzb/dyUVwK0YrsVGCqUN5b74aAOKuZZ9Hb2xpYwLETA8F0Z/4PxI6VyXV6j0zWA6/l+SPEzzQQZXhy+d9G4BJwA",
  ),
  aliceListHash: b64("p9mIERtYDncaqAtVT3S/rX1ymmWXHO5b49DvKmRcwOM="),
  rootRotation: b64(
    "AQAAAAAAAAPpAAAAAQAAAAIAAbx8vLVjY3X6HYJDTUZnJNkjd/U7mAaV3UnSbQzhIgWlwvONNNr+QCVh2loKJ46KMlXg/JwuWMAgmWalif0HtjEAAAAAawUn4OvpXrPJgtvEI1eCgcQeWKNnc6kWcFz++ENR8Y2DKiiLHUxons5rhJ7JhOiihKClFA5RYcckmi9OttLgqnkHHw4aqvWBrE6FLx7hyMo1UTObfHXQvVzROFgb0vrnF6PyIyHcEkRGkIg5DOqzi2LacNudJg1KWUKX0W6KF8WxyTkO",
  ),
  newRootPk: b64("wvONNNr+QCVh2loKJ46KMlXg/JwuWMAgmWalif0HtjE="),
  epoch0GroupInfo: b64(
    "AAEABAABAAEYTVAyTUxTMgAAAAAAAACkEREiM0RVZneIAAAAAAAAAAAgqfRM9OGDIS824Xqaan6Xeq74T4rx4MVuSxelcgrpJ0IAQHAAAwkE/wH/AgACAAEABTY1IKEYBDNZ58tF6ouyAefIuUPxNFbApNGxHUNDp4KAifu6AAERbXAtZHMtdjE6AAAAAAAApBH/ASgBAAAAAAAApBEBAQAAAAAAAAAAAAABAAAAAAAAA+kAAAAAAAAAAAAAQoEAAkJZQlcBASCl1YtpgnJlg0wy/7chmlAbswWii/QMz/glIs4m8vlzWyBl6PmwvG6uEkFp8FdvlzYtKVqM9fdwtF4UNXzmR9M+7AABQRQBAAAAAAAAA+kAAAABAAAAAAAAE4kAAAABAQABAAAAAGsFJ6QAAAAAaw5iYLx8vLVjY3X6HYJDTUZnJNkjd/U7mAaV3UnSbQzhIgWlZej5sLxurhJBafBXb5c2LSlajPX3cLReFDV85kfTPuwO5FaEAM8GNTeho91wxIXPZmvEA7NWReYkajDlo1e05Qlp/QaG6XGuPiqzLJdgIHfGwrg4FJ2jJc1qp/ZDz4UNx+ngjsp2gVdDo0lh1GoH8rvSEZbIrXbT9L9AZAWMdw6sRLDOqS2OzfIPy6RbqRZEF45lz7XU+cP+qC4A40iuDgAAAAAAAAABp9mIERtYDncaqAtVT3S/rX1ymmWXHO5b49DvKmRcwOMCAAECAAEE/wH/AgACAAEBAAAAAAAAAAAAAAAA9IZXAECX/wJAkwEAAAAAAAAD6QAAAAEAAAAAAAAAAQAAAABrBSekAAAAAGsfhaQAAQAAAAAAABOJAAAAAWXo+bC8bq4SQWnwV2+XNi0pWoz193C0XhQ1fOZH0z7s2/3clFcCtGK7FRgqlDeW++GgDirmWfR29saWMCxEwPBdGf+D8SOlcl1eo9M1gOv5fkjxM80EGV4cvnfRuAScAEBAwAtZAe33b39YLRFEckfPnjn76kAL3WYFMWRj1HK6Dxa7dZb77GAL5RLe0JEH2Impjcy6f4gMflYlVsMlHHavDgAEISCG2urBvK5TD94lNgitnJCeUxU5qp9frtGOfiSGMQ+faiArQSDbW5Zh03TNeP1STzo86A6U1dBGLLjvX/Yq9DjREAAAAABAQO+dOXTOanhjefjo0LL1EAFVqPyo+YykHu4GNvCzwnd4DSPJFncyGpe15CBfdksLRVBiesMnzVLhqcHIGwczUgU=",
  ),
  epoch0InterimHash: b64("fqL8lkO+BwtEAFCXvdHLc/GVhbpzb8uBHRRrnZ0qY+8="),
  bobKeyPackage: b64(
    "AAEABQABAAEgd8Y57viKfc7t6ODIiCmHjzl4QLowZ0gmfNl2/QP7eg4grt+wgfEc0kMdHWIwTGte4x974wG707V9kswAcc+R+w8gVRVPQgZepaG+oFRjgmviaE65LfksEAAnqrquV8pVQgcAAUEUAQAAAAAAAAPqAAAAAQAAAAAAABOKAAAAAQEAAQAAAABrBSekAAAAAGsOYmBHIbW2MicuZaaN2nrCW0GF+LAZFtsYXBQofbkuK3cPrlUVT0IGXqWhvqBUY4Jr4mhOuS35LBAAJ6q6rlfKVUIHSjR3KvOkVPqv2f3d8uIhWzhcQe4cM7tEyCEJ9oN9Fdw9xQzp4dvhgVa/oJI91BJAd6DYa2cUp1GQnJI5m0gGBGQILAgeF+C3sgZFE7wVHWYFTsxkit1VnAvodYiUGgLrdZiAJxDllYs3Qg2o39AhltIiKCNiebUx3dmgEIW5UggAAAAAAAAAAf6ri7LlC353ZReat3sgU3ZowLJV8Dcy2mOWUcYjH4KQAgABAgABBP8B/wIAAgABAQAAAAAAAAAAAAAAAPSGVwBAl/8CQJMBAAAAAAAAA+oAAAABAAAAAAAAAAEAAAAAawUnpAAAAABrH4WkAAEAAAAAAAATigAAAAFVFU9CBl6lob6gVGOCa+JoTrkt+SwQACequq5XylVCB67SPjwpRncCJGmX8nu66Kua1afqxEirBDUx2agFGrpCeGaa7AC8s4HqZCwYbBFPfi0f0tRQnmZBoAEFVoVZ4gJAQJktbxVwCYEqtGT+CnBi87684m87PZ1w9mEXxX5vNnxv8NtSZSmL0/PjPma7N51vUtIj/FLF8mPd4MCo/ZXRCAUAQEC727lTv6egRZNsjfM1Jkqsy6dcgay8v458IF9aPziLfxhN2A9SkG6KangpkYN6qBVL+0N3MlgmfKzy83XmzhoA",
  ),
  bobKpRef: b64("PFkX6/5BUF3+7addFmy/SuU27zepisBy1Oo9DuN2Od0="),
  commit1: b64(
    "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",
  ),
  commit1Sha256: b64("TceY8e8Nv68qpBpWpJYKIGA330xrh57D7SQw08usp5c="),
  commit1ConfirmedHash: b64("PZjLLRZ+L7FJ7EP6TWAG3BySNu/vMWQoj81sgapwtjY="),
  commit1InterimHash: b64("i8TAD+5lrSfum11DUSDQcg/GMMbwWNvDccTBMeouXqE="),
  externalRemoveProposalRef: b64("IGEtroRKwRwoNuNKoYmz85O1Xp9L0jlSTbuJ1EyGDg/w"),
  externalRemoveProposalBlob: b64(
    "AAEAARhNUDJNTFMyAAAAAAAAAKQRESIzRFVmd4gAAAAAAAAAAQIAAAAAAAIAAwAAAAFAQCmWbt+I2VclR1Uk9Vp+8l9kAnt7i5d5A0/oAslIFxlTj3zPkhOLxSk9tcYhIcBW/5rLRwYIJg7QrEMbf2/9+A8=",
  ),
  commit2: b64(
    "AAEAARhNUDJNTFMyAAAAAAAAAKQRESIzRFVmd4gAAAAAAAAAAQEAAAAAAANAlwEAB0BwAAMJBP8B/wIAAgABAAU2NSChGAQzWefLReqLsgHnyLlD8TRWwKTRsR1DQ6eCgIn7ugABEW1wLWRzLXYxOgAAAAAAAKQR/wEoAQAAAAAAAKQRAQEAAAAAAAAAAAAAAQAAAAAAAAPpAAAAAAAAAAAAAQIgYS2uhErBHCg240qhibPzk7Ven0vSOVJNu4nUTIYOD/ABIP/4eewRvbhvpOLA7XRiGgbqov0laVbVoF1VGIIlIL9/IGXo+bC8bq4SQWnwV2+XNi0pWoz193C0XhQ1fOZH0z7sAAFBFAEAAAAAAAAD6QAAAAEAAAAAAAATiQAAAAEBAAEAAAAAawUnpAAAAABrDmJgvHy8tWNjdfodgkNNRmck2SN39TuYBpXdSdJtDOEiBaVl6PmwvG6uEkFp8FdvlzYtKVqM9fdwtF4UNXzmR9M+7A7kVoQAzwY1N6Gj3XDEhc9ma8QDs1ZF5iRqMOWjV7TlCWn9Bobpca4+KrMsl2Agd8bCuDgUnaMlzWqn9kPPhQ3H6eCOynaBV0OjSWHUagfyu9IRlsitdtP0v0BkBYx3DqxEsM6pLY7N8g/LpFupFkQXjmXPtdT5w/6oLgDjSK4OAAAAAAAAAAGn2YgRG1gOdxqoC1VPdL+tfXKaZZcc7lvj0O8qZFzA4wIAAQIAAQT/Af8CAAIAAQMAQJf/AkCTAQAAAAAAAAPpAAAAAQAAAAAAAAABAAAAAGsFJ6QAAAAAax+FpAABAAAAAAAAE4kAAAABZej5sLxurhJBafBXb5c2LSlajPX3cLReFDV85kfTPuzb/dyUVwK0YrsVGCqUN5b74aAOKuZZ9Hb2xpYwLETA8F0Z/4PxI6VyXV6j0zWA6/l+SPEzzQQZXhy+d9G4BJwAQEDmK0b6O/N8uUctyfWAYX4Hpm/CymZoJGFOnfPemr9rK8sd6aacnLzm9YoHe7pM++cDyJzCeKn4GhXwWv6v9VYKAEBAGA+zKz9R7tq6bg7HHxozvx5NCyBxo21olcH2uPCa4xwIF4mr7/mkdY/XwFDBMh7qbZNtaznYRl1cXmTIzotIBiCh3O7T2kb44F7wKsxtQz/kgvY5QY+6W1121mrjrXyrCiBTIxhDXjrBlEQX7zW/aZ0Oec1Ge9lrifMk1Gom/WznVw==",
  ),
  commit2Sha256: b64("iWQCubEm1aAJ1LzvtzavzslOhdhEYfxd6cP6xXn6l1w="),
  commit2ConfirmedHash: b64("b3Ox9g5a1rkcaxkwFTZicr8OzhPmPa0LKmA8/ZQkBqE="),
  commit2InterimHash: b64("qcYz59FN9saRzWr3RgeLsaT2ST4LIr5PH7xNCQ+j9eU="),
  bobAckAuthHash: b64("qS7LGuGop3OfEfz0qDjttvfRfmOXiXbqvgkd8NrmyeY="),
  bobAckSig: b64(
    "wg6zwb4LBmT2KEkShFX2tpgt/yZHYlZxWvW+/zEeceXAJpMIJoBHSWHZqVkfpOimW2o6IGmHE03BCOkx781HDQ==",
  ),
  bobAppMessage: b64(
    "AAEAAhhNUDJNTFMyAAAAAAAAAKQRESIzRFVmd4gAAAAAAAAAAQEoTVAyQQAAAAAAAKQRAAAAAAAAAAEAAAAAAAATigAAAAAAAAAAAAAAARyuXmiI8A1s9WuWrDQWrBYV7AtXRoitmAHmvgRvQZJSUZ4/6z5HocMtrNBHnbG8K3/HMBedjS0EfhtLSMXOz1d+QeAvQVLpPn15iaJXeYMAYplljW3wqiGzPqGUv4t/hN8jOqaJA33J5A6wZxstUgZs5sJx3c9p2EwIBFQbZy66y8yhuMAgHqy/Mf9BuKQCH6XGIqT0bAAeeyV/9nhegxu25LfgNpVdWU9e/zHUu6/QfDciita9u22QoLbE9cdDEWBIq003l0etMjWGwIk0p6ohZKfKCtLceqlxOe/DrPuOXr5aGA7vk9lKbtZ4vn+07BxXxvn/h08gS+jyi0NjYdSoukJWorNqdvW70jQMd66ETnK4t3U0vKBfH50ODpeu7yS6a/jIkGsWKFO/Ka9IMNsAS2EbIx05EMbxhfYSJzR3SuFdUe73mmxSOk10xwmLeilwfr/o6+ltQazitaQvtKdpadOUpsXwUUbimMd4Wqc0g3a31gp9IXOUbCzixQICx1bxI9SUCynTkf/Al4AaSWkbLkhRPZRw21WIyFNkP0WE3EfTOgYmEAGkoJ5RiFT4DoI=",
  ),
};

describe("mp_wasm MLS Delivery Service Bridge (Spec v3.1) inside Cloudflare workerd", () => {
  it("instantiates real mp_wasm.wasm cleanly and preserves all existing mp_* exports", () => {
    resetWasmInstance();

    // Handle validation + reserved rejection
    expect(wasmValidateHandle("Alice_Dev")).toEqual({ ok: true, normalized: "alice_dev" });
    expect(wasmValidateHandle("admin")).toEqual({ ok: false, reserved: true });

    // Strict pubkey validation (accept real Ed25519 key, reject weak small-order point)
    expect(wasmValidatePubkeyStrict(FIXTURES.aliceRootPk)).toBe(true);
    const weakPk = new Uint8Array(32);
    weakPk[0] = 1;
    expect(wasmValidatePubkeyStrict(weakPk)).toBe(false);

    // Strict Ed25519 signature verification against aliceBinding's root_sig
    const bindPrefix = new TextEncoder().encode("mp-mls-dev-bind-v1:");
    const bindBody = FIXTURES.aliceBinding.subarray(0, 108);
    const bindRootSig = FIXTURES.aliceBinding.subarray(108, 172);
    const bindMsg = new Uint8Array(bindPrefix.byteLength + bindBody.byteLength);
    bindMsg.set(bindPrefix, 0);
    bindMsg.set(bindBody, bindPrefix.byteLength);
    expect(wasmVerifyEd25519Strict(FIXTURES.aliceRootPk, bindRootSig, bindMsg)).toBe(true);
    const badSig = flipByte(bindRootSig, 40, 0x01);
    expect(wasmVerifyEd25519Strict(FIXTURES.aliceRootPk, badSig, bindMsg)).toBe(false);

    // Safety number & corporate relay URL
    const sn = wasmComputeSafetyNumber(1001, FIXTURES.aliceRootPk);
    expect(sn).not.toBeNull();
    expect(sn!.length).toBe(39);
    expect(wasmValidateCorporateRelayUrl("https://relay.example.com")).toBe(true);
    expect(wasmValidateCorporateRelayUrl("https://relay.multiplayer.tech")).toBe(false);

    // Device CWT rejects malformed input without throwing or trapping
    expect(
      wasmVerifyDeviceCwt(FIXTURES.aliceRootPk, null, FIXTURES.nowSec, new Uint8Array([0x01, 0x02])),
    ).toEqual({ ok: false });
  });

  it("verifies MpMlsDeviceBindingV1 (236B), AccountDeviceListV1, and Spec v3.1 RootRotationStmtV1 (219B)", () => {
    expect(FIXTURES.aliceBinding.byteLength).toBe(236);
    expect(FIXTURES.rootRotation.byteLength).toBe(219);

    // Valid binding (both structural and with wall-clock admission gate)
    const bindOk = wasmMlsVerifyDeviceBinding({
      bindingBytes: FIXTURES.aliceBinding,
      nowSec: FIXTURES.nowSec,
    });
    expect(bindOk.ok).toBe(true);
    if (!bindOk.ok) throw new Error("unreachable");
    expect(bindOk.binding.version).toBe(1);
    expect(bindOk.binding.accountId).toBe(1001);
    expect(bindOk.binding.rootGen).toBe(1);
    expect(bindOk.binding.deviceId).toBe(5001);
    expect(bindOk.binding.deviceGen).toBe(1);
    expect(bindOk.binding.clientClass).toBe(1);
    expect(bindOk.binding.agentCapable).toBe(false);
    expect(bindOk.binding.custodyMode).toBe(1);
    expect(bindOk.binding.iatSec).toBe(FIXTURES.iatSec);
    expect(bindOk.binding.expSec).toBe(FIXTURES.expSec);
    expect(bindOk.binding.rootPubkey).toEqual(FIXTURES.aliceRootPk);
    expect(bindOk.binding.mlsSigPubkey).toEqual(FIXTURES.aliceSigPk);

    // Expired at expSec fails wall-clock gate with not_valid_now, but passes structural-only check
    expect(
      wasmMlsVerifyDeviceBinding({ bindingBytes: FIXTURES.aliceBinding, nowSec: FIXTURES.expSec }),
    ).toEqual({ ok: false, code: "not_valid_now" });
    expect(wasmMlsVerifyDeviceBinding({ bindingBytes: FIXTURES.aliceBinding }).ok).toBe(true);

    // Tampered signature S component rejected
    const badBinding = flipByte(FIXTURES.aliceBinding, 150, 0x01);
    expect(wasmMlsVerifyDeviceBinding({ bindingBytes: badBinding })).toEqual({
      ok: false,
      code: "invalid_sig",
    });

    // Truncated binding rejected
    expect(
      wasmMlsVerifyDeviceBinding({ bindingBytes: FIXTURES.aliceBinding.subarray(0, 235) }),
    ).toEqual({
      ok: false,
      code: "invalid_codec",
    });

    // AccountDeviceListV1 round-trip + listHash byte-for-byte match
    const listOk = wasmMlsVerifyDeviceList({
      expectedRootPubkey: FIXTURES.aliceRootPk,
      listBytes: FIXTURES.aliceDeviceList,
      nowSec: FIXTURES.nowSec,
    });
    expect(listOk.ok).toBe(true);
    if (!listOk.ok) throw new Error("unreachable");
    expect(listOk.list.accountId).toBe(1001);
    expect(listOk.list.listVersion).toBe(1);
    expect(listOk.list.listHash).toEqual(FIXTURES.aliceListHash);
    expect(listOk.list.entries).toHaveLength(1);
    expect(listOk.list.entries[0]).toEqual({
      deviceId: 5001,
      deviceGen: 1,
      mlsSigPubkey: FIXTURES.aliceSigPk,
    });

    // Wrong root pubkey rejected
    expect(
      wasmMlsVerifyDeviceList({
        expectedRootPubkey: FIXTURES.dsPubkey,
        listBytes: FIXTURES.aliceDeviceList,
      }),
    ).toEqual({ ok: false, code: "invalid_sig" });

    // Spec v3.1 RootRotationStmtV1 (219 B, including oldCustodyMode & rotatedAtSec)
    const rotOk = wasmMlsVerifyRootRotation(FIXTURES.rootRotation);
    expect(rotOk.ok).toBe(true);
    if (!rotOk.ok) throw new Error("unreachable");
    expect(rotOk.rotation.version).toBe(1);
    expect(rotOk.rotation.accountId).toBe(1001);
    expect(rotOk.rotation.oldRootGen).toBe(1);
    expect(rotOk.rotation.newRootGen).toBe(2);
    expect(rotOk.rotation.oldCustodyMode).toBe(0);
    expect(rotOk.rotation.newCustodyMode).toBe(1);
    expect(rotOk.rotation.oldRootPubkey).toEqual(FIXTURES.aliceRootPk);
    expect(rotOk.rotation.newRootPubkey).toEqual(FIXTURES.newRootPk);
    expect(rotOk.rotation.rotatedAtSec).toBe(FIXTURES.nowSec);

    const badRot = flipByte(FIXTURES.rootRotation, FIXTURES.rootRotation.byteLength - 1, 0x01);
    expect(wasmMlsVerifyRootRotation(badRot)).toEqual({ ok: false, code: "invalid_sig" });
    // Legacy 210-byte rotation rejected cleanly
    expect(wasmMlsVerifyRootRotation(FIXTURES.rootRotation.subarray(0, 210))).toEqual({
      ok: false,
      code: "invalid_codec",
    });
  });

  it("executes full stateless Spec v3.1 MpMlsPublicDs lifecycle across WASM reloads inside workerd", () => {
    // 1. Epoch-0 bootstrap (empty 0-byte confirmed_transcript_hash, NO dsPrivkey stored in Snapshot v2!)
    const init = wasmMlsDsInitPublicGroup({
      partyId: FIXTURES.partyId,
      expectedGroupId: FIXTURES.groupId,
      dsPubkey: FIXTURES.dsPubkey,
      groupInfoBytes: FIXTURES.epoch0GroupInfo,
    });
    expect(init.ok).toBe(true);
    if (!init.ok) throw new Error("unreachable");
    expect(init.epoch).toBe(0);
    expect(init.confirmedTranscriptHash.byteLength).toBe(0);
    expect(init.interimTranscriptHash).toEqual(FIXTURES.epoch0InterimHash);
    expect(init.members).toEqual([
      {
        leafIndex: 0,
        accountId: 1001,
        deviceId: 5001,
        deviceGen: 1,
        clientClass: 1,
        agentCapable: false,
        custodyMode: 1,
        mlsSigPubkey: FIXTURES.aliceSigPk,
      },
    ]);
    const pgBlobEpoch0 = init.publicGroupBlob;
    expect(pgBlobEpoch0.byteLength).toBeGreaterThan(64);
    expect(containsSubsequence(pgBlobEpoch0, FIXTURES.dsPrivkey)).toBe(false);

    // Reject wrong partyId on bootstrap
    expect(
      wasmMlsDsInitPublicGroup({
        partyId: FIXTURES.partyId + 1,
        expectedGroupId: FIXTURES.groupId,
        dsPubkey: FIXTURES.dsPubkey,
        groupInfoBytes: FIXTURES.epoch0GroupInfo,
      }),
    ).toEqual({ ok: false, code: "invalid_codec" });

    // Force complete WASM re-instantiation to prove zero in-WASM mutable state across calls!
    resetWasmInstance();

    // 2. Validate Bob's KeyPackage (including 0xFF02 AccountDeviceListV1 leaf extension)
    const kpCheck = wasmMlsDsValidateKeyPackage({
      publicGroupBlob: pgBlobEpoch0,
      keyPackageBytes: FIXTURES.bobKeyPackage,
      nowSec: FIXTURES.nowSec,
    });
    expect(kpCheck.ok).toBe(true);
    if (!kpCheck.ok) throw new Error("unreachable");
    expect(kpCheck.kpRef).toEqual(FIXTURES.bobKpRef);
    expect(kpCheck.accountId).toBe(1002);
    expect(kpCheck.deviceId).toBe(5002);
    expect(kpCheck.mlsSigPubkey).toEqual(FIXTURES.bobSigPk);

    // Reject Bob's KeyPackage after binding expiry
    expect(
      wasmMlsDsValidateKeyPackage({
        publicGroupBlob: pgBlobEpoch0,
        keyPackageBytes: FIXTURES.bobKeyPackage,
        nowSec: FIXTURES.expSec,
      }),
    ).toEqual({ ok: false, code: "not_valid_now" });

    // 3. Verify Commit 1 (Alice adds Bob: epoch 0 -> 1) with wall-clock nowSec checks
    // Reject spoofed committerDeviceId
    expect(
      wasmMlsDsVerifyCommit({
        publicGroupBlob: pgBlobEpoch0,
        committerDeviceId: 5002,
        commitBytes: FIXTURES.commit1,
        nowSec: FIXTURES.nowSec,
      }),
    ).toEqual({ ok: false, code: "policy_rejected" });

    // Reject Add commit when wall-clock nowSec >= binding expSec!
    expect(
      wasmMlsDsVerifyCommit({
        publicGroupBlob: pgBlobEpoch0,
        committerDeviceId: 5001,
        commitBytes: FIXTURES.commit1,
        nowSec: FIXTURES.expSec,
      }),
    ).toEqual({ ok: false, code: "not_valid_now" });

    const c1 = wasmMlsDsVerifyCommit({
      publicGroupBlob: pgBlobEpoch0,
      committerDeviceId: 5001,
      commitBytes: FIXTURES.commit1,
      nowSec: FIXTURES.nowSec,
    });
    expect(c1.ok).toBe(true);
    if (!c1.ok) throw new Error("unreachable");
    expect(c1.parentEpoch).toBe(0);
    expect(c1.newEpoch).toBe(1);
    expect(c1.commitSha256).toEqual(FIXTURES.commit1Sha256);
    expect(c1.confirmedTranscriptHash).toEqual(FIXTURES.commit1ConfirmedHash);
    expect(c1.interimTranscriptHash).toEqual(FIXTURES.commit1InterimHash);
    expect(c1.mlsRekeyRequired).toBe(false);
    expect(c1.members.map((m) => [m.leafIndex, m.accountId, m.deviceId])).toEqual([
      [0, 1001, 5001],
      [1, 1002, 5002],
    ]);
    const pgBlobEpoch1 = c1.nextPublicGroupBlob;

    // 4. Inspect Bob's encrypted epoch-1 application message AAD + exact 512B bucket
    const appAad = wasmMlsDsInspectAppAad({
      mlsMessageBytes: FIXTURES.bobAppMessage,
      expectedGroupId: FIXTURES.groupId,
    });
    expect(appAad).toEqual({
      ok: true,
      groupId: FIXTURES.groupId,
      partyId: FIXTURES.partyId,
      mlsEpoch: 1,
      senderDeviceId: 5002,
      deviceEpochSeq: 0,
      msgClass: 1,
      wireBucketLen: 512,
    });

    // Reject wrong expectedGroupId and non-bucket wire length
    const wrongGid = flipByte(FIXTURES.groupId, 23, 0xff);
    expect(
      wasmMlsDsInspectAppAad({
        mlsMessageBytes: FIXTURES.bobAppMessage,
        expectedGroupId: wrongGid,
      }),
    ).toEqual({ ok: false, code: "policy_rejected" });
    expect(
      wasmMlsDsInspectAppAad({
        mlsMessageBytes: FIXTURES.bobAppMessage.subarray(0, 511),
      }),
    ).toEqual({ ok: false, code: "invalid_codec" });

    // Force another full WASM re-instantiation before External Remove!
    resetWasmInstance();

    // 5. Sign DS External Remove proposal for Bob (leaf 1) inside workerd using explicit dsPrivkey
    // Missing dsPrivkey fails closed with bad_input
    expect(
      wasmMlsDsSignExternalRemove({
        publicGroupBlob: pgBlobEpoch1,
        targetLeafIndex: 1,
      }),
    ).toEqual({ ok: false, code: "bad_input" });

    // Wrong dsPrivkey fails closed with weak_key (InvalidPublicKey mismatch)
    expect(
      wasmMlsDsSignExternalRemove({
        publicGroupBlob: pgBlobEpoch1,
        targetLeafIndex: 1,
        dsPrivkey: new Uint8Array(32).fill(0xee),
      }),
    ).toEqual({ ok: false, code: "weak_key" });

    const extRem = wasmMlsDsSignExternalRemove({
      publicGroupBlob: pgBlobEpoch1,
      targetLeafIndex: 1,
      dsPrivkey: FIXTURES.dsPrivkey,
    });
    expect(extRem.ok).toBe(true);
    if (!extRem.ok) throw new Error("unreachable");
    expect(extRem.epoch).toBe(1);
    expect(extRem.proposalRef).toEqual(FIXTURES.externalRemoveProposalRef);
    expect(extRem.proposalBlob).toEqual(FIXTURES.externalRemoveProposalBlob);
    expect(containsSubsequence(extRem.updatedPublicGroupBlob, FIXTURES.dsPrivkey)).toBe(false);

    // Reject non-existent leaf index
    expect(
      wasmMlsDsSignExternalRemove({
        publicGroupBlob: pgBlobEpoch1,
        targetLeafIndex: 99,
        dsPrivkey: FIXTURES.dsPrivkey,
      }),
    ).toEqual({ ok: false, code: "policy_rejected" });

    // 6. Verify Commit 2 (Alice commits DS External Remove + invite_epoch bump: epoch 1 -> 2)
    // Against pgBlobEpoch1 WITHOUT the External Remove queued, must fail!
    expect(
      wasmMlsDsVerifyCommit({
        publicGroupBlob: pgBlobEpoch1,
        committerDeviceId: 5001,
        commitBytes: FIXTURES.commit2,
        nowSec: FIXTURES.nowSec,
      }).ok,
    ).toBe(false);

    // Against extRem.updatedPublicGroupBlob (produced by workerd!), must succeed byte-for-byte!
    const c2 = wasmMlsDsVerifyCommit({
      publicGroupBlob: extRem.updatedPublicGroupBlob,
      committerDeviceId: 5001,
      commitBytes: FIXTURES.commit2,
      nowSec: FIXTURES.nowSec,
    });
    expect(c2.ok).toBe(true);
    if (!c2.ok) throw new Error("unreachable");
    expect(c2.parentEpoch).toBe(1);
    expect(c2.newEpoch).toBe(2);
    expect(c2.commitSha256).toEqual(FIXTURES.commit2Sha256);
    expect(c2.confirmedTranscriptHash).toEqual(FIXTURES.commit2ConfirmedHash);
    expect(c2.interimTranscriptHash).toEqual(FIXTURES.commit2InterimHash);
    expect(c2.mlsRekeyRequired).toBe(false);
    expect(c2.members.map((m) => [m.leafIndex, m.accountId, m.deviceId])).toEqual([
      [0, 1001, 5001],
    ]);

    // 7. Verify Bob's signed CommitAckV1 ("mp-mls-ack-v1:") against epoch-1 PublicGroup snapshot
    const ackOk = wasmMlsDsVerifyCommitAck({
      publicGroupBlob: pgBlobEpoch1,
      expectedGroupId: FIXTURES.groupId,
      expectedParentEpoch: 1,
      expectedTargetEpoch: 2,
      expectedCommitSha256: FIXTURES.commit2Sha256,
      accountId: 1002,
      deviceId: 5002,
      status: 1,
      epochAuthHash: FIXTURES.bobAckAuthHash,
      ackSig: FIXTURES.bobAckSig,
    });
    expect(ackOk).toEqual({
      ok: true,
      leafIndex: 1,
      status: 1,
      mlsSigPubkey: FIXTURES.bobSigPk,
    });

    // Tampered ack signature rejected
    const badAckSig = flipByte(FIXTURES.bobAckSig, 63, 0xff);
    expect(
      wasmMlsDsVerifyCommitAck({
        publicGroupBlob: pgBlobEpoch1,
        expectedGroupId: FIXTURES.groupId,
        expectedParentEpoch: 1,
        expectedTargetEpoch: 2,
        expectedCommitSha256: FIXTURES.commit2Sha256,
        accountId: 1002,
        deviceId: 5002,
        status: 1,
        epochAuthHash: FIXTURES.bobAckAuthHash,
        ackSig: badAckSig,
      }),
    ).toEqual({ ok: false, code: "invalid_sig" });

    // Unknown deviceId rejected
    expect(
      wasmMlsDsVerifyCommitAck({
        publicGroupBlob: pgBlobEpoch1,
        expectedGroupId: FIXTURES.groupId,
        expectedParentEpoch: 1,
        expectedTargetEpoch: 2,
        expectedCommitSha256: FIXTURES.commit2Sha256,
        accountId: 1002,
        deviceId: 9999,
        status: 1,
        epochAuthHash: FIXTURES.bobAckAuthHash,
        ackSig: FIXTURES.bobAckSig,
      }),
    ).toEqual({ ok: false, code: "invalid_sig" });

    // OK ack missing epochAuthHash rejected
    expect(
      wasmMlsDsVerifyCommitAck({
        publicGroupBlob: pgBlobEpoch1,
        expectedGroupId: FIXTURES.groupId,
        expectedParentEpoch: 1,
        expectedTargetEpoch: 2,
        expectedCommitSha256: FIXTURES.commit2Sha256,
        accountId: 1002,
        deviceId: 5002,
        status: 1,
        epochAuthHash: null,
        ackSig: FIXTURES.bobAckSig,
      }),
    ).toEqual({ ok: false, code: "invalid_sig" });
  });
});
