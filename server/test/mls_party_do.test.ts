import { env, runInDurableObject } from "cloudflare:test";
import { beforeAll, describe, expect, it } from "vitest";
import {
  base64ToBytes,
  bytesToBase64,
  bytesToBase64Url,
  randomGlobalId,
  sha256,
  toUint8Array,
} from "../src/binary";
import {
  deriveHkdfAesGcmKey,
  generateCloudEd25519Keypair,
  hashWsTicketToken,
  importEd25519Seed,
  isDevFallbackKekAllowed,
  makeDefaultMp2Endpoint,
  mintServerDeviceCwt,
} from "../src/cloud_crypto";
import apiWorker from "../src/index";
import { offboardOrgMember } from "../src/org_service";
import type { Env } from "../src/types";

const AUTHORITY = "api.multiplayer.tech";
const textEnc = new TextEncoder();

function b64(s: string): Uint8Array {
  const bytes = base64ToBytes(s);
  if (!bytes) throw new Error("invalid fixture b64");
  return bytes;
}

async function seedFixtureDsKey(
  partyStub: DurableObjectStub<import("../src/party_do").PartyDO>,
  partyId: number,
  dsPrivkey = MLS_FIXTURES.dsPrivkey,
  dsPubkey = MLS_FIXTURES.dsPubkey,
): Promise<void> {
  const key = await deriveHkdfAesGcmKey(
    env.CLOUD_ACCOUNT_KEK,
    "mp-mls-ds-privkey-v1",
    isDevFallbackKekAllowed(env as Env),
  );
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const aad = textEnc.encode(`mp-mls-ds-key-v1:${partyId}`);
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
      key,
      dsPrivkey,
    ),
  );
  const wrapped = new Uint8Array(12 + ct.byteLength);
  wrapped.set(iv, 0);
  wrapped.set(ct, 12);
  await runInDurableObject(partyStub, async (_inst, state) => {
    state.storage.sql.exec(
      `INSERT INTO party_mls_ds_key (id, party_ds_pubkey, party_ds_privkey_enc)
       VALUES (1, ?, ?)
       ON CONFLICT(id) DO UPDATE SET
         party_ds_pubkey = excluded.party_ds_pubkey,
         party_ds_privkey_enc = excluded.party_ds_privkey_enc`,
      dsPubkey,
      wrapped,
    );
  });
}

// Cryptographic Spec v3.1 test vectors generated natively by `crates/mp-mls` (`openmls = "=0.9.2"`).
const MLS_FIXTURES = {
  nowSec: 1795787818,
  iatSec: 1795784218,
  expSec: 1797515818,
  partyId: 42001,
  groupId: b64("TVAyTUxTMgAAAAAAAACkEREiM0RVZneI"),
  dsPrivkey: b64("1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dXV1dU="),
  dsPubkey: b64("oRgEM1nny0Xqi7IB58i5Q/E0VsCk0bEdQ0OngoCJ+7o="),
  aliceRootPk: b64("0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc="),
  aliceBinding: b64("AQAAAAAAAAPpAAAAAQAAAAAAABOJAAAAAQEAAQAAAABrCX4aAAAAAGsj6irQSrIydCu0qzoTaL1GFeTm0CJKtxoBa6+FIKMyyXeHN4hLiFf06qFhPGFQTbNNS+rzRlF6DjHePN3U2bQgHZ0LNGpSVdyFW5+wdUt+49YaG5DEVsY241YCvrHXN1uwzL7C895x7V2CqUTea+tbC4CMPSRHezgttbSlvsCE7JJYDiBKT3VpDGy2Pj+75csCEAnAiVzFh07yWNJJ+7sTTPeZiLAHbXbtw+9a8Koimy/a6sXPfIJ81613lN1D6Mb89Qc="),
  aliceDeviceList: b64("AQAAAAAAAAPpAAAAAQAAAAAAAAABAAAAAGsJfhoAAAAAaypzmgABAAAAAAAAE4kAAAABiEuIV/TqoWE8YVBNs01L6vNGUXoOMd483dTZtCAdnQv8CpxHbloThncZ3JBfQ1ryrzoRTfrhTSxmh/1kivs9okn2lk1Qw/Uo8UUulYBpBzf7ARhDUyOcJSolJl8MuMMK"),
  rootRotation: b64("AQAAAAAAAAPpAAAAAQAAAAIBAdBKsjJ0K7SrOhNovUYV5ObQIkq3GgFrr4UgozLJd4c3My6+jSfLcyOzpAHBwTtd1kvMwOEOzaHCtdEaA3eaheUAAAAAawmMKomJ5DbUJpqpPx6NzuEyrJ0bfMIM8lHGIDOZzoQKg5NtgKzCgMiBlZbFLftRac88inkKTBT84UKTcrK3DQ4VSQW3piD3ElhCXhMoPzMD25mZhimJ17e7QcZopp7JNwSXZzgy8WUJ+JB2gHAcRN+efyUKvt+XC039VFnHz2bOLmgD"),
  newRootPk: b64("My6+jSfLcyOzpAHBwTtd1kvMwOEOzaHCtdEaA3eaheU="),
  epoch0GroupInfo: b64("AAEABAABAAEYTVAyTUxTMgAAAAAAAACkEREiM0RVZneIAAAAAAAAAAAg0pflFt44BQxVMhR69fU7AlTz0WsYnO52sMmFRDMnwosAQHAAAwkE/wH/AgACAAEABTY1IKEYBDNZ58tF6ouyAefIuUPxNFbApNGxHUNDp4KAifu6AAERbXAtZHMtdjE6AAAAAAAApBH/ASgBAAAAAAAApBEBAQAAAAAAAAAAAAABAAAAAAAAA+kAAAAAAAAAAAAAQoEAAkJZQlcBASA4SKnOwq01FnZaQjQKVU5Ca7Xqq41ipoSD4lAHd0yPBSCIS4hX9OqhYTxhUE2zTUvq80ZReg4x3jzd1Nm0IB2dCwABQRQBAAAAAAAAA+kAAAABAAAAAAAAE4kAAAABAQABAAAAAGsJfhoAAAAAayPqKtBKsjJ0K7SrOhNovUYV5ObQIkq3GgFrr4UgozLJd4c3iEuIV/TqoWE8YVBNs01L6vNGUXoOMd483dTZtCAdnQs0alJV3IVbn7B1S37j1hobkMRWxjbjVgK+sdc3W7DMvsLz3nHtXYKpRN5r61sLgIw9JEd7OC21tKW+wITsklgOIEpPdWkMbLY+P7vlywIQCcCJXMWHTvJY0kn7uxNM95mIsAdtdu3D71rwqiKbL9rqxc98gnzXrXeU3UPoxvz1BwAAAAAAAAABGj9zG0KLI9OB1ONnr5JUxHbPPKjSMkZuYoq5PcWVmc4CAAECAAEE/wH/AgACAAEBAAAAAAAAAAAAAAAA9IZXAECX/wJAkwEAAAAAAAAD6QAAAAEAAAAAAAAAAQAAAABrCX4aAAAAAGsqc5oAAQAAAAAAABOJAAAAAYhLiFf06qFhPGFQTbNNS+rzRlF6DjHePN3U2bQgHZ0L/AqcR25aE4Z3GdyQX0Na8q86EU364U0sZof9ZIr7PaJJ9pZNUMP1KPFFLpWAaQc3+wEYQ1MjnCUqJSZfDLjDCkBA9vGQO1/Wy59lHgK8qP+usMowhiha//p2XvbamNBulNzxTWCnDkekkzIbYxdCrHjbDjz5rnhpmDwF7TuTwhFDDAAEISBug8rGqfF5imZesJ90B/VbctiCuhQgOdU06r+B75tscCDTs6TypByvh6xIu/H4tbI7ivgOSt5rK0h+jtQYjRCS/AAAAABAQLkAb2mXseodLBinA8aVRMYX1DbW0sOnwNtI1cVsBccadoxfHGptgIH78c3lepvRbHUwLFyDDIPkLn2g2ywtvAA="),
  serverInviteToken: b64("c8pzc8F0j93novCInmQNLn9gZ5Qx/V9S+Scmn29S12I="),
  bobKeyPackage: b64("AAEABQABAAEgvi37D+kO1VwMNT5JoPIRvCsnO16mFGt1O+cXsaRlgU0gAuCMVXb5ZY44psjeEXkaPSWQLhF4LHQv/wcO/73bJH4goJql9HpnWYAv+VX43C0qFKXJnSO+l/hkEn/5ODRVpPAAAUEUAQAAAAAAAAPqAAAAAQAAAAAAABOKAAAAAQEAAQAAAABrCX4aAAAAAGsj6iogQEDjZMEPK+ycH+UAoc1MJHyJ1lCgHtfoLKuoZ4d8IaCapfR6Z1mAL/lV+NwtKhSlyZ0jvpf4ZBJ/+Tg0VaTw66mFet9D+FWD6qT5U70m+JaNfwXA3dMUl4DesvRW+S9jdidis43tSCI09rK8QeNia7OEyVpZwgobQjymXJVkCTFAH5bzsiBZ64UAjAeBmy1PHG9apr+C3uw8yKI/gTz0D93/qaoOB8pJgwWKpcUtuaPieCTzkmeroaYA5iTWIQwAAAAAAAAAAX+PYMV/ZQ9LpiZVGwDQMu3XNDEpCIr2Yy4bVltl9ZeaAgABAgABBP8B/wIAAgABAQAAAAAAAAAAAAAAAPSGVwBAl/8CQJMBAAAAAAAAA+oAAAABAAAAAAAAAAEAAAAAawl+GgAAAABrKnOaAAEAAAAAAAATigAAAAGgmqX0emdZgC/5VfjcLSoUpcmdI76X+GQSf/k4NFWk8CgDz/9+E12hEj8CEWeUmnroDTrfv4xU7mZyUwa8kvhK/VlOzRCnvN337vznjwvbnj2bxrtuRc8OD02YRJCgowFAQMWeod3/W7KCZ4edSwCwPgCYSe8Teqi+t+7sbsBWXWWTiA+u1QuiQW6QJxcgZvsHvEOhQ1Gc5Hs3nuDbsS7Hug4AQEDV+lty/kLKar6BD/yUjFz02LuLI4H41eDIK+Rl+smo7zNKlE5Cu5zS20AEiLU1p+0lEKRfGL32kF8qwB3m4WIE"),
  bobKpRef: b64("0bb7tAhtkLJx6zcSIqGK5ng0dCeVBzxYoPkfCgpGuUY="),
  bobJoinProof: b64("5Swe5RvEGituH5w2fLQz0fARqAzxCtVG5+9QL8l99Ew="),
  commit1: b64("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"),
  welcome1: b64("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"),
  welcomeAuth1: b64("AU1QMk1MUzIAAAAAAAAApBERIjNEVWZ3iAAAAAAAAAABAAAAAAAAAE0AAAAAAAAAANG2+7QIbZCyces3EiKhiuZ4NHQnlQc8WKD5HwoKRrlGoKIAxNg/1Xepb5q+nl2g8y2GoypbVItTZDMtdzptI4m/o4eYYj1aqjYh+cvXQUMlM9wvBelxN01TleEoRVxcOuu8xytqKsLYWOysWaeAZI05ogIxn+RxqiYNDeenqAdr"),
  bobAppSeq0: b64("AAEAAhhNUDJNTFMyAAAAAAAAAKQRESIzRFVmd4gAAAAAAAAAAQEoTVAyQQAAAAAAAKQRAAAAAAAAAAEAAAAAAAATigAAAAAAAAAAAAAAARwY7x0mjGFM5hZVPEA2SN07kduAFfYidQeTKellQZILEOkT5XpRsZFuFfolOaTdyNc30JcKDFVIzdZgESrVYal4sjV+5lKN47yNf1Yun9VXgWkx9GemZHLO7uxKU2AMqes7Ju+iLMjVyxQjfCHVinxyXP4Ykc7cEmDySCLulL9hjoodS6K3/r+LjAccnLivWq85RIOa9S8OTTOCE+xoHhAKGW+bHFBjsonzcMimzPiNj1ziVXYW1Vgd8AyuJ2l4UM8b6gsdXURVVGDNVREo8QfPaiHF+F0Lv1foX7nGG6qesMO51ybBQ3XFapEb/prcHdejHMKS1ksD++9REqXYNHIee6GK1Bjm7bwqVBysZo4kNZDFc1pktnVh1Hu2awDQWhKyQAV2yvEOhagPbz8otYGbc4xWG9Gy7H5nhSKvT/7D2pdkqxFihmudlm1v3cw8fUAhX9U2mbn5AXx49vBIMB00xzauzM4kf7y9d/uZz9PdWBry6I4RJByvINWvjan0z0ubFydbcV6cCo6+agTAuvRuJrDSTWg7+H+sgd20gh4v7Cl0yVg50ZtxzOR/8bxzeqg="),
  bobAppSeq1: b64("AAEAAhhNUDJNTFMyAAAAAAAAAKQRESIzRFVmd4gAAAAAAAAAAQEoTVAyQQAAAAAAAKQRAAAAAAAAAAEAAAAAAAATigAAAAAAAAABAAAAARzWeBhp5uHO515bk+UyVCLMa2uEr7TsUCvZcjvAQZLIIAQsjfHn4f+0ciLDllgx3VXf7Iz5WJ72eqk7BQyq5UMxeqp3kwuWLMAVGf8n6lAmLheYybTxVXoIoU/RPqQgF9rFODi/UV2zPccjjbbrRu01b1CtFLRYiFDAH0LcmXbwzKeQehf6Rku6jGH+XxqnhWLkxcDmwp4DEeuRewJnkWQyxJo3ZHxzte/0Ww3x6E2dutxo71ZXcX4+EH5xlDMZZTzXkKxefpZen74ZhmWWosivBY89FEPoUafRq7Jt5yNB0bq2Q5OF/QL0ogXnaKVZPUal1ojXJGaKacbesK9FuuVNlKaR3nLqnHRFlHMOsFNaIm6/otgGYUmLA7Y0IngizFZrd2FL3a8gwL4UdtBG2FjfexXYc9CmQEMESBPRZEW5rHUm8wryxXOGg2QT2sVbiXGYbS8B69bom3AO19Fq6BQ4HCgjxit7yJtKIQnSuXrmayDmo7VNq03Zvr64hsXTJ0R92hHD0KLkn+Z2KQLE/lI3YjvVz+ubQJm3LOiy0JzIEXlCcBK1Xr1pDspj7DScc4w="),
  bobEphSeq2: b64("AAEAAhhNUDJNTFMyAAAAAAAAAKQRESIzRFVmd4gAAAAAAAAAAQEoTVAyQQAAAAAAAKQRAAAAAAAAAAEAAAAAAAATigAAAAAAAAACAAAAAxwGDOKaTzAOqNSJm8ft+rGsfHGo8bo3qBPRGhZKQZJr1a/HoMTwALJ00twkVw9eQpFn3hovh9u0ee4dnB3N4zGOBgCvbCr17/Qkw4diEv83V+gVOiFyn6lom8IjZQFq5/N7PtVOl3q96+zLejUJX3BCY20Pq5cpDlokL8fiX5EiO9rXvFQID67ItoT+HjsW1RvFKjyMHa5DS1LutYd/S3sgy/TyzNgvKOIQCkpLuGzFfr5DSHqr8plfCPrvwDGjnCDBfU6jOoIbkRmG7REcD/0mp/gZygxHm/vQR02XvoyX9Ewoc7keN+fDaYQb/bVC2uQfPmeDXfmGMevs9uZh8rHxLFqgZSW4BRZJIDtTRN3Mh7F1y6iS2KN2brqT6JhJA7RulPzXhCDX2zrjYRv5U0ufSkePcnS3ivOkgoIwaoF3Kawawmx4kKR77X5Tmsmj28XlBTvMk8o47SBtDReQCZ7M0b0HPMhGmyFkzPKiuxBaeiMVK5gR7x/L0qO7YVFGKmKcFj1NcLmq+8t5kQauyHjrM5SIddHVPWDS3jIcEZmNV64SjDdu3XkQ8nKoIvFYhIw="),
  carolKeyPackage: b64("AAEABQABAAEgwqAVG0atl7CgvzW4RlXE6PPFYBDXv6hNZ8DmpZLY/Rgg1UM1Tag8tn+xwma71yzshHMoerZ1p2mZczVELZvxdx4gdPhc2jTRwnxGIUhHMekVecPZxs/A2UsoGqEekWIFiqkAAUEUAQAAAAAAAAPrAAAAAQAAAAAAABOLAAAAAQEAAQAAAABrCX4aAAAAAGsj6ipmzWCLkouI5Q4O/qoz+vHEPO/gcpSwuH6f4Kumo892M3T4XNo00cJ8RiFIRzHpFXnD2cbPwNlLKBqhHpFiBYqpZU9vwDFjIiWCLKa6ZNK/CCpSiR786AOkihEMYtGpoqJXT4+uUlzkFq219BYKb4UufIdMCB/oVsL1CiP8cJuQDh4yzGBm2Xkab5kAjIEV+WqRJd3z7nw2m/r+iEZLURL+BZrW/q3QC/Lm5BlZBB8Rtp5+yfBF3dciD6U3bEDeJAQAAAAAAAAAAZpUekNvkgJCv9nHkf7K2nzvV445WKXAl00Wb/mL+APxAgABAgABBP8B/wIAAgABAQAAAAAAAAAAAAAAAPSGVwBAl/8CQJMBAAAAAAAAA+sAAAABAAAAAAAAAAEAAAAAawl+GgAAAABrKnOaAAEAAAAAAAATiwAAAAF0+FzaNNHCfEYhSEcx6RV5w9nGz8DZSygaoR6RYgWKqSEtNcExpA8vlpVZ5Z2OkgT5CTBCmT6LKraHXGJwWKiVNGlo7nRfOvRnudBSrUnGZWaTj5ZhKT6qYM+EqVZDtw1AQC7+5RQ1p2Fe/oqVClhGGlY6CFJbRUcBBXqfwt/nY369laQbHiyBpVE3VtPIOggP64VpHXmqmDZyW1FuBXS2ZAcAQEBgViIFRNw+SsLsLVuUNCMPYPR/AD/WtkXFZBhVmGwBxUYn46ehzRxBfmcQz7KC4ojs9Wua/Xd1bBORXjrYq04A"),
  carolKpRef: b64("wVGZIEm+GtToLb13gNjgHQh6J3xRDt6JwxLSq0bWbyw="),
  commitAddCarol: b64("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"),
  commitAddCarolSha: b64("2ExIw3ZJlTDRLwweJqMAa+cpY1RmPU0lflIWdvIsUwU="),
  welcomeCarol: b64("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"),
  welcomeAuthCarol: b64("AU1QMk1MUzIAAAAAAAAApBERIjNEVWZ3iAAAAAAAAAACAAAAAAAAAE0AAAAAAAAAAMFRmSBJvhrU6C29d4DY4B0Ieid8UQ7eicMS0qtG1m8sHGOcnGDrrNMNAVpHNME1QiwfbI+P+YQOKYnihqadQyll1Bqd/38wsxWi884LS71npBuTX4xem526jvrs5oXK4FMh5voR+6zOb/f/ZpXw2b4+YFfXLSUQDCXCSQqCvAJC"),
  bobAckOkAuthHash: b64("pkY72RfzOn7j+YgwgJtncP0cehc+dYu9xDKb5Asmhyw="),
  bobAckOkSig: b64("a2n+61PEeKZmaAaX7kNxcPNL2W7Z7SY5ocyF2iD5g43TAeAtBKFnVRM7JGAT0mjaIQj0wMMfDmkhfb1apVw1AA=="),
  bobAckRejectSig: b64("7JAcRUz59xXzdhuwQ3TNjp+bMwOL8nNsdRErihwHZLBaaFdFvLjFqtW5BjJ7zQM6C2SuGvxVnJXP+T1Z7w3gCQ=="),
  extRemRef: b64("IGEtroRKwRwoNuNKoYmz85O1Xp9L0jlSTbuJ1EyGDg/w"),
  extRemBlob: b64("AAEAARhNUDJNTFMyAAAAAAAAAKQRESIzRFVmd4gAAAAAAAAAAQIAAAAAAAIAAwAAAAFAQCmWbt+I2VclR1Uk9Vp+8l9kAnt7i5d5A0/oAslIFxlTj3zPkhOLxSk9tcYhIcBW/5rLRwYIJg7QrEMbf2/9+A8="),
  commitRemBob: b64("AAEAARhNUDJNTFMyAAAAAAAAAKQRESIzRFVmd4gAAAAAAAAAAQEAAAAAAANAlwEAB0BwAAMJBP8B/wIAAgABAAU2NSChGAQzWefLReqLsgHnyLlD8TRWwKTRsR1DQ6eCgIn7ugABEW1wLWRzLXYxOgAAAAAAAKQR/wEoAQAAAAAAAKQRAQEAAAAAAAAAAAAAAQAAAAAAAAPpAAAAAAAAAAAAAQIgYS2uhErBHCg240qhibPzk7Ven0vSOVJNu4nUTIYOD/ABIPH/TXfepHqhbjTs7ylp7MJ15fO0CQ1JoRDw0XisaKFRIIhLiFf06qFhPGFQTbNNS+rzRlF6DjHePN3U2bQgHZ0LAAFBFAEAAAAAAAAD6QAAAAEAAAAAAAATiQAAAAEBAAEAAAAAawl+GgAAAABrI+oq0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzeIS4hX9OqhYTxhUE2zTUvq80ZReg4x3jzd1Nm0IB2dCzRqUlXchVufsHVLfuPWGhuQxFbGNuNWAr6x1zdbsMy+wvPece1dgqlE3mvrWwuAjD0kR3s4LbW0pb7AhOySWA4gSk91aQxstj4/u+XLAhAJwIlcxYdO8ljSSfu7E0z3mYiwB2127cPvWvCqIpsv2urFz3yCfNetd5TdQ+jG/PUHAAAAAAAAAAEaP3MbQosj04HU42evklTEds88qNIyRm5iirk9xZWZzgIAAQIAAQT/Af8CAAIAAQMAQJf/AkCTAQAAAAAAAAPpAAAAAQAAAAAAAAABAAAAAGsJfhoAAAAAaypzmgABAAAAAAAAE4kAAAABiEuIV/TqoWE8YVBNs01L6vNGUXoOMd483dTZtCAdnQv8CpxHbloThncZ3JBfQ1ryrzoRTfrhTSxmh/1kivs9okn2lk1Qw/Uo8UUulYBpBzf7ARhDUyOcJSolJl8MuMMKQEBD/NFSfhq+hWUf2tqSYGOSGTWkFHRZL1fA+SvEGfr9CMz7IO3Br8LEMexBPsWm+6Uh7wQ5L7LtrqzJu12Oqq4NAEBAFFSUpit9V+apEPSRUowIEVxHl1iMWTLFRVxTOEwqQUJxf/F4xOD761VOydIxLxT20lGO8HNW9YEd+7ufgZMlDSAgnSgllU+/C9ZdJdfcMoZhlgwUeUVN5x7GiSlxaTLjByClKsWF2oElAoD+8LPmzr5PnEUew3L+Pj3dhmTknSEoOA=="),
};

function makeWsQueue(ws: WebSocket) {
  const queue: string[] = [];
  const waiters: Array<(s: string) => void> = [];
  let closed: { code: number; reason: string } | null = null;
  const closeWaiters: Array<(c: { code: number; reason: string }) => void> = [];
  ws.addEventListener("message", (ev) => {
    const data =
      typeof ev.data === "string"
        ? ev.data
        : new TextDecoder().decode(ev.data as ArrayBuffer);
    const w = waiters.shift();
    if (w) w(data);
    else queue.push(data);
  });
  ws.addEventListener("close", (ev) => {
    closed = { code: ev.code, reason: ev.reason };
    while (closeWaiters.length > 0) closeWaiters.shift()!(closed);
  });
  return {
    async nextJson<T = Record<string, unknown>>(timeoutMs = 3000): Promise<T> {
      const queued = queue.shift();
      if (queued !== undefined) return JSON.parse(queued) as T;
      const txt = await new Promise<string>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error("ws_message_timeout")), timeoutMs);
        waiters.push((val) => {
          clearTimeout(timer);
          resolve(val);
        });
      });
      return JSON.parse(txt) as T;
    },
    async waitForType<T = Record<string, unknown>>(type: string, maxReads = 8): Promise<T> {
      for (let i = 0; i < maxReads; i++) {
        const msg = await this.nextJson<Record<string, unknown>>();
        if (msg.t === type) return msg as T;
      }
      throw new Error(`did not receive ws frame type=${type}`);
    },
    waitClose(timeoutMs = 3000): Promise<{ code: number; reason: string }> {
      if (closed) return Promise.resolve(closed);
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error("ws_close_timeout")), timeoutMs);
        closeWaiters.push((val) => {
          clearTimeout(timer);
          resolve(val);
        });
      });
    },
    close() {
      try {
        ws.close(1000, "test_done");
      } catch {
        // ignore
      }
    },
  };
}

function concatBytes(parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((acc, p) => acc + p.byteLength, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.byteLength;
  }
  return out;
}

async function signDeviceBindingV1(params: {
  accountId: number;
  rootGen: number;
  deviceId: number;
  deviceGen: number;
  clientClass: number;
  agentCapable: number;
  custodyMode: number;
  iatSec: number;
  expSec: number;
  rootSeed32: Uint8Array;
  rootPubkey: Uint8Array;
  devSeed32: Uint8Array;
  devPubkey: Uint8Array;
}): Promise<Uint8Array> {
  const body = new Uint8Array(108);
  const dv = new DataView(body.buffer);
  let off = 0;
  body[off++] = 1;
  dv.setBigUint64(off, BigInt(params.accountId), false);
  off += 8;
  dv.setUint32(off, params.rootGen, false);
  off += 4;
  dv.setBigUint64(off, BigInt(params.deviceId), false);
  off += 8;
  dv.setUint32(off, params.deviceGen, false);
  off += 4;
  body[off++] = params.clientClass;
  body[off++] = params.agentCapable;
  body[off++] = params.custodyMode;
  dv.setBigUint64(off, BigInt(params.iatSec), false);
  off += 8;
  dv.setBigUint64(off, BigInt(params.expSec), false);
  off += 8;
  body.set(params.rootPubkey, off);
  off += 32;
  body.set(params.devPubkey, off);

  const rootKey = await importEd25519Seed(params.rootSeed32);
  const devKey = await importEd25519Seed(params.devSeed32);
  const rootSig = new Uint8Array(
    await crypto.subtle.sign("Ed25519", rootKey, concatBytes([textEnc.encode("mp-mls-dev-bind-v1:"), body])),
  );
  const popHash = await sha256(concatBytes([body, rootSig]));
  const popSig = new Uint8Array(
    await crypto.subtle.sign("Ed25519", devKey, concatBytes([textEnc.encode("mp-mls-dev-pop-v1:"), popHash])),
  );
  return concatBytes([body, rootSig, popSig]);
}

async function signDeviceListV1(params: {
  accountId: number;
  rootGen: number;
  listVersion: number;
  iatSec: number;
  expSec: number;
  entries: Array<{ deviceId: number; deviceGen: number; mlsSigPubkey: Uint8Array }>;
  rootSeed32: Uint8Array;
}): Promise<Uint8Array> {
  const prefix = new Uint8Array(39 + params.entries.length * 44);
  const dv = new DataView(prefix.buffer);
  let off = 0;
  prefix[off++] = 1;
  dv.setBigUint64(off, BigInt(params.accountId), false);
  off += 8;
  dv.setUint32(off, params.rootGen, false);
  off += 4;
  dv.setBigUint64(off, BigInt(params.listVersion), false);
  off += 8;
  dv.setBigUint64(off, BigInt(params.iatSec), false);
  off += 8;
  dv.setBigUint64(off, BigInt(params.expSec), false);
  off += 8;
  dv.setUint16(off, params.entries.length, false);
  off += 2;
  for (const e of params.entries) {
    dv.setBigUint64(off, BigInt(e.deviceId), false);
    off += 8;
    dv.setUint32(off, e.deviceGen, false);
    off += 4;
    prefix.set(e.mlsSigPubkey, off);
    off += 32;
  }
  const rootKey = await importEd25519Seed(params.rootSeed32);
  const rootSig = new Uint8Array(
    await crypto.subtle.sign("Ed25519", rootKey, concatBytes([textEnc.encode("mp-mls-dev-list-v1:"), prefix])),
  );
  return concatBytes([prefix, rootSig]);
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

async function signRootRotationV1(params: {
  accountId: number;
  oldRootGen: number;
  newRootGen: number;
  oldCustodyMode: number;
  newCustodyMode: number;
  rotatedAtSec: number;
  oldRootSeed32: Uint8Array;
  oldRootPubkey: Uint8Array;
  newRootSeed32: Uint8Array;
  newRootPubkey: Uint8Array;
}): Promise<Uint8Array> {
  // Exact Spec v3.1 RootRotationStmtV1 wire layout (91B body + 64B old_sig + 64B new_sig = 219B):
  // version(1) || account_id(8) || old_root_gen(4) || new_root_gen(4) || old_custody_mode(1) || new_custody_mode(1) || old_root_pubkey(32) || new_root_pubkey(32) || rotated_at_s(8)
  const prefix = new Uint8Array(91);
  const dv = new DataView(prefix.buffer);
  let off = 0;
  prefix[off++] = 1;
  dv.setBigUint64(off, BigInt(params.accountId), false);
  off += 8;
  dv.setUint32(off, params.oldRootGen, false);
  off += 4;
  dv.setUint32(off, params.newRootGen, false);
  off += 4;
  prefix[off++] = params.oldCustodyMode;
  prefix[off++] = params.newCustodyMode;
  prefix.set(params.oldRootPubkey, off);
  off += 32;
  prefix.set(params.newRootPubkey, off);
  off += 32;
  dv.setBigUint64(off, BigInt(params.rotatedAtSec), false);

  const oldKey = await importEd25519Seed(params.oldRootSeed32);
  const newKey = await importEd25519Seed(params.newRootSeed32);
  const msg = concatBytes([textEnc.encode("mp-mls-root-rot-v1:"), prefix]);
  const oldSig = new Uint8Array(await crypto.subtle.sign("Ed25519", oldKey, msg));
  const newSig = new Uint8Array(await crypto.subtle.sign("Ed25519", newKey, msg));
  return concatBytes([prefix, oldSig, newSig]);
}

async function signedApiRequest(params: {
  method: "GET" | "POST" | "PUT" | "DELETE";
  path: string;
  keyid: string;
  signingSeed32: Uint8Array;
  bodyObj?: Record<string, unknown>;
  nowSec?: number;
}): Promise<Response> {
  const url = `https://${AUTHORITY}${params.path}`;
  const parsedUrl = new URL(url);
  const hasBodyMethod = params.method !== "GET";
  const bodyBytes =
    hasBodyMethod && params.bodyObj !== undefined
      ? textEnc.encode(JSON.stringify(params.bodyObj))
      : new Uint8Array(0);
  const queryComp = parsedUrl.search.length > 0 ? parsedUrl.search : "?";
  const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);
  const created = nowSec - 5;
  const expires = nowSec + 55;
  const nonce = bytesToBase64Url(crypto.getRandomValues(new Uint8Array(24)));

  const headers = new Headers();
  const comps = hasBodyMethod
    ? '("@method" "@authority" "@path" "@query" "content-type" "content-digest")'
    : '("@method" "@authority" "@path" "@query")';
  const sigParams = `${comps};created=${created};expires=${expires};nonce="${nonce}";keyid="${params.keyid}";alg="ed25519";tag="mp1"`;

  let base =
    `"@method": ${params.method}\n` +
    `"@authority": ${AUTHORITY}\n` +
    `"@path": ${parsedUrl.pathname}\n` +
    `"@query": ${queryComp}\n`;

  if (hasBodyMethod) {
    const ct = "application/json";
    const cd = `sha-256=:${bytesToBase64(await sha256(bodyBytes))}:`;
    headers.set("content-type", ct);
    headers.set("content-digest", cd);
    base += `"content-type": ${ct}\n"content-digest": ${cd}\n`;
  }
  base += `"@signature-params": ${sigParams}`;

  const key = await importEd25519Seed(params.signingSeed32);
  const sig = new Uint8Array(await crypto.subtle.sign("Ed25519", key, textEnc.encode(base)));

  headers.set("signature-input", `mp1=${sigParams}`);
  headers.set("signature", `mp1=:${bytesToBase64(sig)}:`);

  return apiWorker.fetch(
    new Request(url, {
      method: params.method,
      headers,
      ...(hasBodyMethod ? { body: bodyBytes } : {}),
    }),
    env as Env,
  );
}

function fakePubkey(seed: number): Uint8Array {
  const b = new Uint8Array(32);
  for (let i = 0; i < 32; i++) b[i] = (seed + i * 19) & 0xff;
  b[0] = (seed & 0x7f) | 1;
  return b;
}

function fakeCwt(seed: number): Uint8Array {
  const b = new Uint8Array(64);
  b[0] = seed & 0xff;
  b[1] = 0x55;
  return b;
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function openNativeMp2Ws(params: {
  partyId: number;
  accountId: number;
  deviceId: number;
  deviceGen?: number;
  handle: string;
}): Promise<Response> {
  const stub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(params.partyId)));
  const headers = new Headers({
    upgrade: "websocket",
    connection: "Upgrade",
    "sec-websocket-protocol": "mp2",
    "x-mp-account-id": String(params.accountId),
    "x-mp-device-id": String(params.deviceId),
    "x-mp-handle": params.handle,
    "x-mp-client": "blackbird",
  });
  if (params.deviceGen !== undefined) {
    headers.set("x-mp-device-gen", String(params.deviceGen));
  }
  return stub.fetch(
    new Request(`https://${AUTHORITY}/v1/parties/${params.partyId}/ws`, { headers }),
  );
}

async function createE2eePartyWithFixtures(
  partyId: number,
  nowMs: number,
  opts?: { orgId?: number | null; policyVersion?: number },
) {
  const ep = makeDefaultMp2Endpoint(env.DEFAULT_RELAY_URL);
  const partyStub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(partyId)));
  const created = await partyStub.createParty({
    partyId,
    leaderAccountId: 1001,
    leaderDeviceId: 5001,
    leaderDeviceGen: 1,
    leaderRootPubkey: MLS_FIXTURES.aliceRootPk,
    leaderDevicePubkey: fakePubkey(11),
    leaderDeviceCwt: fakeCwt(11),
    leaderEndpoint: ep,
    visibility: 0,
    joinMode: 0,
    relayPolicy: 0,
    pinnedRelayUrl: "",
    maxMembers: 12,
    orgId: opts?.orgId ?? null,
    policyVersion: opts?.policyVersion ?? 0,
    partyName: "E2EE MLS Room",
    mp2Enabled: true,
    e2eeMode: 1,
    leaderHandle: "alice",
    leaderClient: "blackbird",
    nowMs,
  });
  expect(created.ok).toBe(true);

  // Initialize epoch-0 MLS PublicGroup using real OpenMLS 0.9.2 GroupInfo fixture!
  await seedFixtureDsKey(partyStub, partyId);
  const initRes = await partyStub.initMlsGroup({
    callerAccountId: 1001,
    callerDeviceId: 5001,
    groupId: MLS_FIXTURES.groupId,
    groupInfoBytes: MLS_FIXTURES.epoch0GroupInfo,
    nowMs,
  });
  expect(initRes.ok).toBe(true);
  return { partyStub, ep };
}

beforeAll(async () => {
  await env.CONTROL_DB.batch([
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS accounts_index (
        account_id    INTEGER PRIMARY KEY CHECK (account_id >= 1 AND account_id <= 9007199254740991),
        handle        TEXT NOT NULL,
        handle_norm   TEXT NOT NULL UNIQUE,
        root_pubkey   BLOB NOT NULL UNIQUE CHECK (length(root_pubkey) = 32),
        status        INTEGER NOT NULL DEFAULT 0 CHECK (status IN (0, 1)),
        created_at_ms INTEGER NOT NULL,
        updated_at_ms INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS party_directory (
        party_id          INTEGER PRIMARY KEY CHECK (party_id >= 1 AND party_id <= 9007199254740991),
        leader_account_id INTEGER NOT NULL,
        state             INTEGER NOT NULL CHECK (state IN (0, 1)),
        created_at_ms     INTEGER NOT NULL,
        disbanded_at_ms   INTEGER,
        org_id            INTEGER,
        group_id          INTEGER,
        policy_version    INTEGER NOT NULL DEFAULT 0,
        e2ee_mode         INTEGER NOT NULL DEFAULT 0 CHECK (e2ee_mode IN (0, 1))
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS mls_consumed_key_packages (
        kp_ref_id     INTEGER PRIMARY KEY AUTOINCREMENT,
        kp_ref        BLOB NOT NULL UNIQUE CHECK (length(kp_ref) = 32),
        account_id    INTEGER NOT NULL,
        device_id     INTEGER NOT NULL,
        party_id      INTEGER NOT NULL,
        created_at_ms INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS room_directory (
        party_id           INTEGER PRIMARY KEY,
        room_code          TEXT UNIQUE,
        leader_account_id  INTEGER NOT NULL,
        leader_handle_norm TEXT NOT NULL,
        party_name         TEXT NOT NULL DEFAULT '',
        visibility         INTEGER NOT NULL DEFAULT 0,
        mp2_enabled        INTEGER NOT NULL DEFAULT 1,
        state              INTEGER NOT NULL DEFAULT 0,
        created_at_ms      INTEGER NOT NULL,
        updated_at_ms      INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS party_create_idempotency (
        op_hash       BLOB PRIMARY KEY,
        account_id    INTEGER NOT NULL,
        party_id      INTEGER NOT NULL,
        created_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS online_rooms (
        party_id      INTEGER PRIMARY KEY,
        guest_count   INTEGER NOT NULL DEFAULT 0,
        member_count  INTEGER NOT NULL DEFAULT 0,
        updated_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS orgs (
        org_id               INTEGER PRIMARY KEY,
        slug                 TEXT NOT NULL UNIQUE,
        display_name         TEXT NOT NULL,
        status               INTEGER NOT NULL DEFAULT 0,
        external_policy      INTEGER NOT NULL DEFAULT 0,
        require_force_relays INTEGER NOT NULL DEFAULT 0,
        max_seats            INTEGER NOT NULL DEFAULT 25,
        policy_version       INTEGER NOT NULL DEFAULT 1,
        created_at_ms        INTEGER NOT NULL,
        updated_at_ms        INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS org_allowed_relays (
        relay_entry_id INTEGER PRIMARY KEY,
        org_id         INTEGER NOT NULL REFERENCES orgs(org_id),
        relay_url      TEXT NOT NULL,
        created_at_ms  INTEGER NOT NULL,
        UNIQUE(org_id, relay_url)
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS org_groups (
        group_id             INTEGER PRIMARY KEY,
        org_id               INTEGER NOT NULL REFERENCES orgs(org_id),
        parent_group_id      INTEGER,
        depth                INTEGER NOT NULL DEFAULT 0,
        slug                 TEXT NOT NULL,
        display_name         TEXT NOT NULL,
        external_policy      INTEGER,
        require_force_relays INTEGER,
        status               INTEGER NOT NULL DEFAULT 0,
        created_at_ms        INTEGER NOT NULL,
        updated_at_ms        INTEGER NOT NULL,
        UNIQUE(org_id, slug),
        UNIQUE(org_id, group_id)
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS org_members (
        org_id        INTEGER NOT NULL REFERENCES orgs(org_id),
        account_id    INTEGER NOT NULL REFERENCES accounts_index(account_id),
        role          INTEGER NOT NULL DEFAULT 0,
        status        INTEGER NOT NULL DEFAULT 0,
        joined_at_ms  INTEGER NOT NULL,
        updated_at_ms INTEGER NOT NULL,
        PRIMARY KEY (org_id, account_id)
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS org_group_members (
        group_id     INTEGER NOT NULL REFERENCES org_groups(group_id),
        org_id       INTEGER NOT NULL REFERENCES orgs(org_id),
        account_id   INTEGER NOT NULL REFERENCES accounts_index(account_id),
        role         INTEGER NOT NULL DEFAULT 0,
        joined_at_ms INTEGER NOT NULL,
        PRIMARY KEY (group_id, account_id)
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS org_external_guests (
        guest_grant_id        INTEGER PRIMARY KEY,
        org_id                INTEGER NOT NULL REFERENCES orgs(org_id),
        group_id              INTEGER,
        account_id            INTEGER NOT NULL REFERENCES accounts_index(account_id),
        granted_by_account_id INTEGER NOT NULL REFERENCES accounts_index(account_id),
        expires_at_ms         INTEGER NOT NULL,
        revoked_at_ms         INTEGER,
        created_at_ms         INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS org_audit_log (
        audit_id          INTEGER PRIMARY KEY,
        org_id            INTEGER NOT NULL REFERENCES orgs(org_id),
        actor_account_id  INTEGER NOT NULL,
        action_kind       INTEGER NOT NULL,
        target_account_id INTEGER,
        target_group_id   INTEGER,
        prev_value        INTEGER,
        new_value         INTEGER,
        created_at_ms     INTEGER NOT NULL
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS org_policy_enforcements (
        enforcement_id      INTEGER PRIMARY KEY AUTOINCREMENT,
        org_id              INTEGER NOT NULL REFERENCES orgs(org_id),
        target_policy_gen   INTEGER NOT NULL CHECK (target_policy_gen >= 1),
        pending_party_count INTEGER NOT NULL DEFAULT 0 CHECK (pending_party_count >= 0),
        scan_complete       INTEGER NOT NULL DEFAULT 0 CHECK (scan_complete IN (0, 1)),
        status              INTEGER NOT NULL DEFAULT 0 CHECK (status IN (0, 1)),
        created_at_ms       INTEGER NOT NULL,
        completed_at_ms     INTEGER,
        CHECK (status = 0 OR (scan_complete = 1 AND pending_party_count = 0))
      )`),
    env.CONTROL_DB.prepare(`
      CREATE TABLE IF NOT EXISTS org_enforcement_targets (
        target_row_id  INTEGER PRIMARY KEY AUTOINCREMENT,
        enforcement_id INTEGER NOT NULL REFERENCES org_policy_enforcements(enforcement_id),
        party_id       INTEGER NOT NULL,
        acked_at_ms    INTEGER,
        attempts       INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
        next_retry_ms  INTEGER NOT NULL,
        UNIQUE(enforcement_id, party_id)
      )`),
  ]);
});

describe("Lane B: AccountDO + PartyDO + HTTP MLS Delivery Service", () => {
  it("1. AccountDO reserveDeviceId -> registerMlsDeviceBinding -> publishMlsDeviceList -> publishMlsRootRotation (Take Custody 0 -> 1 purges seed)", async () => {
    const nowMs = Date.now();
    const nowSec = Math.floor(nowMs / 1000);
    const accountId = randomGlobalId();
    const acctStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(accountId)));

    // Bootstrap as a cloud-managed account (custody_mode = 0) so we can verify Take Custody 0 -> 1 seed purge!
    const rootKp = await generateCloudEd25519Keypair();
    const cloudRootKp = await generateCloudEd25519Keypair();
    const cloudDevKp = await generateCloudEd25519Keypair();
    const cloudBoot = await acctStub.initCloudAccount({
      accountId,
      handle: `mls_acct_${accountId % 100000}`,
      rootPubkey: cloudRootKp.publicKey,
      rootSeed32: cloudRootKp.seed32,
      devicePubkey: cloudDevKp.publicKey,
      deviceLabel: "cloud-web",
      clientKind: "web",
      nowMs,
    });
    expect(cloudBoot.ok).toBe(true);
    if (!cloudBoot.ok) throw new Error("cloud account create failed");

    // Inspect cloud root seed/pubkey directly so we can sign a real Take Custody (0 -> 1) RootRotationStmtV1!
    const cloudMaterial = await runInDurableObject(acctStub, async (_inst, state) => {
      const row = state.storage.sql
        .exec("SELECT root_pubkey, custody_mode, account_signing_seed_enc FROM account_meta WHERE id = 1")
        .toArray()[0]!;
      return {
        rootPubkey: toUint8Array(row.root_pubkey),
        custodyMode: Number(row.custody_mode),
        hasSeed: row.account_signing_seed_enc !== null,
      };
    });
    expect(cloudMaterial.custodyMode).toBe(0);
    expect(cloudMaterial.hasSeed).toBe(true);

    // Also test a self-custody account for full reserve -> bind -> list -> rotate
    const selfAcctId = randomGlobalId();
    const selfDevId0 = randomGlobalId();
    const devKp0 = await generateCloudEd25519Keypair();
    const cwt0 = await mintServerDeviceCwt({
      rootSeed32: rootKp.seed32,
      rootPubkey: rootKp.publicKey,
      devicePubkey: devKp0.publicKey,
      nowMs,
    });
    const selfStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(selfAcctId)));
    const regSelf = await selfStub.initAccount({
      accountId: selfAcctId,
      rootPubkey: rootKp.publicKey,
      handle: `mls_self_${selfAcctId % 100000}`,
      deviceId: selfDevId0,
      devicePubkey: devKp0.publicKey,
      deviceLabel: "primary",
      deviceCwt: cwt0.cwtBytes,
      cwtExpiresMs: cwt0.cwtExpiresMs,
      nowMs,
    });
    expect(regSelf.ok).toBe(true);

    // Step A: Reserve fresh unique device_id BEFORE signing binding!
    const reserved = await selfStub.reserveDeviceId(nowMs);
    expect(reserved.ok).toBe(true);
    if (!reserved.ok) throw new Error("reserve failed");
    const reservedDevId = reserved.deviceId;
    expect(reservedDevId).toBeGreaterThanOrEqual(1);
    expect(reservedDevId).not.toBe(selfDevId0);

    // Step B: Unreserved device_id MUST fail closed!
    const mlsDevKp = await generateCloudEd25519Keypair();
    const unreservedBinding = await signDeviceBindingV1({
      accountId: selfAcctId,
      rootGen: 1,
      deviceId: reservedDevId + 777,
      deviceGen: 1,
      clientClass: 1,
      agentCapable: 0,
      custodyMode: 1,
      iatSec: nowSec - 10,
      expSec: nowSec + 86400 * 7,
      rootSeed32: rootKp.seed32,
      rootPubkey: rootKp.publicKey,
      devSeed32: mlsDevKp.seed32,
      devPubkey: mlsDevKp.publicKey,
    });
    const unresAttempt = await selfStub.registerMlsDeviceBinding({
      bindingBytes: unreservedBinding,
      nowMs,
    });
    expect(unresAttempt.ok).toBe(false);
    if (!unresAttempt.ok) expect(unresAttempt.status).toBe(403);

    // Step C: Register valid binding for reserved device_id -> succeeds!
    const validBinding = await signDeviceBindingV1({
      accountId: selfAcctId,
      rootGen: 1,
      deviceId: reservedDevId,
      deviceGen: 1,
      clientClass: 1,
      agentCapable: 0,
      custodyMode: 1,
      iatSec: nowSec - 10,
      expSec: nowSec + 86400 * 7,
      rootSeed32: rootKp.seed32,
      rootPubkey: rootKp.publicKey,
      devSeed32: mlsDevKp.seed32,
      devPubkey: mlsDevKp.publicKey,
    });
    const bindRes = await selfStub.registerMlsDeviceBinding({
      bindingBytes: validBinding,
      nowMs,
    });
    expect(bindRes.ok).toBe(true);
    if (bindRes.ok) {
      expect(bindRes.deviceId).toBe(reservedDevId);
      expect(bindRes.deviceGen).toBe(1);
    }

    // Step D: Publish monotonic root-signed AccountDeviceListV1 (v1 -> reject stale/equivocation -> v2)
    const listV1 = await signDeviceListV1({
      accountId: selfAcctId,
      rootGen: 1,
      listVersion: 1,
      iatSec: nowSec - 10,
      expSec: nowSec + 86400 * 14,
      entries: [{ deviceId: reservedDevId, deviceGen: 1, mlsSigPubkey: mlsDevKp.publicKey }],
      rootSeed32: rootKp.seed32,
    });
    const pub1 = await selfStub.publishMlsDeviceList({ listBytes: listV1, nowMs });
    expect(pub1.ok).toBe(true);

    // Equal-version equivocation MUST be rejected (409)!
    const listV1Equiv = await signDeviceListV1({
      accountId: selfAcctId,
      rootGen: 1,
      listVersion: 1,
      iatSec: nowSec - 5,
      expSec: nowSec + 86400 * 15,
      entries: [],
      rootSeed32: rootKp.seed32,
    });
    const equivRes = await selfStub.publishMlsDeviceList({ listBytes: listV1Equiv, nowMs });
    expect(equivRes.ok).toBe(false);
    if (!equivRes.ok) expect(equivRes.status).toBe(409);

    const latestList = await selfStub.getLatestMlsDeviceList();
    expect(latestList.ok).toBe(true);
    if (latestList.ok && latestList.list) {
      expect(latestList.list.listVersion).toBe(1);
      expect(latestList.list.listBlob).toEqual(listV1);
    }

    // Step E: Root rotation (root_gen 1 -> 2, 219 B Spec v3.1) persists statement & updates root_pubkey!
    const newRootKp = await generateCloudEd25519Keypair();
    const rotStmt = await signRootRotationV1({
      accountId: selfAcctId,
      oldRootGen: 1,
      newRootGen: 2,
      oldCustodyMode: 1,
      newCustodyMode: 1,
      rotatedAtSec: nowSec,
      oldRootSeed32: rootKp.seed32,
      oldRootPubkey: rootKp.publicKey,
      newRootSeed32: newRootKp.seed32,
      newRootPubkey: newRootKp.publicKey,
    });
    expect(rotStmt.byteLength).toBe(219);
    const rotRes = await selfStub.publishMlsRootRotation({ stmtBytes: rotStmt, nowMs });
    expect(rotRes.ok).toBe(true);
    const rotations = await selfStub.getMlsRootRotations();
    expect(rotations.ok).toBe(true);
    if (rotations.ok) {
      expect(rotations.rotations).toHaveLength(1);
      expect(rotations.rotations[0]!.newRootGen).toBe(2);
      expect(rotations.rotations[0]!.newRootPubkey).toEqual(newRootKp.publicKey);
    }

    // Also verify Take Custody (0 -> 1) on cloud account purges `account_signing_seed_enc` to NULL!
    // Extract cloud signing seed via decrypt helper inside DO for test signing
    const { decryptCloudSigningSeed } = await import("../src/cloud_crypto");
    const encSeed = await runInDurableObject(acctStub, async (_inst, state) => {
      const r = state.storage.sql
        .exec("SELECT account_signing_seed_enc FROM account_meta WHERE id = 1")
        .toArray()[0]!;
      return toUint8Array(r.account_signing_seed_enc);
    });
    const cloudSeed32 = await decryptCloudSigningSeed(encSeed, env.CLOUD_ACCOUNT_KEK, accountId, true);
    const takeCustodyKp = await generateCloudEd25519Keypair();
    const takeCustodyStmt = await signRootRotationV1({
      accountId,
      oldRootGen: 1,
      newRootGen: 2,
      oldCustodyMode: 0,
      newCustodyMode: 1,
      rotatedAtSec: nowSec,
      oldRootSeed32: cloudSeed32,
      oldRootPubkey: cloudMaterial.rootPubkey,
      newRootSeed32: takeCustodyKp.seed32,
      newRootPubkey: takeCustodyKp.publicKey,
    });
    expect(takeCustodyStmt.byteLength).toBe(219);
    const tcRes = await acctStub.publishMlsRootRotation({ stmtBytes: takeCustodyStmt, nowMs });
    expect(tcRes.ok).toBe(true);
    const afterTc = await runInDurableObject(acctStub, async (_inst, state) => {
      const r = state.storage.sql
        .exec("SELECT custody_mode, account_signing_seed_enc, root_pubkey FROM account_meta WHERE id = 1")
        .toArray()[0]!;
      return {
        custodyMode: Number(r.custody_mode),
        seedIsNull: r.account_signing_seed_enc === null,
        rootPubkey: toUint8Array(r.root_pubkey),
      };
    });
    expect(afterTc.custodyMode).toBe(1);
    expect(afterTc.seedIsNull).toBe(true);
    expect(afterTc.rootPubkey).toEqual(takeCustodyKp.publicKey);
  });

  it("2. PartyDO e2ee_mode=1 enforces device_id!=0, rejects plaintext/bad target/clear metadata, verifies padded e2ee_app AAD + highwater rollback", async () => {
    const nowMs = MLS_FIXTURES.nowSec * 1000;
    const partyId = MLS_FIXTURES.partyId;
    const { partyStub, ep } = await createE2eePartyWithFixtures(partyId, nowMs);

    // Browser ticket (device_id = 0) MUST be rejected in e2ee_mode = 1 rooms!
    const ticketRes = await partyStub.mintBrowserWsTicket({
      accountId: 1001,
      portalSessionHashHex: "b".repeat(64),
      nowMs,
    });
    if (ticketRes.ok) {
      const hashBytes = await hashWsTicketToken(ticketRes.ticket);
      const browserResp = await partyStub.fetch(
        new Request(`https://${AUTHORITY}/v1/parties/${partyId}/ws`, {
          headers: {
            upgrade: "websocket",
            connection: "Upgrade",
            "sec-websocket-protocol": "mp2",
            "x-mp-browser": "1",
            "x-mp-ws-ticket-hash": toHex(hashBytes!),
          },
        }),
      );
      expect(browserResp.status).toBe(403);
    } else {
      expect(ticketRes.status).toBe(403);
    }

    // Register MLS invite token hash (raw invite_seed NEVER sent!)
    const invTokenHash = await sha256(MLS_FIXTURES.serverInviteToken);
    const regInv = await partyStub.registerMlsInvite({
      callerAccountId: 1001,
      callerDeviceId: 5001,
      tokenHash: invTokenHash,
      maxUses: 5,
      expiresAtMs: MLS_FIXTURES.expSec * 1000,
      nowMs,
    });
    expect(regInv.ok).toBe(true);
    if (!regInv.ok) throw new Error("registerMlsInvite failed");

    // Wrong invite token rejected!
    const badKpRes = await partyStub.submitMlsKeyPackage({
      accountId: 1002,
      deviceId: 5002,
      inviteId: regInv.inviteId,
      serverInviteToken: new Uint8Array(32),
      kpBlob: MLS_FIXTURES.bobKeyPackage,
      joinProof: MLS_FIXTURES.bobJoinProof,
      expiresAtMs: MLS_FIXTURES.expSec * 1000,
      nowMs,
    });
    expect(badKpRes.ok).toBe(false);

    // Valid Bob KeyPackage admitted!
    const goodKpRes = await partyStub.submitMlsKeyPackage({
      accountId: 1002,
      deviceId: 5002,
      inviteId: regInv.inviteId,
      serverInviteToken: MLS_FIXTURES.serverInviteToken,
      kpBlob: MLS_FIXTURES.bobKeyPackage,
      joinProof: MLS_FIXTURES.bobJoinProof,
      expiresAtMs: MLS_FIXTURES.expSec * 1000,
      nowMs,
    });
    expect(goodKpRes.ok).toBe(true);
    if (goodKpRes.ok) expect(goodKpRes.kpRef).toEqual(MLS_FIXTURES.bobKpRef);

    // Pending KeyPackage catch-up: active member Alice sees Bob's unconsumed KeyPackage; outsider fails closed!
    const pendingBefore = await partyStub.listPendingMlsJoinRequests(nowMs, {
      accountId: 1001,
      deviceId: 5001,
    });
    expect(pendingBefore.ok).toBe(true);
    if (pendingBefore.ok) {
      expect(pendingBefore.keyPackages).toHaveLength(1);
      expect(pendingBefore.keyPackages[0]!.accountId).toBe(1002);
      expect(pendingBefore.keyPackages[0]!.deviceId).toBe(5002);
      expect(pendingBefore.keyPackages[0]!.kpRef).toEqual(MLS_FIXTURES.bobKpRef);
      expect(pendingBefore.keyPackages[0]!.kpBlob).toEqual(MLS_FIXTURES.bobKeyPackage);
      expect(pendingBefore.keyPackages[0]!.joinProof).toEqual(MLS_FIXTURES.bobJoinProof);
    }
    const pendingOutsider = await partyStub.listPendingMlsJoinRequests(nowMs, {
      accountId: 9999,
      deviceId: 9999,
    });
    expect(pendingOutsider.ok).toBe(false);
    if (!pendingOutsider.ok) expect(pendingOutsider.status).toBe(404);

    // Admit Bob's device to party_members (so he can open WS after Welcome)
    await partyStub.createRoomInvite({
      callerAccountId: 1001,
      targetAccountId: 1002,
      ttlSec: 3600,
      nowMs,
    });
    const bobEnter = await partyStub.enterRoomMp2({
      accountId: 1002,
      deviceId: 5002,
      deviceGen: 1,
      handle: "bob",
      client: "blackbird",
      agentName: "",
      rootPubkey: fakePubkey(20),
      devicePubkey: fakePubkey(21),
      deviceCwt: fakeCwt(20),
      endpoint: ep,
      inviteSecretHash: null,
      byRoomCode: false,
      isFriendOfLeader: true,
      blockedByLeader: false,
      nowMs,
    });
    expect(bobEnter.ok).toBe(true);

    // Alice commits Commit 1 (Add Bob, epoch 0 -> 1); sole online account -> finalizes immediately!
    const c1Res = await partyStub.submitMlsCommit({
      callerAccountId: 1001,
      callerDeviceId: 5001,
      commitBytes: MLS_FIXTURES.commit1,
      welcomes: [
        {
          targetDeviceId: 5002,
          kpRef: MLS_FIXTURES.bobKpRef,
          welcomeBlob: MLS_FIXTURES.welcome1,
          welcomeAuthBlob: MLS_FIXTURES.welcomeAuth1,
        },
      ],
      nowMs,
    });
    expect(c1Res.ok).toBe(true);
    if (!c1Res.ok) throw new Error("commit1 failed");
    expect(c1Res.status).toBe("finalized");
    expect(c1Res.mlsEpoch).toBe(1);

    // Once committed, Bob's KeyPackage is consumed and no longer returned by listPendingMlsJoinRequests!
    const pendingAfter = await partyStub.listPendingMlsJoinRequests(nowMs, {
      accountId: 1001,
      deviceId: 5001,
    });
    expect(pendingAfter.ok).toBe(true);
    if (pendingAfter.ok) expect(pendingAfter.keyPackages).toHaveLength(0);

    // Bob fetches Welcome and acks (deletes Welcome on ack!)
    const w1 = await partyStub.getMlsWelcome(5002);
    expect(w1.ok).toBe(true);
    if (!w1.ok || !w1.welcome) throw new Error("welcome1 missing");
    expect(w1.welcome.welcomeBlob).toEqual(MLS_FIXTURES.welcome1);
    expect(w1.welcome.welcomeAuthBlob).toEqual(MLS_FIXTURES.welcomeAuth1);
    const ackW1 = await partyStub.ackMlsWelcome(5002, w1.welcome.welcomeId);
    expect(ackW1.ok).toBe(true);
    const w1After = await partyStub.getMlsWelcome(5002);
    expect(w1After.ok).toBe(true);
    if (w1After.ok) expect(w1After.welcome).toBeNull();

    // Open Bob's native mp2 WS
    const bobWsResp = await openNativeMp2Ws({
      partyId,
      accountId: 1002,
      deviceId: 5002,
      deviceGen: 1,
      handle: "bob",
    });
    expect(bobWsResp.status).toBe(101);
    const bobWs = bobWsResp.webSocket!;
    bobWs.accept();
    const bobQ = makeWsQueue(bobWs);
    const hello = await bobQ.nextJson();
    expect(hello.t).toBe("hello");
    expect(hello.e2ee_mode).toBe(1);
    expect(hello.mls_epoch).toBe(1);

    // Plaintext utf8 send MUST be rejected (`400 e2ee_plaintext_forbidden`)!
    bobWs.send(
      JSON.stringify({
        v: 2,
        t: "send",
        client_msg_id: "plain-1",
        kind: "chat",
        target: "*",
        body_encoding: "utf8",
        body: "secret plaintext",
      }),
    );
    const plainErr = await bobQ.waitForType("error");
    expect(plainErr.code).toBe("e2ee_plaintext_forbidden");

    // Non-"*" target MUST be rejected!
    bobWs.send(
      JSON.stringify({
        v: 2,
        t: "send",
        client_msg_id: "bad-target-1",
        kind: "e2ee_app",
        target: "@alice",
        body_encoding: "opaque_b64",
        body: bytesToBase64(MLS_FIXTURES.bobAppSeq0),
      }),
    );
    const targetErr = await bobQ.waitForType("error");
    expect(targetErr.code).toBe("e2ee_invalid_target");

    // Clear agent_name/agent_state on status MUST be rejected in e2ee_mode = 1!
    bobWs.send(
      JSON.stringify({
        v: 2,
        t: "status",
        agent_name: "leaked-agent",
        agent_state: "thinking",
        agent_summary: "leaked summary",
      }),
    );
    const clearMetaErr = await bobQ.waitForType("error");
    expect(clearMetaErr.code).toBe("e2ee_clear_metadata_forbidden");

    // Valid padded e2ee_app send (bobAppSeq0, device_epoch_seq = 0) succeeds!
    const bobApp0B64 = bytesToBase64(MLS_FIXTURES.bobAppSeq0);
    bobWs.send(
      JSON.stringify({
        v: 2,
        t: "send",
        client_msg_id: "e2ee-msg-0",
        kind: "e2ee_app",
        target: "*",
        body_encoding: "opaque_b64",
        body: bobApp0B64,
      }),
    );
    const ack0 = await bobQ.waitForType("ack");
    expect(ack0.client_msg_id).toBe("e2ee-msg-0");

    // Idempotent byte-identical retry with SAME client_msg_id succeeds!
    bobWs.send(
      JSON.stringify({
        v: 2,
        t: "send",
        client_msg_id: "e2ee-msg-0",
        kind: "e2ee_app",
        target: "*",
        body_encoding: "opaque_b64",
        body: bobApp0B64,
      }),
    );
    const ack0Retry = await bobQ.waitForType("ack");
    expect(ack0Retry.client_msg_id).toBe("e2ee-msg-0");
    expect(ack0Retry.seq).toBe(ack0.seq);

    // Highwater rollback (same device_epoch_seq = 0 under a NEW client_msg_id) MUST return 409 device_seq_rollback!
    bobWs.send(
      JSON.stringify({
        v: 2,
        t: "send",
        client_msg_id: "e2ee-msg-0-rollback",
        kind: "e2ee_app",
        target: "*",
        body_encoding: "opaque_b64",
        body: bobApp0B64,
      }),
    );
    const rollbackErr = await bobQ.waitForType("error");
    expect(rollbackErr.status).toBe(409);
    expect(rollbackErr.code).toBe("device_seq_rollback");

    // Monotonic next frame (device_epoch_seq = 1) succeeds!
    bobWs.send(
      JSON.stringify({
        v: 2,
        t: "send",
        client_msg_id: "e2ee-msg-1",
        kind: "e2ee_app",
        target: "*",
        body_encoding: "opaque_b64",
        body: bytesToBase64(MLS_FIXTURES.bobAppSeq1),
      }),
    );
    const ack1 = await bobQ.waitForType("ack");
    expect(ack1.client_msg_id).toBe("e2ee-msg-1");

    // Ephemeral frame (kind = "e2ee_ephemeral", msg_class = 3, device_epoch_seq = 2) succeeds & is NOT logged in party_events!
    bobWs.send(
      JSON.stringify({
        v: 2,
        t: "send",
        client_msg_id: "e2ee-eph-2",
        kind: "e2ee_ephemeral",
        target: "*",
        body_encoding: "opaque_b64",
        body: bytesToBase64(MLS_FIXTURES.bobEphSeq2),
      }),
    );
    const ackEph = await bobQ.waitForType("ack");
    expect(ackEph.client_msg_id).toBe("e2ee-eph-2");
    const ephLogged = await runInDurableObject(partyStub, async (_inst, state) => {
      return state.storage.sql
        .exec("SELECT COUNT(*) AS c FROM party_events WHERE client_msg_id = 'e2ee-eph-2'")
        .toArray()[0]!.c;
    });
    expect(Number(ephLogged)).toBe(0);

    bobQ.close();
  });

  it("3. Tentative commit staging holds Welcomes back, REJECT discards without removing committer, unanimous surviving-account OK finalizes & releases Welcomes", async () => {
    const nowMs = Date.now();
    // Use a unique DO instance name by passing partyId via different DO? Wait: MLS_FIXTURES.groupId encodes partyId=42001!
    // In vitest-pool-workers each DO name is isolated; use a fresh unique DO stub by resetting or separate test partyId?
    // Wait: MpGroupId binds party_id = 42001, so PartyDO checks meta.party_id === 42001!
    // Cleanly create a fresh DO with a unique name `42001-t3` (PartyDO only checks meta.party_id from createParty)!
    const ep = makeDefaultMp2Endpoint(env.DEFAULT_RELAY_URL);
    const partyStub = env.PARTY_DO.get(env.PARTY_DO.idFromName("42001-tentative-test"));
    const created = await partyStub.createParty({
      partyId: MLS_FIXTURES.partyId,
      leaderAccountId: 1001,
      leaderDeviceId: 5001,
      leaderDeviceGen: 1,
      leaderRootPubkey: MLS_FIXTURES.aliceRootPk,
      leaderDevicePubkey: fakePubkey(31),
      leaderDeviceCwt: fakeCwt(31),
      leaderEndpoint: ep,
      visibility: 0,
      joinMode: 0,
      relayPolicy: 0,
      pinnedRelayUrl: "",
      maxMembers: 12,
      partyName: "Tentative Room",
      mp2Enabled: true,
      e2eeMode: 1,
      leaderHandle: "alice",
      leaderClient: "blackbird",
      nowMs,
    });
    expect(created.ok).toBe(true);
    await seedFixtureDsKey(partyStub, MLS_FIXTURES.partyId);
    const init = await partyStub.initMlsGroup({
      callerAccountId: 1001,
      callerDeviceId: 5001,
      groupId: MLS_FIXTURES.groupId,
      groupInfoBytes: MLS_FIXTURES.epoch0GroupInfo,
      nowMs,
    });
    expect(init.ok).toBe(true);

    // Register MLS invite & admit Bob + Carol KeyPackages (Commit Add admission check!)
    const invHash3 = await sha256(MLS_FIXTURES.serverInviteToken);
    const inv3 = await partyStub.registerMlsInvite({
      callerAccountId: 1001,
      callerDeviceId: 5001,
      tokenHash: invHash3,
      maxUses: 5,
      expiresAtMs: MLS_FIXTURES.expSec * 1000,
      nowMs,
    });
    expect(inv3.ok).toBe(true);
    if (!inv3.ok) throw new Error("inv3 failed");
    const bobKp3 = await partyStub.submitMlsKeyPackage({
      accountId: 1002,
      deviceId: 5002,
      inviteId: inv3.inviteId,
      serverInviteToken: MLS_FIXTURES.serverInviteToken,
      kpBlob: MLS_FIXTURES.bobKeyPackage,
      joinProof: MLS_FIXTURES.bobJoinProof,
      expiresAtMs: MLS_FIXTURES.expSec * 1000,
      nowMs,
    });
    expect(bobKp3.ok).toBe(true);
    const carolKp3 = await partyStub.submitMlsKeyPackage({
      accountId: 1003,
      deviceId: 5003,
      inviteId: inv3.inviteId,
      serverInviteToken: MLS_FIXTURES.serverInviteToken,
      kpBlob: MLS_FIXTURES.carolKeyPackage,
      joinProof: null,
      expiresAtMs: MLS_FIXTURES.expSec * 1000,
      nowMs,
    });
    expect(carolKp3.ok).toBe(true);

    // Add Bob to party_members and advance epoch 0 -> 1
    await partyStub.createRoomInvite({
      callerAccountId: 1001,
      targetAccountId: 1002,
      ttlSec: 3600,
      nowMs,
    });
    await partyStub.enterRoomMp2({
      accountId: 1002,
      deviceId: 5002,
      deviceGen: 1,
      handle: "bob",
      client: "blackbird",
      agentName: "",
      rootPubkey: fakePubkey(32),
      devicePubkey: fakePubkey(33),
      deviceCwt: fakeCwt(32),
      endpoint: ep,
      inviteSecretHash: null,
      byRoomCode: false,
      isFriendOfLeader: true,
      blockedByLeader: false,
      nowMs,
    });
    const c1 = await partyStub.submitMlsCommit({
      callerAccountId: 1001,
      callerDeviceId: 5001,
      commitBytes: MLS_FIXTURES.commit1,
      welcomes: [
        {
          targetDeviceId: 5002,
          kpRef: MLS_FIXTURES.bobKpRef,
          welcomeBlob: MLS_FIXTURES.welcome1,
          welcomeAuthBlob: MLS_FIXTURES.welcomeAuth1,
        },
      ],
      nowMs,
    });
    expect(c1.ok).toBe(true);

    // Connect BOTH Alice and Bob over mp2 WS so Bob is a surviving online account!
    const bobWsResp = await partyStub.fetch(
      new Request(`https://${AUTHORITY}/v1/parties/${MLS_FIXTURES.partyId}/ws`, {
        headers: {
          upgrade: "websocket",
          connection: "Upgrade",
          "sec-websocket-protocol": "mp2",
          "x-mp-account-id": "1002",
          "x-mp-device-id": "5002",
          "x-mp-device-gen": "1",
          "x-mp-handle": "bob",
          "x-mp-client": "blackbird",
        },
      }),
    );
    expect(bobWsResp.status).toBe(101);
    const bobWs = bobWsResp.webSocket!;
    bobWs.accept();
    const bobQ = makeWsQueue(bobWs);
    expect((await bobQ.nextJson()).t).toBe("hello");

    // Alice submits commitAddCarol (epoch 1 -> 2) with Carol's Welcome!
    // Because Bob (account 1002) is online and surviving, MUST stage tentatively and hold Welcome back!
    const stage1 = await partyStub.submitMlsCommit({
      callerAccountId: 1001,
      callerDeviceId: 5001,
      commitBytes: MLS_FIXTURES.commitAddCarol,
      welcomes: [
        {
          targetDeviceId: 5003,
          kpRef: MLS_FIXTURES.carolKpRef,
          welcomeBlob: MLS_FIXTURES.welcomeCarol,
          welcomeAuthBlob: MLS_FIXTURES.welcomeAuthCarol,
        },
      ],
      nowMs,
    });
    expect(stage1.ok).toBe(true);
    if (!stage1.ok) throw new Error("stage1 failed");
    expect(stage1.status).toBe("tentative");

    // Bob MUST receive `mls_commit_tentative` broadcast!
    const tentMsg = await bobQ.waitForType("mls_commit_tentative");
    expect(tentMsg.target_epoch).toBe(2);

    // Carol's Welcome MUST be held back while tentative!
    const heldWelcome = await partyStub.getMlsWelcome(5003);
    expect(heldWelcome.ok).toBe(true);
    if (heldWelcome.ok) expect(heldWelcome.welcome).toBeNull();

    // Path A: Bob sends signed REJECT ack -> discards tentative commit, keeps epoch=1, NEVER auto-removes Alice!
    const rejRes = await partyStub.submitMlsCommitAck({
      accountId: 1002,
      deviceId: 5002,
      targetEpoch: 2,
      commitSha256: MLS_FIXTURES.commitAddCarolSha,
      status: 2,
      epochAuthHash: null,
      ackSig: MLS_FIXTURES.bobAckRejectSig,
      nowMs: nowMs + 100,
    });
    expect(rejRes.ok).toBe(true);
    if (!rejRes.ok) throw new Error("rejRes failed");
    expect(rejRes.outcome).toBe("discarded");
    expect(await partyStub.isDeviceMember(5001)).toBe(true); // Alice NEVER auto-removed!

    // Path B: Alice re-submits commitAddCarol -> Bob sends signed OK ack -> FINALIZES epoch 2 & releases Carol's Welcome!
    const stage2 = await partyStub.submitMlsCommit({
      callerAccountId: 1001,
      callerDeviceId: 5001,
      commitBytes: MLS_FIXTURES.commitAddCarol,
      welcomes: [
        {
          targetDeviceId: 5003,
          kpRef: MLS_FIXTURES.carolKpRef,
          welcomeBlob: MLS_FIXTURES.welcomeCarol,
          welcomeAuthBlob: MLS_FIXTURES.welcomeAuthCarol,
        },
      ],
      nowMs: nowMs + 200,
    });
    expect(stage2.ok).toBe(true);
    if (stage2.ok) expect(stage2.status).toBe("tentative");

    const okRes = await partyStub.submitMlsCommitAck({
      accountId: 1002,
      deviceId: 5002,
      targetEpoch: 2,
      commitSha256: MLS_FIXTURES.commitAddCarolSha,
      status: 1,
      epochAuthHash: MLS_FIXTURES.bobAckOkAuthHash,
      ackSig: MLS_FIXTURES.bobAckOkSig,
      nowMs: nowMs + 300,
    });
    expect(okRes.ok).toBe(true);
    if (!okRes.ok) throw new Error("okRes failed");
    expect(okRes.outcome).toBe("finalized");
    expect(okRes.mlsEpoch).toBe(2);

    // Carol's Welcome MUST now be released!
    const releasedWelcome = await partyStub.getMlsWelcome(5003);
    expect(releasedWelcome.ok).toBe(true);
    if (!releasedWelcome.ok || !releasedWelcome.welcome) throw new Error("carol welcome not released");
    expect(releasedWelcome.welcome.welcomeBlob).toEqual(MLS_FIXTURES.welcomeCarol);

    bobQ.close();
  });

  it("4. evictRevokedDevice aborts tentative commit, signs External Remove synchronously, blocks sends (409 mls_rekey_required), and getMlsCommits returns paired proposal", async () => {
    const nowMs = Date.now();
    const ep = makeDefaultMp2Endpoint(env.DEFAULT_RELAY_URL);
    const partyStub = env.PARTY_DO.get(env.PARTY_DO.idFromName("42001-evict-barrier-test"));

    await partyStub.createParty({
      partyId: MLS_FIXTURES.partyId,
      leaderAccountId: 1001,
      leaderDeviceId: 5001,
      leaderDeviceGen: 1,
      leaderRootPubkey: MLS_FIXTURES.aliceRootPk,
      leaderDevicePubkey: fakePubkey(41),
      leaderDeviceCwt: fakeCwt(41),
      leaderEndpoint: ep,
      visibility: 0,
      joinMode: 0,
      relayPolicy: 0,
      pinnedRelayUrl: "",
      maxMembers: 12,
      partyName: "Evict Barrier Room",
      mp2Enabled: true,
      e2eeMode: 1,
      leaderHandle: "alice",
      leaderClient: "blackbird",
      nowMs,
    });
    await seedFixtureDsKey(partyStub, MLS_FIXTURES.partyId);
    await partyStub.initMlsGroup({
      callerAccountId: 1001,
      callerDeviceId: 5001,
      groupId: MLS_FIXTURES.groupId,
      groupInfoBytes: MLS_FIXTURES.epoch0GroupInfo,
      nowMs,
    });

    // Register MLS invite & admit Bob + Carol KeyPackages
    const invHash4 = await sha256(MLS_FIXTURES.serverInviteToken);
    const inv4 = await partyStub.registerMlsInvite({
      callerAccountId: 1001,
      callerDeviceId: 5001,
      tokenHash: invHash4,
      maxUses: 5,
      expiresAtMs: MLS_FIXTURES.expSec * 1000,
      nowMs,
    });
    expect(inv4.ok).toBe(true);
    if (!inv4.ok) throw new Error("inv4 failed");
    expect(
      (
        await partyStub.submitMlsKeyPackage({
          accountId: 1002,
          deviceId: 5002,
          inviteId: inv4.inviteId,
          serverInviteToken: MLS_FIXTURES.serverInviteToken,
          kpBlob: MLS_FIXTURES.bobKeyPackage,
          joinProof: MLS_FIXTURES.bobJoinProof,
          expiresAtMs: MLS_FIXTURES.expSec * 1000,
          nowMs,
        })
      ).ok,
    ).toBe(true);
    expect(
      (
        await partyStub.submitMlsKeyPackage({
          accountId: 1003,
          deviceId: 5003,
          inviteId: inv4.inviteId,
          serverInviteToken: MLS_FIXTURES.serverInviteToken,
          kpBlob: MLS_FIXTURES.carolKeyPackage,
          joinProof: null,
          expiresAtMs: MLS_FIXTURES.expSec * 1000,
          nowMs,
        })
      ).ok,
    ).toBe(true);

    // Admit Bob and advance epoch 0 -> 1
    await partyStub.createRoomInvite({
      callerAccountId: 1001,
      targetAccountId: 1002,
      ttlSec: 3600,
      nowMs,
    });
    await partyStub.enterRoomMp2({
      accountId: 1002,
      deviceId: 5002,
      deviceGen: 1,
      handle: "bob",
      client: "blackbird",
      agentName: "",
      rootPubkey: fakePubkey(42),
      devicePubkey: fakePubkey(43),
      deviceCwt: fakeCwt(42),
      endpoint: ep,
      inviteSecretHash: null,
      byRoomCode: false,
      isFriendOfLeader: true,
      blockedByLeader: false,
      nowMs,
    });
    const c1t4 = await partyStub.submitMlsCommit({
      callerAccountId: 1001,
      callerDeviceId: 5001,
      commitBytes: MLS_FIXTURES.commit1,
      welcomes: [
        {
          targetDeviceId: 5002,
          kpRef: MLS_FIXTURES.bobKpRef,
          welcomeBlob: MLS_FIXTURES.welcome1,
          welcomeAuthBlob: MLS_FIXTURES.welcomeAuth1,
        },
      ],
      nowMs,
    });
    expect(c1t4.ok).toBe(true);

    // Connect Alice + Bob on mp2 WS
    const aliceWsResp = await partyStub.fetch(
      new Request(`https://${AUTHORITY}/v1/parties/${MLS_FIXTURES.partyId}/ws`, {
        headers: {
          upgrade: "websocket",
          connection: "Upgrade",
          "sec-websocket-protocol": "mp2",
          "x-mp-account-id": "1001",
          "x-mp-device-id": "5001",
          "x-mp-device-gen": "1",
          "x-mp-handle": "alice",
          "x-mp-client": "blackbird",
        },
      }),
    );
    const bobWsResp = await partyStub.fetch(
      new Request(`https://${AUTHORITY}/v1/parties/${MLS_FIXTURES.partyId}/ws`, {
        headers: {
          upgrade: "websocket",
          connection: "Upgrade",
          "sec-websocket-protocol": "mp2",
          "x-mp-account-id": "1002",
          "x-mp-device-id": "5002",
          "x-mp-device-gen": "1",
          "x-mp-handle": "bob",
          "x-mp-client": "blackbird",
        },
      }),
    );
    const aliceWs = aliceWsResp.webSocket!;
    const bobWs = bobWsResp.webSocket!;
    aliceWs.accept();
    bobWs.accept();
    const aliceQ = makeWsQueue(aliceWs);
    const bobQ = makeWsQueue(bobWs);
    expect((await aliceQ.nextJson()).t).toBe("hello");
    expect((await bobQ.nextJson()).t).toBe("hello");

    // Stage an in-flight tentative commit (`commitAddCarol`) BEFORE revocation!
    const staged = await partyStub.submitMlsCommit({
      callerAccountId: 1001,
      callerDeviceId: 5001,
      commitBytes: MLS_FIXTURES.commitAddCarol,
      welcomes: [
        {
          targetDeviceId: 5003,
          kpRef: MLS_FIXTURES.carolKpRef,
          welcomeBlob: MLS_FIXTURES.welcomeCarol,
          welcomeAuthBlob: MLS_FIXTURES.welcomeAuthCarol,
        },
      ],
      nowMs,
    });
    expect(staged.ok).toBe(true);
    if (staged.ok) expect(staged.status).toBe("tentative");

    // Revoke Bob's device 5002!
    await partyStub.evictRevokedDevice(5002, 2, nowMs + 100);

    // Bob's socket MUST close with 4401!
    const bobClose = await bobQ.waitClose();
    expect(bobClose.code).toBe(4401);

    // Alice MUST receive `mls_rekey_needed` with the External Remove proposal!
    const rekeyMsg = await aliceQ.waitForType("mls_rekey_needed");
    expect(rekeyMsg.min_allowed_mls_epoch).toBe(2);

    // Verify tentative commit aborted, External Remove stored, Snapshot v2 contains ZERO dsPrivkey bytes, and mls_rekey_required = 1
    const dbCheck = await runInDurableObject(partyStub, async (_inst, state) => {
      const tentCount = Number(
        state.storage.sql.exec("SELECT COUNT(*) AS c FROM party_mls_tentative_commit").toArray()[0]!.c,
      );
      const propRow = state.storage.sql
        .exec("SELECT proposal_ref, proposal_blob, target_leaf_index FROM party_mls_proposals")
        .toArray()[0];
      const metaRow = state.storage.sql
        .exec("SELECT mls_rekey_required, min_allowed_mls_epoch, mls_invite_epoch FROM party_meta WHERE id = 1")
        .toArray()[0]!;
      const psRow = state.storage.sql
        .exec("SELECT public_group_blob FROM party_mls_public_state WHERE id = 1")
        .toArray()[0]!;
      return {
        tentCount,
        propRef: propRow ? toUint8Array(propRow.proposal_ref) : null,
        propBlob: propRow ? toUint8Array(propRow.proposal_blob) : null,
        targetLeaf: propRow ? Number(propRow.target_leaf_index) : -1,
        rekeyReq: Number(metaRow.mls_rekey_required),
        minEpoch: Number(metaRow.min_allowed_mls_epoch),
        inviteEpochBefore: Number(metaRow.mls_invite_epoch),
        pgBlob: toUint8Array(psRow.public_group_blob),
      };
    });
    expect(dbCheck.tentCount).toBe(0);
    expect(dbCheck.rekeyReq).toBe(1);
    expect(dbCheck.minEpoch).toBe(2);
    expect(dbCheck.targetLeaf).toBe(1);
    expect(dbCheck.propRef).toEqual(MLS_FIXTURES.extRemRef);
    expect(dbCheck.propBlob).toEqual(MLS_FIXTURES.extRemBlob);
    expect(containsSubsequence(dbCheck.pgBlob, MLS_FIXTURES.dsPrivkey)).toBe(false);

    // Sends while mls_rekey_required = 1 MUST be blocked with 409 mls_rekey_required!
    aliceWs.send(
      JSON.stringify({
        v: 2,
        t: "send",
        client_msg_id: "blocked-during-rekey",
        kind: "e2ee_app",
        target: "*",
        body_encoding: "opaque_b64",
        body: bytesToBase64(MLS_FIXTURES.bobAppSeq0),
      }),
    );
    const rekeyErr = await aliceQ.waitForType("error");
    expect(rekeyErr.status).toBe(409);
    expect(rekeyErr.code).toBe("mls_rekey_required");

    // Alice commits commitRemBob covering the External Remove -> advances epoch 1 -> 2, bumps invite_epoch 0 -> 1, clears mls_rekey_required!
    const remRes = await partyStub.submitMlsCommit({
      callerAccountId: 1001,
      callerDeviceId: 5001,
      commitBytes: MLS_FIXTURES.commitRemBob,
      welcomes: [],
      nowMs: nowMs + 200,
    });
    expect(remRes.ok).toBe(true);
    if (!remRes.ok) throw new Error("commitRemBob failed");
    expect(remRes.status).toBe("finalized");
    expect(remRes.mlsEpoch).toBe(2);

    const afterRemCheck = await runInDurableObject(partyStub, async (_inst, state) => {
      const m = state.storage.sql
        .exec("SELECT mls_invite_epoch, mls_rekey_required FROM party_meta WHERE id = 1")
        .toArray()[0]!;
      const ps = state.storage.sql
        .exec("SELECT public_group_blob FROM party_mls_public_state WHERE id = 1")
        .toArray()[0]!;
      return {
        inviteEpoch: Number(m.mls_invite_epoch),
        rekeyReq: Number(m.mls_rekey_required),
        pgBlob: toUint8Array(ps.public_group_blob),
      };
    });
    expect(afterRemCheck.inviteEpoch).toBe(1);
    expect(afterRemCheck.rekeyReq).toBe(0);
    expect(containsSubsequence(afterRemCheck.pgBlob, MLS_FIXTURES.dsPrivkey)).toBe(false);

    // getMlsCommits(1, 32) MUST return Commit 2 paired with the exact full External Remove proposal bytes!
    const catchup = await partyStub.getMlsCommits(1, 32);
    expect(catchup.ok).toBe(true);
    if (!catchup.ok) throw new Error("getMlsCommits failed");
    expect(catchup.commits).toHaveLength(2);
    expect(catchup.commits[1]!.mlsEpoch).toBe(2);
    expect(catchup.commits[1]!.commitBlob).toEqual(MLS_FIXTURES.commitRemBob);
    expect(catchup.commits[1]!.referencedProposals).toHaveLength(1);
    expect(catchup.commits[1]!.referencedProposals[0]).toEqual(MLS_FIXTURES.extRemBlob);

    aliceQ.close();
  });

  it("5. Account-scoped enforceOrgPolicy in e2ee_mode=1 org room triggers synchronous MLS External Remove barrier", async () => {
    const nowMs = MLS_FIXTURES.nowSec * 1000;
    const orgId = randomGlobalId();
    const partyId = MLS_FIXTURES.partyId;
    const ep = makeDefaultMp2Endpoint(env.DEFAULT_RELAY_URL);

    // Seed accounts 1001 & 1002 + org in D1 (INSERT OR IGNORE for idempotence)
    await env.CONTROL_DB.batch([
      env.CONTROL_DB.prepare(
        `INSERT OR IGNORE INTO accounts_index (account_id, handle, handle_norm, root_pubkey, status, created_at_ms, updated_at_ms)
         VALUES (1001, 'alice_org', 'alice_org', ?, 0, ?, ?)`,
      ).bind(MLS_FIXTURES.aliceRootPk, nowMs, nowMs),
      env.CONTROL_DB.prepare(
        `INSERT OR IGNORE INTO accounts_index (account_id, handle, handle_norm, root_pubkey, status, created_at_ms, updated_at_ms)
         VALUES (1002, 'bob_org', 'bob_org', ?, 0, ?, ?)`,
      ).bind(fakePubkey(88), nowMs, nowMs),
      env.CONTROL_DB.prepare(
        `INSERT INTO orgs (org_id, slug, display_name, status, external_policy, require_force_relays, max_seats, policy_version, created_at_ms, updated_at_ms)
         VALUES (?, ?, 'MLS Org', 0, 0, 0, 50, 1, ?, ?)`,
      ).bind(orgId, `mls-org-${orgId % 100000}`, nowMs, nowMs),
      env.CONTROL_DB.prepare(
        `INSERT INTO org_members (org_id, account_id, role, status, joined_at_ms, updated_at_ms)
         VALUES (?, 1001, 2, 0, ?, ?)`,
      ).bind(orgId, nowMs, nowMs),
      env.CONTROL_DB.prepare(
        `INSERT INTO org_members (org_id, account_id, role, status, joined_at_ms, updated_at_ms)
         VALUES (?, 1002, 0, 0, ?, ?)`,
      ).bind(orgId, nowMs, nowMs),
    ]);

    const partyStub = env.PARTY_DO.get(env.PARTY_DO.idFromName("42001-org-evict-test"));
    await partyStub.createParty({
      partyId,
      leaderAccountId: 1001,
      leaderDeviceId: 5001,
      leaderDeviceGen: 1,
      leaderRootPubkey: MLS_FIXTURES.aliceRootPk,
      leaderDevicePubkey: fakePubkey(51),
      leaderDeviceCwt: fakeCwt(51),
      leaderEndpoint: ep,
      visibility: 0,
      joinMode: 0,
      relayPolicy: 0,
      pinnedRelayUrl: "",
      maxMembers: 12,
      orgId,
      policyVersion: 1,
      partyName: "Org E2EE Room",
      mp2Enabled: true,
      e2eeMode: 1,
      leaderHandle: "alice_org",
      leaderClient: "blackbird",
      nowMs,
    });
    await seedFixtureDsKey(partyStub, MLS_FIXTURES.partyId);
    await partyStub.initMlsGroup({
      callerAccountId: 1001,
      callerDeviceId: 5001,
      groupId: MLS_FIXTURES.groupId,
      groupInfoBytes: MLS_FIXTURES.epoch0GroupInfo,
      nowMs,
    });
    const invHash5 = await sha256(MLS_FIXTURES.serverInviteToken);
    const inv5 = await partyStub.registerMlsInvite({
      callerAccountId: 1001,
      callerDeviceId: 5001,
      tokenHash: invHash5,
      maxUses: 5,
      expiresAtMs: MLS_FIXTURES.expSec * 1000,
      nowMs,
    });
    expect(inv5.ok).toBe(true);
    if (!inv5.ok) throw new Error("inv5 failed");
    expect(
      (
        await partyStub.submitMlsKeyPackage({
          accountId: 1002,
          deviceId: 5002,
          inviteId: inv5.inviteId,
          serverInviteToken: MLS_FIXTURES.serverInviteToken,
          kpBlob: MLS_FIXTURES.bobKeyPackage,
          joinProof: MLS_FIXTURES.bobJoinProof,
          expiresAtMs: MLS_FIXTURES.expSec * 1000,
          nowMs,
        })
      ).ok,
    ).toBe(true);
    await partyStub.createRoomInvite({
      callerAccountId: 1001,
      targetAccountId: 1002,
      ttlSec: 3600,
      nowMs,
    });
    await partyStub.enterRoomMp2({
      accountId: 1002,
      deviceId: 5002,
      deviceGen: 1,
      handle: "bob_org",
      client: "blackbird",
      agentName: "",
      rootPubkey: fakePubkey(52),
      devicePubkey: fakePubkey(53),
      deviceCwt: fakeCwt(52),
      endpoint: ep,
      inviteSecretHash: null,
      byRoomCode: false,
      isFriendOfLeader: true,
      blockedByLeader: false,
      orgPolicyVersion: 1,
      orgAccessAllowed: true,
      orgIsMember: true,
      nowMs,
    });
    const c1t5 = await partyStub.submitMlsCommit({
      callerAccountId: 1001,
      callerDeviceId: 5001,
      commitBytes: MLS_FIXTURES.commit1,
      welcomes: [
        {
          targetDeviceId: 5002,
          kpRef: MLS_FIXTURES.bobKpRef,
          welcomeBlob: MLS_FIXTURES.welcome1,
          welcomeAuthBlob: MLS_FIXTURES.welcomeAuth1,
        },
      ],
      nowMs,
    });
    expect(c1t5.ok).toBe(true);

    // Offboard Bob from org in D1 and run enforceOrgPolicy directly on this PartyDO!
    await offboardOrgMember(env, {
      orgId,
      actorAccountId: 1001,
      isRootOrOwnerTrusted: true,
      targetAccountId: 1002,
      nowMs: nowMs + 50,
    });
    const enf = await partyStub.enforceOrgPolicy(nowMs + 60, 2);
    expect(enf.ok).toBe(true);
    expect(enf.evictedAccounts).toContain(1002);

    const barrier = await runInDurableObject(partyStub, async (_inst, state) => {
      const m = state.storage.sql
        .exec("SELECT mls_rekey_required, min_allowed_mls_epoch FROM party_meta WHERE id = 1")
        .toArray()[0]!;
      const p = state.storage.sql
        .exec("SELECT proposal_ref, target_leaf_index FROM party_mls_proposals")
        .toArray();
      return {
        rekeyReq: Number(m.mls_rekey_required),
        minEpoch: Number(m.min_allowed_mls_epoch),
        proposalCount: p.length,
        targetLeaf: p[0] ? Number(p[0].target_leaf_index) : -1,
      };
    });
    expect(barrier.rekeyReq).toBe(1);
    expect(barrier.minEpoch).toBe(2);
    expect(barrier.proposalCount).toBe(1);
    expect(barrier.targetLeaf).toBe(1);
  });

  it("6. HTTP Control-Plane Routes (/v1/devices/*, POST /v1/parties e2ee_mode=1, POST /v1/rooms/create e2ee_mode=1, /v1/parties/:id/mls/*)", async () => {
    const nowMs = Date.now();
    const nowSec = Math.floor(nowMs / 1000);
    const accountId = randomGlobalId();
    const deviceId = randomGlobalId();
    const rootKp = await generateCloudEd25519Keypair();
    const devKp = await generateCloudEd25519Keypair();
    const cwt = await mintServerDeviceCwt({
      rootSeed32: rootKp.seed32,
      rootPubkey: rootKp.publicKey,
      devicePubkey: devKp.publicKey,
      nowMs,
    });
    const handle = `http_mls_${accountId % 100000}`;

    await env.CONTROL_DB.prepare(
      `INSERT INTO accounts_index (account_id, handle, handle_norm, root_pubkey, status, created_at_ms, updated_at_ms)
       VALUES (?, ?, ?, ?, 0, ?, ?)`,
    )
      .bind(accountId, handle, handle.toLowerCase(), rootKp.publicKey, nowMs, nowMs)
      .run();
    const acctStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(accountId)));
    const initAcct = await acctStub.initAccount({
      accountId,
      rootPubkey: rootKp.publicKey,
      handle,
      deviceId,
      devicePubkey: devKp.publicKey,
      deviceLabel: "cli",
      deviceCwt: cwt.cwtBytes,
      cwtExpiresMs: cwt.cwtExpiresMs,
      nowMs,
    });
    expect(initAcct.ok).toBe(true);

    // 1. POST /v1/devices/reserve (signed by .root)
    const rReserve = await signedApiRequest({
      method: "POST",
      path: "/v1/devices/reserve",
      keyid: `${accountId}.root`,
      signingSeed32: rootKp.seed32,
      bodyObj: {},
      nowSec,
    });
    expect(rReserve.status).toBe(201);
    const reserveJson = (await rReserve.json()) as { device_id: number; expires_at_ms: number };
    expect(reserveJson.device_id).toBeGreaterThanOrEqual(1);

    // 2. POST /v1/devices/binding
    const mlsDevKp = await generateCloudEd25519Keypair();
    const bindingBytes = await signDeviceBindingV1({
      accountId,
      rootGen: 1,
      deviceId: reserveJson.device_id,
      deviceGen: 1,
      clientClass: 1,
      agentCapable: 0,
      custodyMode: 1,
      iatSec: nowSec - 10,
      expSec: nowSec + 86400 * 7,
      rootSeed32: rootKp.seed32,
      rootPubkey: rootKp.publicKey,
      devSeed32: mlsDevKp.seed32,
      devPubkey: mlsDevKp.publicKey,
    });
    const rBind = await signedApiRequest({
      method: "POST",
      path: "/v1/devices/binding",
      keyid: `${accountId}.root`,
      signingSeed32: rootKp.seed32,
      bodyObj: { binding_b64: bytesToBase64(bindingBytes) },
      nowSec,
    });
    expect(rBind.status).toBe(200);

    // 3. POST /v1/devices/list
    const listBytes = await signDeviceListV1({
      accountId,
      rootGen: 1,
      listVersion: 1,
      iatSec: nowSec - 10,
      expSec: nowSec + 86400 * 14,
      entries: [{ deviceId: reserveJson.device_id, deviceGen: 1, mlsSigPubkey: mlsDevKp.publicKey }],
      rootSeed32: rootKp.seed32,
    });
    const rList = await signedApiRequest({
      method: "POST",
      path: "/v1/devices/list",
      keyid: `${accountId}.root`,
      signingSeed32: rootKp.seed32,
      bodyObj: { list_b64: bytesToBase64(listBytes) },
      nowSec,
    });
    expect(rList.status).toBe(200);

    // 4. POST /v1/parties with e2ee_mode: 1
    const ep = makeDefaultMp2Endpoint(env.DEFAULT_RELAY_URL);
    const rParty = await signedApiRequest({
      method: "POST",
      path: "/v1/parties",
      keyid: `${accountId}.${deviceId}`,
      signingSeed32: devKp.seed32,
      bodyObj: {
        visibility: 0,
        join_mode: 0,
        relay_policy: 0,
        max_members: 12,
        endpoint_b64: bytesToBase64(ep),
        e2ee_mode: 1,
      },
      nowSec,
    });
    expect(rParty.status).toBe(201);
    const partyJson = (await rParty.json()) as {
      party_id: number;
      e2ee_mode: number;
      party_ds_pubkey_b64: string;
    };
    expect(partyJson.e2ee_mode).toBe(1);
    expect(base64ToBytes(partyJson.party_ds_pubkey_b64)?.byteLength).toBe(32);

    // 5. POST /v1/rooms/create with e2ee_mode: 1
    const rRoom = await signedApiRequest({
      method: "POST",
      path: "/v1/rooms/create",
      keyid: `${accountId}.${deviceId}`,
      signingSeed32: devKp.seed32,
      bodyObj: { name: "E2EE Quick Room", e2ee_mode: 1 },
      nowSec,
    });
    expect(rRoom.status).toBe(200);
    const roomJson = (await rRoom.json()) as {
      party_id: number;
      e2ee_mode: number;
      party_ds_pubkey_b64: string;
    };
    expect(roomJson.e2ee_mode).toBe(1);
    expect(base64ToBytes(roomJson.party_ds_pubkey_b64)?.byteLength).toBe(32);

    // 6. GET /v1/parties/:id/mls/device-lists returns published device list for room member!
    const rDevLists = await signedApiRequest({
      method: "GET",
      path: `/v1/parties/${partyJson.party_id}/mls/device-lists`,
      keyid: `${accountId}.${deviceId}`,
      signingSeed32: devKp.seed32,
      nowSec,
    });
    expect(rDevLists.status).toBe(200);
    const dlJson = (await rDevLists.json()) as {
      device_lists: Array<{ account_id: number; list_version: number; list_b64: string }>;
    };
    expect(dlJson.device_lists).toHaveLength(1);
    expect(dlJson.device_lists[0]!.account_id).toBe(accountId);
    expect(dlJson.device_lists[0]!.list_version).toBe(1);

    // 7. POST /v1/parties/:id/mls/invites registers invite token hash
    const invHash = await sha256(crypto.getRandomValues(new Uint8Array(32)));
    const rMlsInv = await signedApiRequest({
      method: "POST",
      path: `/v1/parties/${partyJson.party_id}/mls/invites`,
      keyid: `${accountId}.${deviceId}`,
      signingSeed32: devKp.seed32,
      bodyObj: { token_hash_b64: bytesToBase64(invHash), max_uses: 3, ttl_sec: 3600 },
      nowSec,
    });
    expect(rMlsInv.status).toBe(201);

    // 8. GET /v1/parties/:id/mls/commits and /mls/commits/1/32 return empty before commits
    const rCommits = await signedApiRequest({
      method: "GET",
      path: `/v1/parties/${partyJson.party_id}/mls/commits/1/32`,
      keyid: `${accountId}.${deviceId}`,
      signingSeed32: devKp.seed32,
      nowSec,
    });
    expect(rCommits.status).toBe(200);
    const cJson = (await rCommits.json()) as { commits: unknown[] };
    expect(cJson.commits).toEqual([]);

    // 9. GET /v1/parties/:id/mls/welcome + POST /v1/parties/:id/mls/welcome/ack
    const rWelcome = await signedApiRequest({
      method: "GET",
      path: `/v1/parties/${partyJson.party_id}/mls/welcome`,
      keyid: `${accountId}.${deviceId}`,
      signingSeed32: devKp.seed32,
      nowSec,
    });
    expect(rWelcome.status).toBe(200);
    const wJson = (await rWelcome.json()) as { welcome: unknown };
    expect(wJson.welcome).toBeNull();

    const rWelcomeAck = await signedApiRequest({
      method: "POST",
      path: `/v1/parties/${partyJson.party_id}/mls/welcome/ack`,
      keyid: `${accountId}.${deviceId}`,
      signingSeed32: devKp.seed32,
      bodyObj: { welcome_id: 0 },
      nowSec,
    });
    expect(rWelcomeAck.status).toBe(200);

    // 10. POST /v1/devices/rotate-root rotates root key cleanly & GET /v1/parties/:id/mls/rotations returns it!
    const newRootKp = await generateCloudEd25519Keypair();
    const rotStmt = await signRootRotationV1({
      accountId,
      oldRootGen: 1,
      newRootGen: 2,
      oldCustodyMode: 1,
      newCustodyMode: 1,
      rotatedAtSec: nowSec,
      oldRootSeed32: rootKp.seed32,
      oldRootPubkey: rootKp.publicKey,
      newRootSeed32: newRootKp.seed32,
      newRootPubkey: newRootKp.publicKey,
    });
    const rRot = await signedApiRequest({
      method: "POST",
      path: "/v1/devices/rotate-root",
      keyid: `${accountId}.root`,
      signingSeed32: rootKp.seed32,
      bodyObj: { stmt_b64: bytesToBase64(rotStmt) },
      nowSec,
    });
    expect(rRot.status).toBe(200);

    const rRotsList = await signedApiRequest({
      method: "GET",
      path: `/v1/parties/${partyJson.party_id}/mls/rotations`,
      keyid: `${accountId}.${deviceId}`,
      signingSeed32: devKp.seed32,
      nowSec,
    });
    expect(rRotsList.status).toBe(200);
    const rlJson = (await rRotsList.json()) as { rotations: Array<{ new_root_gen: number }> };
    expect(rlJson.rotations).toHaveLength(1);
    expect(rlJson.rotations[0]!.new_root_gen).toBe(2);
  });

  it("7. Astra Fixes #1 & #2: Cross-room kp_ref fence runs BEFORE invite spend (never falls through on D1 failure) AND Commit Add requires admitted KeyPackage + Welcome", async () => {
    const nowMs = Date.now();
    const nowSec = Math.floor(nowMs / 1000);
    const ep = makeDefaultMp2Endpoint(env.DEFAULT_RELAY_URL);

    // Bootstrap Bob's AccountDO (1002, device 5002) for HTTP /mls/join
    const bobRootKp = await generateCloudEd25519Keypair();
    const bobDevKp = await generateCloudEd25519Keypair();
    const bobCwt = await mintServerDeviceCwt({
      rootSeed32: bobRootKp.seed32,
      rootPubkey: bobRootKp.publicKey,
      devicePubkey: bobDevKp.publicKey,
      nowMs,
    });
    await env.CONTROL_DB.prepare(
      `INSERT OR IGNORE INTO accounts_index (account_id, handle, handle_norm, root_pubkey, status, created_at_ms, updated_at_ms)
       VALUES (1002, 'bob_fence', 'bob_fence', ?, 0, ?, ?)`,
    )
      .bind(bobRootKp.publicKey, nowMs, nowMs)
      .run();
    const bobAcctStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName("1002"));
    await bobAcctStub.initAccount({
      accountId: 1002,
      rootPubkey: bobRootKp.publicKey,
      handle: "bob_fence",
      deviceId: 5002,
      devicePubkey: bobDevKp.publicKey,
      deviceLabel: "bob-cli",
      deviceCwt: bobCwt.cwtBytes,
      cwtExpiresMs: bobCwt.cwtExpiresMs,
      nowMs,
    });

    // Seed TWO active E2EE rooms in D1 & PartyDO
    const roomAId = 91001;
    const roomBId = 91002;
    await env.CONTROL_DB.batch([
      env.CONTROL_DB.prepare(
        `INSERT OR REPLACE INTO party_directory (party_id, leader_account_id, state, created_at_ms, disbanded_at_ms, org_id, group_id, policy_version, e2ee_mode)
         VALUES (?, 1001, 0, ?, NULL, NULL, NULL, 0, 1)`,
      ).bind(roomAId, nowMs),
      env.CONTROL_DB.prepare(
        `INSERT OR REPLACE INTO party_directory (party_id, leader_account_id, state, created_at_ms, disbanded_at_ms, org_id, group_id, policy_version, e2ee_mode)
         VALUES (?, 1001, 0, ?, NULL, NULL, NULL, 0, 1)`,
      ).bind(roomBId, nowMs),
    ]);

    const invTokenHash = await sha256(MLS_FIXTURES.serverInviteToken);
    const setupRoom = async (doId: number) => {
      const stub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(doId)));
      const c = await stub.createParty({
        partyId: MLS_FIXTURES.partyId,
        leaderAccountId: 1001,
        leaderDeviceId: 5001,
        leaderDeviceGen: 1,
        leaderRootPubkey: MLS_FIXTURES.aliceRootPk,
        leaderDevicePubkey: fakePubkey(61),
        leaderDeviceCwt: fakeCwt(61),
        leaderEndpoint: ep,
        visibility: 0,
        joinMode: 0,
        relayPolicy: 0,
        pinnedRelayUrl: "",
        maxMembers: 12,
        partyName: `Fence Room ${doId}`,
        mp2Enabled: true,
        e2eeMode: 1,
        leaderHandle: "alice",
        leaderClient: "blackbird",
        nowMs,
      });
      expect(c.ok).toBe(true);
      await seedFixtureDsKey(stub, MLS_FIXTURES.partyId);
      const i = await stub.initMlsGroup({
        callerAccountId: 1001,
        callerDeviceId: 5001,
        groupId: MLS_FIXTURES.groupId,
        groupInfoBytes: MLS_FIXTURES.epoch0GroupInfo,
        nowMs,
      });
      expect(i.ok).toBe(true);
      const inv = await stub.registerMlsInvite({
        callerAccountId: 1001,
        callerDeviceId: 5001,
        tokenHash: invTokenHash,
        maxUses: 1,
        expiresAtMs: MLS_FIXTURES.expSec * 1000,
        nowMs,
      });
      expect(inv.ok).toBe(true);
      return { stub, inviteId: inv.ok ? inv.inviteId : 0 };
    };

    const roomA = await setupRoom(roomAId);
    const roomB = await setupRoom(roomBId);

    // Defect #2: Submitting commit1 BEFORE admitting Bob's KeyPackage MUST fail 409 mls_unadmitted_add!
    const unadmitted = await roomA.stub.submitMlsCommit({
      callerAccountId: 1001,
      callerDeviceId: 5001,
      commitBytes: MLS_FIXTURES.commit1,
      welcomes: [
        {
          targetDeviceId: 5002,
          kpRef: MLS_FIXTURES.bobKpRef,
          welcomeBlob: MLS_FIXTURES.welcome1,
          welcomeAuthBlob: MLS_FIXTURES.welcomeAuth1,
        },
      ],
      nowMs,
    });
    expect(unadmitted.ok).toBe(false);
    if (!unadmitted.ok) {
      expect(unadmitted.status).toBe(409);
      expect(unadmitted.error).toBe("mls_unadmitted_add");
    }

    // Bob submits bobKeyPackage to roomA via HTTP -> 201 Created!
    const joinA = await signedApiRequest({
      method: "POST",
      path: `/v1/parties/${roomAId}/mls/join`,
      keyid: "1002.5002",
      signingSeed32: bobDevKp.seed32,
      bodyObj: {
        invite_id: roomA.inviteId,
        server_invite_token_b64: bytesToBase64(MLS_FIXTURES.serverInviteToken),
        kp_blob_b64: bytesToBase64(MLS_FIXTURES.bobKeyPackage),
        join_proof_b64: bytesToBase64(MLS_FIXTURES.bobJoinProof),
        expires_at_ms: MLS_FIXTURES.expSec * 1000,
      },
      nowSec,
    });
    expect(joinA.status).toBe(201);

    // Defect #2: Even with Bob's KP admitted in roomA, omitting Bob's Welcome in commit1 MUST fail 409 mls_unadmitted_add!
    const missingWelcome = await roomA.stub.submitMlsCommit({
      callerAccountId: 1001,
      callerDeviceId: 5001,
      commitBytes: MLS_FIXTURES.commit1,
      welcomes: [],
      nowMs,
    });
    expect(missingWelcome.ok).toBe(false);
    if (!missingWelcome.ok) {
      expect(missingWelcome.status).toBe(409);
      expect(missingWelcome.error).toBe("mls_unadmitted_add");
    }

    // Defect #1: Bob re-submits SAME bobKeyPackage to roomB via HTTP -> 409 kp_ref_reused_cross_room
    // AND roomB's single-use invite MUST NOT be spent (use_count stays 0)!
    const joinB = await signedApiRequest({
      method: "POST",
      path: `/v1/parties/${roomBId}/mls/join`,
      keyid: "1002.5002",
      signingSeed32: bobDevKp.seed32,
      bodyObj: {
        invite_id: roomB.inviteId,
        server_invite_token_b64: bytesToBase64(MLS_FIXTURES.serverInviteToken),
        kp_blob_b64: bytesToBase64(MLS_FIXTURES.bobKeyPackage),
        join_proof_b64: bytesToBase64(MLS_FIXTURES.bobJoinProof),
        expires_at_ms: MLS_FIXTURES.expSec * 1000,
      },
      nowSec,
    });
    expect(joinB.status).toBe(409);
    const joinBJson = (await joinB.json()) as { error: string };
    expect(joinBJson.error).toBe("kp_ref_reused_cross_room");

    const roomBState = await runInDurableObject(roomB.stub, async (_inst, state) => {
      const inv = state.storage.sql
        .exec("SELECT use_count FROM party_mls_invites WHERE mls_invite_id = ?", roomB.inviteId)
        .toArray()[0]!;
      const kpCnt = state.storage.sql
        .exec("SELECT COUNT(*) AS c FROM party_mls_key_packages")
        .toArray()[0]!.c;
      return { useCount: Number(inv.use_count), kpCount: Number(kpCnt) };
    });
    expect(roomBState.useCount).toBe(0);
    expect(roomBState.kpCount).toBe(0);

    // Now Alice commits commit1 with Bob's Welcome in roomA -> succeeds!
    const goodC1 = await roomA.stub.submitMlsCommit({
      callerAccountId: 1001,
      callerDeviceId: 5001,
      commitBytes: MLS_FIXTURES.commit1,
      welcomes: [
        {
          targetDeviceId: 5002,
          kpRef: MLS_FIXTURES.bobKpRef,
          welcomeBlob: MLS_FIXTURES.welcome1,
          welcomeAuthBlob: MLS_FIXTURES.welcomeAuth1,
        },
      ],
      nowMs,
    });
    expect(goodC1.ok).toBe(true);
  });

  it("8. Astra Fixes #3 & #5: Sole-online exclusion parity, leaf-index reuse by replacement device, offline ACK rejection, and deadline-first ACK ordering", async () => {
    const nowMs = Date.now();
    const ep = makeDefaultMp2Endpoint(env.DEFAULT_RELAY_URL);
    const invTokenHash = await sha256(MLS_FIXTURES.serverInviteToken);

    // Part A (Defect #3a): Sole-online-account commit MUST reject adding a revoked device!
    const soleStub = env.PARTY_DO.get(env.PARTY_DO.idFromName("42001-sole-excl-test"));
    await soleStub.createParty({
      partyId: MLS_FIXTURES.partyId,
      leaderAccountId: 1001,
      leaderDeviceId: 5001,
      leaderDeviceGen: 1,
      leaderRootPubkey: MLS_FIXTURES.aliceRootPk,
      leaderDevicePubkey: fakePubkey(71),
      leaderDeviceCwt: fakeCwt(71),
      leaderEndpoint: ep,
      visibility: 0,
      joinMode: 0,
      relayPolicy: 0,
      pinnedRelayUrl: "",
      maxMembers: 12,
      partyName: "Sole Excl Room",
      mp2Enabled: true,
      e2eeMode: 1,
      leaderHandle: "alice",
      leaderClient: "blackbird",
      nowMs,
    });
    await seedFixtureDsKey(soleStub, MLS_FIXTURES.partyId);
    await soleStub.initMlsGroup({
      callerAccountId: 1001,
      callerDeviceId: 5001,
      groupId: MLS_FIXTURES.groupId,
      groupInfoBytes: MLS_FIXTURES.epoch0GroupInfo,
      nowMs,
    });
    const soleInv = await soleStub.registerMlsInvite({
      callerAccountId: 1001,
      callerDeviceId: 5001,
      tokenHash: invTokenHash,
      maxUses: 5,
      expiresAtMs: MLS_FIXTURES.expSec * 1000,
      nowMs,
    });
    expect(soleInv.ok).toBe(true);
    expect(
      (
        await soleStub.submitMlsKeyPackage({
          accountId: 1002,
          deviceId: 5002,
          inviteId: soleInv.ok ? soleInv.inviteId : null,
          serverInviteToken: MLS_FIXTURES.serverInviteToken,
          kpBlob: MLS_FIXTURES.bobKeyPackage,
          joinProof: MLS_FIXTURES.bobJoinProof,
          expiresAtMs: MLS_FIXTURES.expSec * 1000,
          nowMs,
        })
      ).ok,
    ).toBe(true);

    // Revoke Bob's device 5002 AFTER his KP was submitted, BEFORE Alice commits!
    await soleStub.evictRevokedDevice(5002, 2, nowMs + 10);

    // Alice (sole online account!) tries to commit commit1 adding revoked Bob -> MUST fail 409!
    const soleRevokedCommit = await soleStub.submitMlsCommit({
      callerAccountId: 1001,
      callerDeviceId: 5001,
      commitBytes: MLS_FIXTURES.commit1,
      welcomes: [
        {
          targetDeviceId: 5002,
          kpRef: MLS_FIXTURES.bobKpRef,
          welcomeBlob: MLS_FIXTURES.welcome1,
          welcomeAuthBlob: MLS_FIXTURES.welcomeAuth1,
        },
      ],
      nowMs: nowMs + 20,
    });
    expect(soleRevokedCommit.ok).toBe(false);
    if (!soleRevokedCommit.ok) {
      expect(soleRevokedCommit.status).toBe(409);
      expect(soleRevokedCommit.error).toBe("revoked_device_present_in_tree");
    }

    // Part B (Defects #3b, #5a, #5b): Quorum path — leaf reuse allowed for different device_id,
    // offline ACK rejected, late ACK after deadline_ms CANNOT rescue expired tentative commit!
    const qStub = env.PARTY_DO.get(env.PARTY_DO.idFromName("42001-quorum-fixes-test"));
    await qStub.createParty({
      partyId: MLS_FIXTURES.partyId,
      leaderAccountId: 1001,
      leaderDeviceId: 5001,
      leaderDeviceGen: 1,
      leaderRootPubkey: MLS_FIXTURES.aliceRootPk,
      leaderDevicePubkey: fakePubkey(72),
      leaderDeviceCwt: fakeCwt(72),
      leaderEndpoint: ep,
      visibility: 0,
      joinMode: 0,
      relayPolicy: 0,
      pinnedRelayUrl: "",
      maxMembers: 12,
      partyName: "Quorum Fixes Room",
      mp2Enabled: true,
      e2eeMode: 1,
      leaderHandle: "alice",
      leaderClient: "blackbird",
      nowMs,
    });
    await seedFixtureDsKey(qStub, MLS_FIXTURES.partyId);
    await qStub.initMlsGroup({
      callerAccountId: 1001,
      callerDeviceId: 5001,
      groupId: MLS_FIXTURES.groupId,
      groupInfoBytes: MLS_FIXTURES.epoch0GroupInfo,
      nowMs,
    });
    const qInv = await qStub.registerMlsInvite({
      callerAccountId: 1001,
      callerDeviceId: 5001,
      tokenHash: invTokenHash,
      maxUses: 5,
      expiresAtMs: MLS_FIXTURES.expSec * 1000,
      nowMs,
    });
    expect(qInv.ok).toBe(true);
    const qInvId = qInv.ok ? qInv.inviteId : null;
    await qStub.submitMlsKeyPackage({
      accountId: 1002,
      deviceId: 5002,
      inviteId: qInvId,
      serverInviteToken: MLS_FIXTURES.serverInviteToken,
      kpBlob: MLS_FIXTURES.bobKeyPackage,
      joinProof: MLS_FIXTURES.bobJoinProof,
      expiresAtMs: MLS_FIXTURES.expSec * 1000,
      nowMs,
    });
    await qStub.submitMlsKeyPackage({
      accountId: 1003,
      deviceId: 5003,
      inviteId: qInvId,
      serverInviteToken: MLS_FIXTURES.serverInviteToken,
      kpBlob: MLS_FIXTURES.carolKeyPackage,
      joinProof: null,
      expiresAtMs: MLS_FIXTURES.expSec * 1000,
      nowMs,
    });
    await qStub.createRoomInvite({ callerAccountId: 1001, targetAccountId: 1002, ttlSec: 3600, nowMs });
    await qStub.enterRoomMp2({
      accountId: 1002,
      deviceId: 5002,
      deviceGen: 1,
      handle: "bob",
      client: "blackbird",
      agentName: "",
      rootPubkey: fakePubkey(73),
      devicePubkey: fakePubkey(74),
      deviceCwt: fakeCwt(73),
      endpoint: ep,
      inviteSecretHash: null,
      byRoomCode: false,
      isFriendOfLeader: true,
      blockedByLeader: false,
      nowMs,
    });
    expect(
      (
        await qStub.submitMlsCommit({
          callerAccountId: 1001,
          callerDeviceId: 5001,
          commitBytes: MLS_FIXTURES.commit1,
          welcomes: [
            {
              targetDeviceId: 5002,
              kpRef: MLS_FIXTURES.bobKpRef,
              welcomeBlob: MLS_FIXTURES.welcome1,
              welcomeAuthBlob: MLS_FIXTURES.welcomeAuth1,
            },
          ],
          nowMs,
        })
      ).ok,
    ).toBe(true);

    // Connect Bob on WS so Bob is a surviving online account
    const bobResp = await qStub.fetch(
      new Request(`https://${AUTHORITY}/v1/parties/${MLS_FIXTURES.partyId}/ws`, {
        headers: {
          upgrade: "websocket",
          connection: "Upgrade",
          "sec-websocket-protocol": "mp2",
          "x-mp-account-id": "1002",
          "x-mp-device-id": "5002",
          "x-mp-device-gen": "1",
          "x-mp-handle": "bob",
          "x-mp-client": "blackbird",
        },
      }),
    );
    expect(bobResp.status).toBe(101);
    const bobWs = bobResp.webSocket!;
    bobWs.accept();
    const bobQ = makeWsQueue(bobWs);
    expect((await bobQ.nextJson()).t).toBe("hello");

    // Stage commitAddCarol tentatively
    const st1 = await qStub.submitMlsCommit({
      callerAccountId: 1001,
      callerDeviceId: 5001,
      commitBytes: MLS_FIXTURES.commitAddCarol,
      welcomes: [
        {
          targetDeviceId: 5003,
          kpRef: MLS_FIXTURES.carolKpRef,
          welcomeBlob: MLS_FIXTURES.welcomeCarol,
          welcomeAuthBlob: MLS_FIXTURES.welcomeAuthCarol,
        },
      ],
      nowMs,
    });
    expect(st1.ok && st1.status === "tentative").toBe(true);

    // Defect #5b: Late OK ACK at nowMs + 6000 (> deadline_ms = nowMs + 5000) MUST discard (NOT rescue)!
    const lateAck = await qStub.submitMlsCommitAck({
      accountId: 1002,
      deviceId: 5002,
      targetEpoch: 2,
      commitSha256: MLS_FIXTURES.commitAddCarolSha,
      status: 1,
      epochAuthHash: MLS_FIXTURES.bobAckOkAuthHash,
      ackSig: MLS_FIXTURES.bobAckOkSig,
      nowMs: nowMs + 6000,
    });
    expect(lateAck.ok).toBe(true);
    if (lateAck.ok) {
      expect(lateAck.outcome).toBe("discarded");
      expect(lateAck.reason).toBe("tentative_commit_timeout");
    }

    // Defect #3b: Seed an unsatisfied External Remove targeting DIFFERENT device_id=99999 at leaf_index=2
    // (simulating freed leaf 2 reused by replacement device Carol 5003).
    await runInDurableObject(qStub, async (_inst, state) => {
      state.storage.sql.exec(
        `INSERT INTO party_mls_proposals (
           mls_epoch, proposal_ref, proposal_kind, target_device_id, target_leaf_index,
           proposal_blob, satisfied_in_epoch, created_at_ms
         ) VALUES (1, ?, 3, 99999, 2, X'01', NULL, ?)`,
        new Uint8Array(32).fill(0xab),
        nowMs,
      );
    });

    // Re-stage commitAddCarol and verify Bob's timely online OK ACK FINALIZES (leaf 2 reuse NOT falsely blocked!)
    const st2 = await qStub.submitMlsCommit({
      callerAccountId: 1001,
      callerDeviceId: 5001,
      commitBytes: MLS_FIXTURES.commitAddCarol,
      welcomes: [
        {
          targetDeviceId: 5003,
          kpRef: MLS_FIXTURES.carolKpRef,
          welcomeBlob: MLS_FIXTURES.welcomeCarol,
          welcomeAuthBlob: MLS_FIXTURES.welcomeAuthCarol,
        },
      ],
      nowMs: nowMs + 7000,
    });
    expect(st2.ok && st2.status === "tentative").toBe(true);

    // Defect #5a: Disconnect Bob's WS and verify offline ACK is rejected with 403 ack_device_offline!
    bobQ.close();
    await new Promise((r) => setTimeout(r, 50));
    const offlineAck = await qStub.submitMlsCommitAck({
      accountId: 1002,
      deviceId: 5002,
      targetEpoch: 2,
      commitSha256: MLS_FIXTURES.commitAddCarolSha,
      status: 1,
      epochAuthHash: MLS_FIXTURES.bobAckOkAuthHash,
      ackSig: MLS_FIXTURES.bobAckOkSig,
      nowMs: nowMs + 7100,
    });
    expect(offlineAck.ok).toBe(false);
    if (!offlineAck.ok) {
      expect(offlineAck.status).toBe(403);
      expect(offlineAck.error).toBe("ack_device_offline");
    }

    // Reconnect Bob online -> timely OK ACK succeeds & finalizes despite leaf_index=2 belonging to old target_device_id=99999!
    const bobResp2 = await qStub.fetch(
      new Request(`https://${AUTHORITY}/v1/parties/${MLS_FIXTURES.partyId}/ws`, {
        headers: {
          upgrade: "websocket",
          connection: "Upgrade",
          "sec-websocket-protocol": "mp2",
          "x-mp-account-id": "1002",
          "x-mp-device-id": "5002",
          "x-mp-device-gen": "1",
          "x-mp-handle": "bob",
          "x-mp-client": "blackbird",
        },
      }),
    );
    expect(bobResp2.status).toBe(101);
    const bobWs2 = bobResp2.webSocket!;
    bobWs2.accept();
    const bobQ2 = makeWsQueue(bobWs2);
    expect((await bobQ2.nextJson()).t).toBe("hello");

    const okAck = await qStub.submitMlsCommitAck({
      accountId: 1002,
      deviceId: 5002,
      targetEpoch: 2,
      commitSha256: MLS_FIXTURES.commitAddCarolSha,
      status: 1,
      epochAuthHash: MLS_FIXTURES.bobAckOkAuthHash,
      ackSig: MLS_FIXTURES.bobAckOkSig,
      nowMs: nowMs + 7200,
    });
    expect(okAck.ok).toBe(true);
    if (okAck.ok) {
      expect(okAck.outcome).toBe("finalized");
      expect(okAck.mlsEpoch).toBe(2);
    }
    bobQ2.close();
  });

  it("9. Astra Fixes #4, #6, #7 & #8: Org MLS-only offboarding, reserved device immediate RFC 9421 auth, root_gen list scoping + 0->0 rejection, and initMlsGroup creator check", async () => {
    const nowMs = Date.now();
    const nowSec = Math.floor(nowMs / 1000);
    const ep = makeDefaultMp2Endpoint(env.DEFAULT_RELAY_URL);

    // Defect #6 + #7a: Reserve -> Bind -> IMMEDIATELY authenticate with reserved device via RFC 9421!
    const acctId = randomGlobalId();
    const rootKp = await generateCloudEd25519Keypair();
    const initDevId = randomGlobalId();
    const initDevKp = await generateCloudEd25519Keypair();
    const initCwt = await mintServerDeviceCwt({
      rootSeed32: rootKp.seed32,
      rootPubkey: rootKp.publicKey,
      devicePubkey: initDevKp.publicKey,
      nowMs,
    });
    const handle = `resauth_${acctId % 100000}`;
    await env.CONTROL_DB.prepare(
      `INSERT INTO accounts_index (account_id, handle, handle_norm, root_pubkey, status, created_at_ms, updated_at_ms)
       VALUES (?, ?, ?, ?, 0, ?, ?)`,
    )
      .bind(acctId, handle, handle.toLowerCase(), rootKp.publicKey, nowMs, nowMs)
      .run();
    const acctStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(acctId)));
    expect(
      (
        await acctStub.initAccount({
          accountId: acctId,
          rootPubkey: rootKp.publicKey,
          handle,
          deviceId: initDevId,
          devicePubkey: initDevKp.publicKey,
          deviceLabel: "init",
          deviceCwt: initCwt.cwtBytes,
          cwtExpiresMs: initCwt.cwtExpiresMs,
          nowMs,
        })
      ).ok,
    ).toBe(true);

    const rRes = await signedApiRequest({
      method: "POST",
      path: "/v1/devices/reserve",
      keyid: `${acctId}.root`,
      signingSeed32: rootKp.seed32,
      bodyObj: {},
      nowSec,
    });
    expect(rRes.status).toBe(201);
    const { device_id: reservedDevId } = (await rRes.json()) as { device_id: number };

    const newDevKp = await generateCloudEd25519Keypair();
    const bindBytes = await signDeviceBindingV1({
      accountId: acctId,
      rootGen: 1,
      deviceId: reservedDevId,
      deviceGen: 1,
      clientClass: 1,
      agentCapable: 0,
      custodyMode: 1,
      iatSec: nowSec - 10,
      expSec: nowSec + 86400 * 7,
      rootSeed32: rootKp.seed32,
      rootPubkey: rootKp.publicKey,
      devSeed32: newDevKp.seed32,
      devPubkey: newDevKp.publicKey,
    });
    const rBind = await signedApiRequest({
      method: "POST",
      path: "/v1/devices/binding",
      keyid: `${acctId}.root`,
      signingSeed32: rootKp.seed32,
      bodyObj: { binding_b64: bytesToBase64(bindBytes) },
      nowSec,
    });
    expect(rBind.status).toBe(200);

    // Defect #6: Reserved & bound device IMMEDIATELY creates an E2EE party via RFC 9421!
    const rCreateWithReserved = await signedApiRequest({
      method: "POST",
      path: "/v1/parties",
      keyid: `${acctId}.${reservedDevId}`,
      signingSeed32: newDevKp.seed32,
      bodyObj: {
        visibility: 0,
        join_mode: 0,
        relay_policy: 0,
        max_members: 12,
        endpoint_b64: bytesToBase64(ep),
        e2ee_mode: 1,
      },
      nowSec,
    });
    expect(rCreateWithReserved.status).toBe(201);

    // Defect #7a: Publish list at root_gen = 1, rotate root 1 -> 2, verify getLatestMlsDeviceList() returns null!
    const listGen1 = await signDeviceListV1({
      accountId: acctId,
      rootGen: 1,
      listVersion: 1,
      iatSec: nowSec - 10,
      expSec: nowSec + 86400 * 7,
      entries: [{ deviceId: reservedDevId, deviceGen: 1, mlsSigPubkey: newDevKp.publicKey }],
      rootSeed32: rootKp.seed32,
    });
    expect((await acctStub.publishMlsDeviceList({ listBytes: listGen1, nowMs })).ok).toBe(true);
    const nextRootKp = await generateCloudEd25519Keypair();
    // Verify mismatched oldCustodyMode (0 when account is custody_mode=1) is rejected with 409!
    const badOldCustodyRot = await signRootRotationV1({
      accountId: acctId,
      oldRootGen: 1,
      newRootGen: 2,
      oldCustodyMode: 0,
      newCustodyMode: 1,
      rotatedAtSec: nowSec,
      oldRootSeed32: rootKp.seed32,
      oldRootPubkey: rootKp.publicKey,
      newRootSeed32: nextRootKp.seed32,
      newRootPubkey: nextRootKp.publicKey,
    });
    const badOldRes = await acctStub.publishMlsRootRotation({ stmtBytes: badOldCustodyRot, nowMs });
    expect(badOldRes.ok).toBe(false);
    if (!badOldRes.ok) {
      expect(badOldRes.status).toBe(409);
      expect(badOldRes.error).toBe("old_custody_mode_mismatch");
    }

    const rot1to2 = await signRootRotationV1({
      accountId: acctId,
      oldRootGen: 1,
      newRootGen: 2,
      oldCustodyMode: 1,
      newCustodyMode: 1,
      rotatedAtSec: nowSec,
      oldRootSeed32: rootKp.seed32,
      oldRootPubkey: rootKp.publicKey,
      newRootSeed32: nextRootKp.seed32,
      newRootPubkey: nextRootKp.publicKey,
    });
    expect((await acctStub.publishMlsRootRotation({ stmtBytes: rot1to2, nowMs })).ok).toBe(true);
    const listAfterRot = await acctStub.getLatestMlsDeviceList();
    expect(listAfterRot.ok).toBe(true);
    if (listAfterRot.ok) {
      expect(listAfterRot.rootGen).toBe(2);
      expect(listAfterRot.list).toBeNull(); // Old root_gen=1 list MUST NOT be paired with root_gen=2!
    }

    // Defect #7b: Cloud-to-cloud 0 -> 0 root rotation MUST be rejected!
    const cloudAcctId = randomGlobalId();
    const cloudStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(cloudAcctId)));
    const cloudRootKp = await generateCloudEd25519Keypair();
    const cloudDevKp = await generateCloudEd25519Keypair();
    const cBoot = await cloudStub.initCloudAccount({
      accountId: cloudAcctId,
      handle: `cldrot_${cloudAcctId % 100000}`,
      rootPubkey: cloudRootKp.publicKey,
      rootSeed32: cloudRootKp.seed32,
      devicePubkey: cloudDevKp.publicKey,
      deviceLabel: "web",
      clientKind: "web",
      nowMs,
    });
    expect(cBoot.ok).toBe(true);
    const cloudNewKp = await generateCloudEd25519Keypair();
    const cloud0to0 = await signRootRotationV1({
      accountId: cloudAcctId,
      oldRootGen: 1,
      newRootGen: 2,
      oldCustodyMode: 0,
      newCustodyMode: 0,
      rotatedAtSec: nowSec,
      oldRootSeed32: cloudRootKp.seed32,
      oldRootPubkey: cloudRootKp.publicKey,
      newRootSeed32: cloudNewKp.seed32,
      newRootPubkey: cloudNewKp.publicKey,
    });
    const res0to0 = await cloudStub.publishMlsRootRotation({ stmtBytes: cloud0to0, nowMs });
    expect(res0to0.ok).toBe(false);
    if (!res0to0.ok) {
      expect(res0to0.status).toBe(400);
      expect(res0to0.error).toBe("cloud_root_rotation_unsupported");
    }

    // Defect #8: initMlsGroup rejects GroupInfo whose creator device_id != leader_device_id!
    const mismatchStub = env.PARTY_DO.get(env.PARTY_DO.idFromName("42001-creator-mismatch-test"));
    await mismatchStub.createParty({
      partyId: MLS_FIXTURES.partyId,
      leaderAccountId: 1001,
      leaderDeviceId: 5099, // Different from fixture creator 5001!
      leaderDeviceGen: 1,
      leaderRootPubkey: MLS_FIXTURES.aliceRootPk,
      leaderDevicePubkey: fakePubkey(81),
      leaderDeviceCwt: fakeCwt(81),
      leaderEndpoint: ep,
      visibility: 0,
      joinMode: 0,
      relayPolicy: 0,
      pinnedRelayUrl: "",
      maxMembers: 12,
      partyName: "Creator Mismatch",
      mp2Enabled: true,
      e2eeMode: 1,
      leaderHandle: "alice",
      leaderClient: "blackbird",
      nowMs,
    });
    await seedFixtureDsKey(mismatchStub, MLS_FIXTURES.partyId);
    const badInit = await mismatchStub.initMlsGroup({
      callerAccountId: 1001,
      callerDeviceId: 5099,
      groupId: MLS_FIXTURES.groupId,
      groupInfoBytes: MLS_FIXTURES.epoch0GroupInfo,
      nowMs,
    });
    expect(badInit.ok).toBe(false);
    if (!badInit.ok) {
      expect(badInit.status).toBe(403);
      expect(badInit.error).toBe("mls_creator_mismatch");
    }

    // Defect #4: Org offboarding catches account present ONLY in party_mls_members!
    const orgId = randomGlobalId();
    await env.CONTROL_DB.batch([
      env.CONTROL_DB.prepare(
        `INSERT OR IGNORE INTO accounts_index (account_id, handle, handle_norm, root_pubkey, status, created_at_ms, updated_at_ms)
         VALUES (1001, 'alice_o4', 'alice_o4', ?, 0, ?, ?)`,
      ).bind(MLS_FIXTURES.aliceRootPk, nowMs, nowMs),
      env.CONTROL_DB.prepare(
        `INSERT OR IGNORE INTO accounts_index (account_id, handle, handle_norm, root_pubkey, status, created_at_ms, updated_at_ms)
         VALUES (1002, 'bob_o4', 'bob_o4', ?, 0, ?, ?)`,
      ).bind(fakePubkey(82), nowMs, nowMs),
      env.CONTROL_DB.prepare(
        `INSERT INTO orgs (org_id, slug, display_name, status, external_policy, require_force_relays, max_seats, policy_version, created_at_ms, updated_at_ms)
         VALUES (?, ?, 'MLS Org 4', 0, 0, 0, 50, 1, ?, ?)`,
      ).bind(orgId, `mls-org4-${orgId % 100000}`, nowMs, nowMs),
      env.CONTROL_DB.prepare(
        `INSERT INTO org_members (org_id, account_id, role, status, joined_at_ms, updated_at_ms)
         VALUES (?, 1001, 2, 0, ?, ?)`,
      ).bind(orgId, nowMs, nowMs),
      env.CONTROL_DB.prepare(
        `INSERT INTO org_members (org_id, account_id, role, status, joined_at_ms, updated_at_ms)
         VALUES (?, 1002, 0, 0, ?, ?)`,
      ).bind(orgId, nowMs, nowMs),
    ]);
    const orgMlsOnlyStub = env.PARTY_DO.get(env.PARTY_DO.idFromName("42001-org-mls-only-test"));
    await orgMlsOnlyStub.createParty({
      partyId: MLS_FIXTURES.partyId,
      leaderAccountId: 1001,
      leaderDeviceId: 5001,
      leaderDeviceGen: 1,
      leaderRootPubkey: MLS_FIXTURES.aliceRootPk,
      leaderDevicePubkey: fakePubkey(83),
      leaderDeviceCwt: fakeCwt(83),
      leaderEndpoint: ep,
      visibility: 0,
      joinMode: 0,
      relayPolicy: 0,
      pinnedRelayUrl: "",
      maxMembers: 12,
      orgId,
      policyVersion: 1,
      partyName: "Org MLS-Only",
      mp2Enabled: true,
      e2eeMode: 1,
      leaderHandle: "alice",
      leaderClient: "blackbird",
      nowMs,
    });
    await seedFixtureDsKey(orgMlsOnlyStub, MLS_FIXTURES.partyId);
    await orgMlsOnlyStub.initMlsGroup({
      callerAccountId: 1001,
      callerDeviceId: 5001,
      groupId: MLS_FIXTURES.groupId,
      groupInfoBytes: MLS_FIXTURES.epoch0GroupInfo,
      nowMs,
    });
    const o4Inv = await orgMlsOnlyStub.registerMlsInvite({
      callerAccountId: 1001,
      callerDeviceId: 5001,
      tokenHash: await sha256(MLS_FIXTURES.serverInviteToken),
      maxUses: 5,
      expiresAtMs: MLS_FIXTURES.expSec * 1000,
      nowMs,
    });
    await orgMlsOnlyStub.submitMlsKeyPackage({
      accountId: 1002,
      deviceId: 5002,
      inviteId: o4Inv.ok ? o4Inv.inviteId : null,
      serverInviteToken: MLS_FIXTURES.serverInviteToken,
      kpBlob: MLS_FIXTURES.bobKeyPackage,
      joinProof: MLS_FIXTURES.bobJoinProof,
      expiresAtMs: MLS_FIXTURES.expSec * 1000,
      nowMs,
    });
    // Add Bob to MLS WITHOUT adding Bob to party_members / party_account_members!
    expect(
      (
        await orgMlsOnlyStub.submitMlsCommit({
          callerAccountId: 1001,
          callerDeviceId: 5001,
          commitBytes: MLS_FIXTURES.commit1,
          welcomes: [
            {
              targetDeviceId: 5002,
              kpRef: MLS_FIXTURES.bobKpRef,
              welcomeBlob: MLS_FIXTURES.welcome1,
              welcomeAuthBlob: MLS_FIXTURES.welcomeAuth1,
            },
          ],
          nowMs,
        })
      ).ok,
    ).toBe(true);

    await offboardOrgMember(env, {
      orgId,
      actorAccountId: 1001,
      isRootOrOwnerTrusted: true,
      targetAccountId: 1002,
      nowMs: nowMs + 50,
    });
    const enf4 = await orgMlsOnlyStub.enforceOrgPolicy(nowMs + 60, 2);
    expect(enf4.ok).toBe(true);
    expect(enf4.evictedAccounts).toContain(1002);
    const props4 = await orgMlsOnlyStub.getPendingMlsProposals(nowMs + 70, {
      accountId: 1001,
      deviceId: 5001,
    });
    expect(props4.ok).toBe(true);
    if (props4.ok) {
      expect(props4.mlsRekeyRequired).toBe(true);
      expect(props4.proposals).toHaveLength(1);
      expect(props4.proposals[0]!.targetDeviceId).toBe(5002);
    }

    // Defect #9c: Offboarded Bob calling getMlsCommits / getMlsWelcome AFTER org offboarding MUST be rejected!
    const bobCommitsAfterOffboard = await orgMlsOnlyStub.getMlsCommits(1, 32, nowMs + 80, {
      accountId: 1002,
      deviceId: 5002,
    });
    expect(bobCommitsAfterOffboard.ok).toBe(false);
    if (!bobCommitsAfterOffboard.ok) expect(bobCommitsAfterOffboard.status).toBe(404);

    const bobWelcomeAfterOffboard = await orgMlsOnlyStub.getMlsWelcome(5002, nowMs + 80, 1002);
    expect(bobWelcomeAfterOffboard.ok).toBe(false);
    if (!bobWelcomeAfterOffboard.ok) expect(bobWelcomeAfterOffboard.status).toBe(404);
  });

  it("10. Astra Fixes #9 & #10: Reject device_id=0 before invite spend, strip clear agent metadata on entry/presence, enforce dedicated e2ee_ephemeral rate bucket (burst 2, 1/5s), and fail closed on e2ee_mode D1 errors", async () => {
    const nowMs = Date.now();
    const ep = makeDefaultMp2Endpoint(env.DEFAULT_RELAY_URL);
    const stub = env.PARTY_DO.get(env.PARTY_DO.idFromName("42001-framing-rl-test"));

    await stub.createParty({
      partyId: MLS_FIXTURES.partyId,
      leaderAccountId: 1001,
      leaderDeviceId: 5001,
      leaderDeviceGen: 1,
      leaderRootPubkey: MLS_FIXTURES.aliceRootPk,
      leaderDevicePubkey: fakePubkey(91),
      leaderDeviceCwt: fakeCwt(91),
      leaderEndpoint: ep,
      visibility: 0,
      joinMode: 0,
      relayPolicy: 0,
      pinnedRelayUrl: "",
      maxMembers: 12,
      partyName: "Framing RL Room",
      mp2Enabled: true,
      e2eeMode: 1,
      leaderHandle: "alice",
      leaderClient: "blackbird",
      leaderAgentName: "leaked-leader-agent",
      nowMs,
    });
    await seedFixtureDsKey(stub, MLS_FIXTURES.partyId);
    await stub.initMlsGroup({
      callerAccountId: 1001,
      callerDeviceId: 5001,
      groupId: MLS_FIXTURES.groupId,
      groupInfoBytes: MLS_FIXTURES.epoch0GroupInfo,
      nowMs,
    });

    // Defect #9a: Mint link invite, attempt browser admitAccountViaInvite -> 403 WITHOUT spending invite!
    const linkInv = await stub.mintPartyInviteLink({
      callerAccountId: 1001,
      maxUses: 1,
      ttlSec: 3600,
      nowMs,
    });
    expect(linkInv.ok).toBe(true);
    const invRowsBefore = await stub.listPartyInvites({ callerAccountId: 1001, nowMs });
    expect(invRowsBefore.ok && invRowsBefore.invites.length === 1).toBe(true);
    const browserAdmit = await stub.admitAccountViaInvite({
      accountId: 1002,
      handle: "bob",
      inviteSecretHash: null,
      isBrowser: true,
      nowMs,
    });
    expect(browserAdmit.ok).toBe(false);
    if (!browserAdmit.ok) {
      expect(browserAdmit.status).toBe(403);
      expect(browserAdmit.error).toBe("e2ee_device_id_required");
    }
    const invRowsAfter = await stub.listPartyInvites({ callerAccountId: 1001, nowMs });
    expect(invRowsAfter.ok && invRowsAfter.invites[0]!.useCount === 0).toBe(true);

    // Defect #9b: enterRoomMp2 with deviceId = 0 rejected 403!
    const zeroEnter = await stub.enterRoomMp2({
      accountId: 1002,
      deviceId: 0,
      deviceGen: 1,
      handle: "bob",
      client: "web",
      agentName: "leaked",
      rootPubkey: fakePubkey(92),
      devicePubkey: fakePubkey(93),
      deviceCwt: fakeCwt(92),
      endpoint: ep,
      inviteSecretHash: null,
      byRoomCode: false,
      isFriendOfLeader: true,
      blockedByLeader: false,
      nowMs,
    });
    expect(zeroEnter.ok).toBe(false);
    if (!zeroEnter.ok) expect(zeroEnter.status).toBe(403);

    // Defect #10a: enterRoomMp2 with non-empty agentName on e2ee_mode=1 strips agent_name & agent_state!
    const inv10 = await stub.registerMlsInvite({
      callerAccountId: 1001,
      callerDeviceId: 5001,
      tokenHash: await sha256(MLS_FIXTURES.serverInviteToken),
      maxUses: 5,
      expiresAtMs: MLS_FIXTURES.expSec * 1000,
      nowMs,
    });
    await stub.submitMlsKeyPackage({
      accountId: 1002,
      deviceId: 5002,
      inviteId: inv10.ok ? inv10.inviteId : null,
      serverInviteToken: MLS_FIXTURES.serverInviteToken,
      kpBlob: MLS_FIXTURES.bobKeyPackage,
      joinProof: MLS_FIXTURES.bobJoinProof,
      expiresAtMs: MLS_FIXTURES.expSec * 1000,
      nowMs,
    });
    await stub.createRoomInvite({ callerAccountId: 1001, targetAccountId: 1002, ttlSec: 3600, nowMs });
    const bobEnter10 = await stub.enterRoomMp2({
      accountId: 1002,
      deviceId: 5002,
      deviceGen: 1,
      handle: "bob",
      client: "blackbird",
      agentName: "SECRET_AGENT_NAME",
      rootPubkey: fakePubkey(92),
      devicePubkey: fakePubkey(93),
      deviceCwt: fakeCwt(92),
      endpoint: ep,
      inviteSecretHash: null,
      byRoomCode: false,
      isFriendOfLeader: true,
      blockedByLeader: false,
      nowMs,
    });
    expect(bobEnter10.ok).toBe(true);
    if (bobEnter10.ok) {
      for (const m of bobEnter10.members) {
        expect(m.agent_name).toBe("");
        expect(m.agent_state).toBe("");
        expect(m.agent_summary).toBeUndefined();
      }
    }
    const storedMeta = await runInDurableObject(stub, async (_inst, state) => {
      return state.storage.sql
        .exec("SELECT agent_name, agent_state, agent_summary FROM party_members WHERE device_id = 5002")
        .toArray()[0]!;
    });
    expect(storedMeta.agent_name).toBe("");
    expect(storedMeta.agent_state).toBe("");
    expect(storedMeta.agent_summary).toBe("");

    // Finalize Commit 1 so Bob is in party_mls_members & open Bob's WS
    expect(
      (
        await stub.submitMlsCommit({
          callerAccountId: 1001,
          callerDeviceId: 5001,
          commitBytes: MLS_FIXTURES.commit1,
          welcomes: [
            {
              targetDeviceId: 5002,
              kpRef: MLS_FIXTURES.bobKpRef,
              welcomeBlob: MLS_FIXTURES.welcome1,
              welcomeAuthBlob: MLS_FIXTURES.welcomeAuth1,
            },
          ],
          nowMs,
        })
      ).ok,
    ).toBe(true);

    const bobWsResp = await stub.fetch(
      new Request(`https://${AUTHORITY}/v1/parties/${MLS_FIXTURES.partyId}/ws`, {
        headers: {
          upgrade: "websocket",
          connection: "Upgrade",
          "sec-websocket-protocol": "mp2",
          "x-mp-account-id": "1002",
          "x-mp-device-id": "5002",
          "x-mp-device-gen": "1",
          "x-mp-handle": "bob",
          "x-mp-client": "blackbird",
          "x-mp-agent-name": "SHOULD_BE_STRIPPED",
        },
      }),
    );
    expect(bobWsResp.status).toBe(101);
    const bobWs = bobWsResp.webSocket!;
    bobWs.accept();
    const bobQ = makeWsQueue(bobWs);
    const hello = await bobQ.nextJson<{
      t: string;
      members: Array<{ agent_name: string; agent_state: string; agent_summary?: string }>;
    }>();
    expect(hello.t).toBe("hello");
    for (const m of hello.members) {
      expect(m.agent_name).toBe("");
      expect(m.agent_state).toBe("");
      expect(m.agent_summary).toBeUndefined();
    }

    // Defect #10b: Dedicated e2ee_ephemeral rate bucket (burst = 2, 1 per 5 s):
    // 1st and 2nd ephemeral sends succeed; 3rd immediate ephemeral send returns rate_limited!
    const ephB64 = bytesToBase64(MLS_FIXTURES.bobEphSeq2);
    for (let i = 1; i <= 2; i++) {
      await runInDurableObject(stub, async (_inst, state) => {
        state.storage.sql.exec("DELETE FROM party_mls_device_highwater WHERE device_id = 5002");
      });
      bobWs.send(
        JSON.stringify({
          v: 2,
          t: "send",
          client_msg_id: `eph-burst-${i}`,
          kind: "e2ee_ephemeral",
          target: "*",
          body_encoding: "opaque_b64",
          body: ephB64,
        }),
      );
      const ack = await bobQ.waitForType("ack");
      expect(ack.client_msg_id).toBe(`eph-burst-${i}`);
    }
    await runInDurableObject(stub, async (_inst, state) => {
      state.storage.sql.exec("DELETE FROM party_mls_device_highwater WHERE device_id = 5002");
    });
    bobWs.send(
      JSON.stringify({
        v: 2,
        t: "send",
        client_msg_id: "eph-burst-3-limited",
        kind: "e2ee_ephemeral",
        target: "*",
        body_encoding: "opaque_b64",
        body: ephB64,
      }),
    );
    const rlErr = await bobQ.waitForType("error");
    expect(rlErr.code).toBe("rate_limited");
    bobQ.close();

    // Defect #10c: createMp2RoomForCaller with e2eeMode=1 fails closed (503 e2ee_schema_unavailable) on D1 error!
    const { createMp2RoomForCaller } = await import("../src/rooms_and_cloud");
    const testAcctId = randomGlobalId();
    const testDevId = randomGlobalId();
    const rKp = await generateCloudEd25519Keypair();
    const dKp = await generateCloudEd25519Keypair();
    const dCwt = await mintServerDeviceCwt({
      rootSeed32: rKp.seed32,
      rootPubkey: rKp.publicKey,
      devicePubkey: dKp.publicKey,
      nowMs,
    });
    const tStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(testAcctId)));
    await tStub.initAccount({
      accountId: testAcctId,
      rootPubkey: rKp.publicKey,
      handle: `failclosed_${testAcctId % 100000}`,
      deviceId: testDevId,
      devicePubkey: dKp.publicKey,
      deviceLabel: "cli",
      deviceCwt: dCwt.cwtBytes,
      cwtExpiresMs: dCwt.cwtExpiresMs,
      nowMs,
    });
    const failingDb = {
      prepare() {
        return {
          bind() {
            return {
              async run() {
                throw new Error("no such column: e2ee_mode");
              },
            };
          },
        };
      },
    } as unknown as D1Database;
    const failRes = await createMp2RoomForCaller({
      env: { ...env, CONTROL_DB: failingDb } as Env,
      accountId: testAcctId,
      deviceId: testDevId,
      handle: `failclosed_${testAcctId % 100000}`,
      client: "blackbird",
      agentName: "",
      partyName: "Should Fail Closed",
      e2eeMode: 1,
      nowMs,
    });
    expect(failRes.ok).toBe(false);
    if (!failRes.ok) {
      expect(failRes.status).toBe(503);
      expect(failRes.error).toBe("e2ee_schema_unavailable");
    }
  });

  it("11. AccountDO.consumeRoomHandoffNonce atomic replay defense + x-mp-room-assertion authentication on /v1/parties/:id/mls/*, /v1/devices/*, and /ws/v2/:id", async () => {
    const { mintRoomAssertionHeader } = await import("../src/room_client/handoff");
    const nowMs = Date.now();
    const accountId = randomGlobalId();
    const deviceId = randomGlobalId();
    const rootKp = await generateCloudEd25519Keypair();
    const devKp = await generateCloudEd25519Keypair();
    const devCwt = await mintServerDeviceCwt({
      rootSeed32: rootKp.seed32,
      rootPubkey: rootKp.publicKey,
      devicePubkey: devKp.publicKey,
      nowMs,
    });
    const handle = `handoff_${accountId % 100000}`;
    await env.CONTROL_DB.prepare(
      `INSERT INTO accounts_index (account_id, handle, handle_norm, root_pubkey, status, created_at_ms, updated_at_ms)
       VALUES (?, ?, ?, ?, 0, ?, ?)`,
    )
      .bind(accountId, handle, handle, rootKp.publicKey, nowMs, nowMs)
      .run();

    const acctStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(accountId)));
    const initRes = await acctStub.initAccount({
      accountId,
      rootPubkey: rootKp.publicKey,
      handle,
      deviceId,
      devicePubkey: devKp.publicKey,
      deviceLabel: "browser-e2ee",
      deviceCwt: devCwt.cwtBytes,
      cwtExpiresMs: devCwt.cwtExpiresMs,
      nowMs,
    });
    expect(initRes.ok).toBe(true);

    // 1. AccountDO.consumeRoomHandoffNonce: first use succeeds, immediate replay rejected atomically!
    const nonceB64u = bytesToBase64Url(crypto.getRandomValues(new Uint8Array(16)));
    const expMs = nowMs + 60_000;
    const first = await acctStub.consumeRoomHandoffNonce(nonceB64u, expMs, nowMs);
    expect(first).toEqual({ ok: true });

    const replay = await acctStub.consumeRoomHandoffNonce(nonceB64u, expMs, nowMs + 1000);
    expect(replay).toEqual({ ok: false, error: "handoff_replayed" });

    // Expired nonce rejected
    const expired = await acctStub.consumeRoomHandoffNonce("expiredNonce1234", nowMs - 1, nowMs);
    expect(expired).toEqual({ ok: false, error: "handoff_expired" });

    // 2. x-mp-room-assertion authentication on multiplayer-api
    const secret = "test-room-handoff-secret-32bytes-minimum!!";
    const envWithSecret: Env = { ...(env as Env), ROOM_HANDOFF_SECRET: secret };
    const envWithoutSecret: Env = { ...(env as Env), ROOM_HANDOFF_SECRET: undefined };
    const partyId = randomGlobalId();
    const ep = makeDefaultMp2Endpoint(env.DEFAULT_RELAY_URL);
    await env.CONTROL_DB.prepare(
      `INSERT INTO party_directory (party_id, leader_account_id, state, created_at_ms, e2ee_mode)
       VALUES (?, ?, 0, ?, 1)`,
    )
      .bind(partyId, accountId, nowMs)
      .run();
    const partyStub = env.PARTY_DO.get(env.PARTY_DO.idFromName(String(partyId)));
    const createdParty = await partyStub.createParty({
      partyId,
      leaderAccountId: accountId,
      leaderDeviceId: deviceId,
      leaderDeviceGen: 1,
      leaderRootPubkey: rootKp.publicKey,
      leaderDevicePubkey: devKp.publicKey,
      leaderDeviceCwt: devCwt.cwtBytes,
      leaderEndpoint: ep,
      visibility: 0,
      joinMode: 0,
      relayPolicy: 0,
      pinnedRelayUrl: "",
      maxMembers: 12,
      partyName: "Assertion Room",
      mp2Enabled: true,
      e2eeMode: 1,
      leaderHandle: handle,
      leaderClient: "web-e2ee",
      nowMs,
    });
    expect(createdParty.ok).toBe(true);

    const devPkB64u = bytesToBase64Url(devKp.publicKey);
    const validAssertion = await mintRoomAssertionHeader({
      accountId,
      devicePubkeyB64u: devPkB64u,
      partyId,
      tsMs: nowMs,
      secret,
    });

    // 2a. Missing ROOM_HANDOFF_SECRET fails closed (401)!
    const noSecretResp = await apiWorker.fetch(
      new Request(`https://${AUTHORITY}/v1/parties/${partyId}/mls/proposals/pending`, {
        method: "GET",
        headers: { "x-mp-room-assertion": validAssertion },
      }),
      envWithoutSecret,
    );
    expect(noSecretResp.status).toBe(401);

    // 2b. Bare unauthenticated x-mp-room-* headers without x-mp-room-assertion fail closed (401)!
    const bareHeadersResp = await apiWorker.fetch(
      new Request(`https://${AUTHORITY}/v1/parties/${partyId}/mls/proposals/pending`, {
        method: "GET",
        headers: {
          "x-mp-room-account-id": String(accountId),
          "x-mp-room-device-id": String(deviceId),
        },
      }),
      envWithSecret,
    );
    expect(bareHeadersResp.status).toBe(401);

    // 2c. Party ID mismatch between assertion and URL path fails closed (403)!
    const wrongPartyAssertion = await mintRoomAssertionHeader({
      accountId,
      devicePubkeyB64u: devPkB64u,
      partyId: partyId + 1,
      tsMs: nowMs,
      secret,
    });
    const mismatchResp = await apiWorker.fetch(
      new Request(`https://${AUTHORITY}/v1/parties/${partyId}/mls/proposals/pending`, {
        method: "GET",
        headers: { "x-mp-room-assertion": wrongPartyAssertion },
      }),
      envWithSecret,
    );
    expect(mismatchResp.status).toBe(403);

    // 2d. Valid assertion on /v1/parties/:id/mls/proposals/pending and /mls/key-packages succeeds!
    const okMlsResp = await apiWorker.fetch(
      new Request(`https://${AUTHORITY}/v1/parties/${partyId}/mls/proposals/pending`, {
        method: "GET",
        headers: { "x-mp-room-assertion": validAssertion },
      }),
      envWithSecret,
    );
    expect(okMlsResp.status).toBe(200);

    const okKpsResp = await apiWorker.fetch(
      new Request(`https://${AUTHORITY}/v1/parties/${partyId}/mls/key-packages`, {
        method: "GET",
        headers: { "x-mp-room-assertion": validAssertion },
      }),
      envWithSecret,
    );
    expect(okKpsResp.status).toBe(200);
    const okKpsJson = (await okKpsResp.json()) as { ok: boolean; key_packages: unknown[] };
    expect(okKpsJson.ok).toBe(true);
    expect(Array.isArray(okKpsJson.key_packages)).toBe(true);

    // 2e. P1-1: Blanket /v1/devices/* is NO LONGER room-assertion eligible (rejects /v1/devices/list & /v1/devices/me/renew with 401),
    //     while /v1/accounts/me/mls/device-list remains accessible via valid x-mp-room-assertion!
    const blockedDevListResp = await apiWorker.fetch(
      new Request(`https://${AUTHORITY}/v1/devices/list`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-mp-room-assertion": validAssertion,
        },
        body: JSON.stringify({ list_b64: "AAAA" }),
      }),
      envWithSecret,
    );
    expect(blockedDevListResp.status).toBe(401);

    const blockedRenewResp = await apiWorker.fetch(
      new Request(`https://${AUTHORITY}/v1/devices/me/renew`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-mp-room-assertion": validAssertion,
        },
        body: "{}",
      }),
      envWithSecret,
    );
    expect(blockedRenewResp.status).toBe(401);

    const okAcctDevListResp = await apiWorker.fetch(
      new Request(`https://${AUTHORITY}/v1/accounts/me/mls/device-list`, {
        method: "GET",
        headers: { "x-mp-room-assertion": validAssertion },
      }),
      envWithSecret,
    );
    expect(okAcctDevListResp.status).toBe(200);

    // 2f. /ws/v2/:id without assertion fails closed (401); with valid assertion upgrades (101)!
    const unauthWsResp = await apiWorker.fetch(
      new Request(`https://${AUTHORITY}/ws/v2/${partyId}`, {
        method: "GET",
        headers: {
          upgrade: "websocket",
          connection: "Upgrade",
          "sec-websocket-protocol": "mp2",
        },
      }),
      envWithSecret,
    );
    expect(unauthWsResp.status).toBe(401);

    const authWsResp = await apiWorker.fetch(
      new Request(`https://${AUTHORITY}/ws/v2/${partyId}`, {
        method: "GET",
        headers: {
          upgrade: "websocket",
          connection: "Upgrade",
          "sec-websocket-protocol": "mp2",
          "x-mp-room-assertion": validAssertion,
        },
      }),
      envWithSecret,
    );
    expect(authWsResp.status).toBe(101);
    if (authWsResp.webSocket) {
      authWsResp.webSocket.accept();
      authWsResp.webSocket.close(1000, "test_done");
    }
  });

  it("12. Wave 1 Security Fixes (P0-8, P0-10, P1-3, P1-4, P2-6, P2-7): portal kick/leave exclusion barrier, evicted committer rejection, solo/leader MLS invariants, Take Custody revocation, uniform 404 welcomes, and disband purge", async () => {
    const nowMs = Date.now();
    const ep = makeDefaultMp2Endpoint(env.DEFAULT_RELAY_URL);

    // A. P0-10: dsPrivkeyOverride MUST be ignored on non-loopback EXPECTED_AUTHORITY (api.multiplayer.tech)!
    const dsGuardStub = env.PARTY_DO.get(env.PARTY_DO.idFromName("w1-ds-override-guard"));
    await dsGuardStub.createParty({
      partyId: MLS_FIXTURES.partyId,
      leaderAccountId: 1001,
      leaderDeviceId: 5001,
      leaderDeviceGen: 1,
      leaderRootPubkey: MLS_FIXTURES.aliceRootPk,
      leaderDevicePubkey: fakePubkey(1),
      leaderDeviceCwt: fakeCwt(1),
      leaderEndpoint: ep,
      visibility: 0,
      joinMode: 0,
      relayPolicy: 0,
      pinnedRelayUrl: "",
      maxMembers: 12,
      partyName: "DS Override Guard",
      mp2Enabled: true,
      e2eeMode: 1,
      leaderHandle: "alice",
      leaderClient: "blackbird",
      nowMs,
    });
    const ignoredOverride = await dsGuardStub.initMlsGroup({
      callerAccountId: 1001,
      callerDeviceId: 5001,
      groupId: MLS_FIXTURES.groupId,
      groupInfoBytes: MLS_FIXTURES.epoch0GroupInfo,
      dsPrivkeyOverride: MLS_FIXTURES.dsPrivkey,
      dsPubkeyOverride: MLS_FIXTURES.dsPubkey,
      nowMs,
    });
    // Fails because override was NOT applied and random DS key mismatches fixture GroupInfo!
    expect(ignoredOverride.ok).toBe(false);

    // B. P0-8 & P1-3 & P2-6 & P2-7: Kick/Leave barrier, non-leader invite rejection, solo KP guard, uniform 404 welcomes, disband purge!
    const roomStub = env.PARTY_DO.get(env.PARTY_DO.idFromName("w1-p08-kick-leave"));
    await roomStub.createParty({
      partyId: MLS_FIXTURES.partyId,
      leaderAccountId: 1001,
      leaderDeviceId: 5001,
      leaderDeviceGen: 1,
      leaderRootPubkey: MLS_FIXTURES.aliceRootPk,
      leaderDevicePubkey: fakePubkey(2),
      leaderDeviceCwt: fakeCwt(2),
      leaderEndpoint: ep,
      visibility: 0,
      joinMode: 0,
      relayPolicy: 0,
      pinnedRelayUrl: "",
      maxMembers: 12,
      partyName: "Kick Leave MLS",
      mp2Enabled: true,
      e2eeMode: 1,
      leaderHandle: "alice",
      leaderClient: "blackbird",
      nowMs,
    });
    await seedFixtureDsKey(roomStub, MLS_FIXTURES.partyId);
    expect(
      (
        await roomStub.initMlsGroup({
          callerAccountId: 1001,
          callerDeviceId: 5001,
          groupId: MLS_FIXTURES.groupId,
          groupInfoBytes: MLS_FIXTURES.epoch0GroupInfo,
          nowMs,
        })
      ).ok,
    ).toBe(true);

    // P2-6: Outsider gets uniform 404 on getMlsWelcome & ackMlsWelcome!
    const outsiderW = await roomStub.getMlsWelcome(9999, nowMs, 9999);
    expect(outsiderW).toEqual({ ok: false, status: 404, error: "not_found" });
    const outsiderAck = await roomStub.ackMlsWelcome(9999, 1, 9999);
    expect(outsiderAck).toEqual({ ok: false, status: 404, error: "not_found" });

    // Admit Bob into party_members & MLS epoch 1
    const inv = await roomStub.registerMlsInvite({
      callerAccountId: 1001,
      callerDeviceId: 5001,
      tokenHash: await sha256(MLS_FIXTURES.serverInviteToken),
      maxUses: 5,
      expiresAtMs: MLS_FIXTURES.expSec * 1000,
      nowMs,
    });
    expect(inv.ok).toBe(true);
    if (!inv.ok) throw new Error("inv failed");
    expect(
      (
        await roomStub.submitMlsKeyPackage({
          accountId: 1002,
          deviceId: 5002,
          inviteId: inv.inviteId,
          serverInviteToken: MLS_FIXTURES.serverInviteToken,
          kpBlob: MLS_FIXTURES.bobKeyPackage,
          joinProof: MLS_FIXTURES.bobJoinProof,
          expiresAtMs: MLS_FIXTURES.expSec * 1000,
          nowMs,
        })
      ).ok,
    ).toBe(true);
    await roomStub.createRoomInvite({ callerAccountId: 1001, targetAccountId: 1002, ttlSec: 3600, nowMs });
    await roomStub.enterRoomMp2({
      accountId: 1002,
      deviceId: 5002,
      deviceGen: 1,
      handle: "bob",
      client: "blackbird",
      agentName: "",
      rootPubkey: fakePubkey(20),
      devicePubkey: fakePubkey(21),
      deviceCwt: fakeCwt(20),
      endpoint: ep,
      inviteSecretHash: null,
      byRoomCode: false,
      isFriendOfLeader: true,
      blockedByLeader: false,
      nowMs,
    });
    expect(
      (
        await roomStub.submitMlsCommit({
          callerAccountId: 1001,
          callerDeviceId: 5001,
          commitBytes: MLS_FIXTURES.commit1,
          welcomes: [
            {
              targetDeviceId: 5002,
              kpRef: MLS_FIXTURES.bobKpRef,
              welcomeBlob: MLS_FIXTURES.welcome1,
              welcomeAuthBlob: MLS_FIXTURES.welcomeAuth1,
            },
          ],
          nowMs,
        })
      ).ok,
    ).toBe(true);

    // P1-3: Non-leader Bob CANNOT register an MLS invite!
    const bobInv = await roomStub.registerMlsInvite({
      callerAccountId: 1002,
      callerDeviceId: 5002,
      tokenHash: await sha256(new Uint8Array(32).fill(9)),
      maxUses: 1,
      expiresAtMs: MLS_FIXTURES.expSec * 1000,
      nowMs,
    });
    expect(bobInv).toEqual({ ok: false, status: 403, error: "not_leader" });

    // P1-3: Leader CANNOT downgrade multi -> solo while Bob is in party_mls_members!
    const badSolo = await roomStub.updatePartySettings({
      callerAccountId: 1001,
      partyKind: 1,
      nowMs,
    });
    expect(badSolo).toEqual({ ok: false, status: 409, error: "multi_has_other_members" });

    // P0-8: Portal host kick (`kickAccountForHost`) MUST trigger MLS exclusion barrier & revoke MLS invites!
    const kickRes = await roomStub.kickAccountForHost({
      callerAccountId: 1001,
      targetAccountId: 1002,
      ban: true,
      nowMs: nowMs + 10,
    });
    expect(kickRes.ok).toBe(true);

    const pendingAfterKick = await roomStub.getPendingMlsProposals(nowMs + 20, {
      accountId: 1001,
      deviceId: 5001,
    });
    expect(pendingAfterKick.ok).toBe(true);
    if (pendingAfterKick.ok) {
      expect(pendingAfterKick.mlsRekeyRequired).toBe(true);
      expect(pendingAfterKick.proposals.some((p) => p.targetDeviceId === 5002)).toBe(true);
    }

    // P0-8: Banned/evicted Bob CANNOT submit an MLS commit (rejected 403 banned)!
    const bobCommitAttempt = await roomStub.submitMlsCommit({
      callerAccountId: 1002,
      callerDeviceId: 5002,
      commitBytes: MLS_FIXTURES.commitRemBob,
      welcomes: [],
      nowMs: nowMs + 25,
    });
    expect(bobCommitAttempt.ok).toBe(false);
    if (!bobCommitAttempt.ok) expect(bobCommitAttempt.status).toBe(403);

    // P2-7: Disbanding party purges ALL party_mls_* tables!
    const disbRes = await roomStub.disbandPartyForLeaderAccount(1001, nowMs + 30);
    expect(disbRes.ok).toBe(true);
    const mlsCountsAfterDisband = await runInDurableObject(roomStub, async (_inst, state) => ({
      dsKey: Number(state.storage.sql.exec("SELECT COUNT(*) AS c FROM party_mls_ds_key").toArray()[0]!.c),
      pubState: Number(state.storage.sql.exec("SELECT COUNT(*) AS c FROM party_mls_public_state").toArray()[0]!.c),
      members: Number(state.storage.sql.exec("SELECT COUNT(*) AS c FROM party_mls_members").toArray()[0]!.c),
      proposals: Number(state.storage.sql.exec("SELECT COUNT(*) AS c FROM party_mls_proposals").toArray()[0]!.c),
      commits: Number(state.storage.sql.exec("SELECT COUNT(*) AS c FROM party_mls_commits").toArray()[0]!.c),
      invites: Number(state.storage.sql.exec("SELECT COUNT(*) AS c FROM party_mls_invites").toArray()[0]!.c),
    }));
    expect(mlsCountsAfterDisband).toEqual({
      dsKey: 0,
      pubState: 0,
      members: 0,
      proposals: 0,
      commits: 0,
      invites: 0,
    });

    // C. P1-3: Solo party rejects non-leader KeyPackage with 403 solo_party_self_only!
    const soloStub = env.PARTY_DO.get(env.PARTY_DO.idFromName("w1-solo-kp-guard"));
    await soloStub.createParty({
      partyId: MLS_FIXTURES.partyId,
      leaderAccountId: 1001,
      leaderDeviceId: 5001,
      leaderDeviceGen: 1,
      leaderRootPubkey: MLS_FIXTURES.aliceRootPk,
      leaderDevicePubkey: fakePubkey(3),
      leaderDeviceCwt: fakeCwt(3),
      leaderEndpoint: ep,
      visibility: 0,
      joinMode: 0,
      relayPolicy: 0,
      pinnedRelayUrl: "",
      maxMembers: 12,
      partyName: "Solo Fleet",
      partyKind: 1,
      mp2Enabled: true,
      e2eeMode: 1,
      leaderHandle: "alice",
      leaderClient: "blackbird",
      nowMs,
    });
    await seedFixtureDsKey(soloStub, MLS_FIXTURES.partyId);
    await soloStub.initMlsGroup({
      callerAccountId: 1001,
      callerDeviceId: 5001,
      groupId: MLS_FIXTURES.groupId,
      groupInfoBytes: MLS_FIXTURES.epoch0GroupInfo,
      nowMs,
    });
    const soloKpRej = await soloStub.submitMlsKeyPackage({
      accountId: 1002,
      deviceId: 5002,
      inviteId: null,
      serverInviteToken: null,
      kpBlob: MLS_FIXTURES.bobKeyPackage,
      joinProof: MLS_FIXTURES.bobJoinProof,
      expiresAtMs: MLS_FIXTURES.expSec * 1000,
      nowMs,
    });
    expect(soloKpRej).toEqual({ ok: false, status: 403, error: "solo_party_self_only" });

    // D. P1-4: Take Custody (0 -> 1) revokes all cloud sessions, non-root web sessions, recovery email, and rejects authenticateCloudSession!
    const {
      decryptCloudSigningSeed,
      hashCloudSessionSecret,
      parseCloudSessionToken,
    } = await import("../src/cloud_crypto");
    const tcAcctId = randomGlobalId();
    const tcRootKp = await generateCloudEd25519Keypair();
    const tcDevKp = await generateCloudEd25519Keypair();
    const tcStub = env.ACCOUNT_DO.get(env.ACCOUNT_DO.idFromName(String(tcAcctId)));
    const tcInit = await tcStub.initCloudAccount({
      accountId: tcAcctId,
      handle: `tc_${tcAcctId}`,
      rootPubkey: tcRootKp.publicKey,
      rootSeed32: tcRootKp.seed32,
      devicePubkey: tcDevKp.publicKey,
      deviceLabel: "CLI",
      clientKind: "blackbird",
      nowMs,
    });
    expect(tcInit.ok).toBe(true);
    if (!tcInit.ok) throw new Error("tcInit failed");
    await tcStub.setRecoveryEmailMasked("a***@example.com");
    const webTok = crypto.getRandomValues(new Uint8Array(32));
    const webHash = await sha256(new Uint8Array([...textEnc.encode("mpwebsess1:"), ...webTok]));
    await tcStub.createCloudWebSession({
      approvedDeviceId: tcInit.deviceId,
      approvedCwtExpiresMs: tcInit.cwtExpiresMs,
      requesterCountry: "US",
      requesterClient: "Browser",
      tokenHash: webHash,
    });
    const parsedCs = parseCloudSessionToken(tcInit.sessionToken)!;
    const csHash = await hashCloudSessionSecret(parsedCs.rawSecret);
    expect((await tcStub.authenticateCloudSession({ tokenHash: csHash, nowMs })).ok).toBe(true);

    // Rotate 0 -> 1 (Take Custody)
    const encSeedTc = await runInDurableObject(tcStub, async (_inst, state) =>
      toUint8Array(
        state.storage.sql.exec("SELECT account_signing_seed_enc FROM account_meta WHERE id = 1").toArray()[0]!
          .account_signing_seed_enc,
      ),
    );
    const seedTc = await decryptCloudSigningSeed(encSeedTc, env.CLOUD_ACCOUNT_KEK, tcAcctId, true);
    const newCustKp = await generateCloudEd25519Keypair();
    const tcStmt = await signRootRotationV1({
      accountId: tcAcctId,
      oldRootGen: 1,
      newRootGen: 2,
      oldCustodyMode: 0,
      newCustodyMode: 1,
      rotatedAtSec: Math.floor(nowMs / 1000),
      oldRootSeed32: seedTc,
      oldRootPubkey: tcRootKp.publicKey,
      newRootSeed32: newCustKp.seed32,
      newRootPubkey: newCustKp.publicKey,
    });
    const rotRes = await tcStub.publishMlsRootRotation({ stmtBytes: tcStmt, nowMs: nowMs + 50 });
    expect(rotRes.ok).toBe(true);

    // Cloud session MUST now be rejected with 403 self_custody_account, and web_sessions + recovery_email_masked cleared!
    const csAfter = await tcStub.authenticateCloudSession({ tokenHash: csHash, nowMs: nowMs + 60 });
    expect(csAfter).toEqual({ ok: false, status: 403, error: "self_custody_account" });
    const tcAfterState = await runInDurableObject(tcStub, async (_inst, state) => ({
      cloudSess: Number(state.storage.sql.exec("SELECT COUNT(*) AS c FROM cloud_sessions").toArray()[0]!.c),
      nonRootWeb: Number(
        state.storage.sql.exec("SELECT COUNT(*) AS c FROM web_sessions WHERE approved_by_root = 0").toArray()[0]!.c,
      ),
      maskedEmail: state.storage.sql
        .exec("SELECT recovery_email_masked FROM account_meta WHERE id = 1")
        .toArray()[0]!.recovery_email_masked,
    }));
    expect(tcAfterState).toEqual({ cloudSess: 0, nonRootWeb: 0, maskedEmail: null });
  });
});
