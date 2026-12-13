import assert from "node:assert/strict";
import test from "node:test";
import { decryptOidcPayload } from "./oidc-secrets";
import {
  decryptLoginCeremonySelector,
  encryptLoginCeremonySelector,
  hashRecoveryRequestKey,
  LoginCeremonySelectorError
} from "./selector-storage";

const env = { VIRKI_OIDC_ADAPTER_KEY: "ab".repeat(32) };
const ceremonyId = "0123456789abcdefghijklmnopqrstuv";

test("login ceremony selectors are hashed for equality and encrypted when the original is needed", () => {
  const selectorHash = hashRecoveryRequestKey(ceremonyId);
  const ciphertext = encryptLoginCeremonySelector(ceremonyId, selectorHash, env);

  assert.equal(selectorHash, "73337f479fe170d73e53e247f3052e4243cc9c2a0ffa621853d9385c619efb77",
    "persisted login ceremony selectors keep their original SHA-256 lookup digest");
  assert.match(selectorHash, /^[a-f0-9]{64}$/u);
  assert.notEqual(selectorHash, ceremonyId);
  assert.match(ciphertext, /^v1\./u);
  assert.doesNotMatch(ciphertext, new RegExp(ceremonyId, "u"));
  assert.equal(decryptLoginCeremonySelector(ciphertext, selectorHash, env), ceremonyId);
  assert.equal(decryptOidcPayload(ciphertext, env), ceremonyId);
});

test("login ceremony selector encryption and lookup fail closed on mismatched or unreadable records", () => {
  const selectorHash = hashRecoveryRequestKey(ceremonyId);
  const ciphertext = encryptLoginCeremonySelector(ceremonyId, selectorHash, env);

  assert.throws(() => encryptLoginCeremonySelector(ceremonyId, "0".repeat(64), env), LoginCeremonySelectorError);
  assert.throws(() => decryptLoginCeremonySelector(ciphertext, "0".repeat(64), env), LoginCeremonySelectorError);
  assert.throws(() => decryptLoginCeremonySelector("v1.malformed", selectorHash, env), LoginCeremonySelectorError);
  assert.throws(() => encryptLoginCeremonySelector(ceremonyId, selectorHash, {}), LoginCeremonySelectorError);
});
