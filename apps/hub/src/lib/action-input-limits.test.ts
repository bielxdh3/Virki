import assert from "node:assert/strict";
import test from "node:test";
import { EMAIL_INPUT_MAX_LENGTH, PASSWORD_INPUT_MAX_LENGTH, readBoundedFormString } from "./action-input-limits";
import * as actionInputLimits from "./action-input-limits";

const readActionFormString = Reflect.get(actionInputLimits, "readActionFormString") as ((formData: FormData, key: string) => string) | undefined;
const readActionFormRawString = Reflect.get(actionInputLimits, "readActionFormRawString") as ((formData: FormData, key: string) => string) | undefined;
const readBoundedFormBoolean = Reflect.get(actionInputLimits, "readBoundedFormBoolean") as ((formData: FormData, key: string) => boolean | null) | undefined;

test("raw Server Action fields use the existing UTF-16 password and email limits", () => {
  const formData = new FormData();
  const maxPassword = "😀".repeat(PASSWORD_INPUT_MAX_LENGTH / 2);
  const maxEmail = "a".repeat(315) + "@x.co";
  assert.equal(maxPassword.length, 256);
  assert.equal(maxEmail.length, EMAIL_INPUT_MAX_LENGTH);

  formData.set("password", maxPassword);
  formData.set("email", maxEmail);
  assert.equal(readBoundedFormString(formData, "password", PASSWORD_INPUT_MAX_LENGTH), maxPassword);
  assert.equal(readBoundedFormString(formData, "email", EMAIL_INPUT_MAX_LENGTH), maxEmail);

  formData.set("password", `${maxPassword}x`);
  formData.set("email", `${maxEmail}x`);
  assert.equal(readBoundedFormString(formData, "password", PASSWORD_INPUT_MAX_LENGTH), null);
  assert.equal(readBoundedFormString(formData, "email", EMAIL_INPUT_MAX_LENGTH), null);

  formData.set("password", "😀".repeat(PASSWORD_INPUT_MAX_LENGTH / 2 + 1));
  assert.equal(readBoundedFormString(formData, "password", PASSWORD_INPUT_MAX_LENGTH), null, "supplementary Unicode characters count as two UTF-16 units each");
  formData.set("password", new Blob(["password"]), "password.txt");
  assert.equal(readBoundedFormString(formData, "password", PASSWORD_INPUT_MAX_LENGTH), null, "File values are not accepted as password strings");
});

test("generic Server Action readers reject fields beyond the per-field cap", () => {
  assert.equal(typeof readActionFormString, "function");
  assert.equal(typeof readActionFormRawString, "function");
  const fieldLimit = 24_576;
  const formData = new FormData();
  const atLimit = "x".repeat(fieldLimit);

  formData.set("value", atLimit);
  assert.equal(readActionFormString!(formData, "value"), atLimit);
  assert.equal(readActionFormRawString!(formData, "value"), atLimit);

  formData.set("value", `${atLimit}x`);
  assert.equal(readActionFormString!(formData, "value"), "");
  assert.equal(readActionFormRawString!(formData, "value"), "");
});

test("boolean Server Action fields reject oversized and malformed values instead of defaulting false", () => {
  assert.equal(typeof readBoundedFormBoolean, "function");
  const formData = new FormData();
  formData.set("enabled", "true");
  assert.equal(readBoundedFormBoolean!(formData, "enabled"), true);
  formData.set("enabled", "false");
  assert.equal(readBoundedFormBoolean!(formData, "enabled"), false);
  formData.set("enabled", `${"x".repeat(24_576)}x`);
  assert.equal(readBoundedFormBoolean!(formData, "enabled"), null);
  formData.set("enabled", "unknown");
  assert.equal(readBoundedFormBoolean!(formData, "enabled"), null);
});
