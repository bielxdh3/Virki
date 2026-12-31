import assert from "node:assert/strict";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { test } from "node:test";

test("Google verification page reads the device cookie for its pending ceremony", async (context) => {
  const envNames = ["NODE_ENV", "VIRKI_PORTAL_HOSTNAME", "VIRKI_HUB_HOSTNAME"] as const;
  const priorEnv = Object.fromEntries(envNames.map((name) => [name, process.env[name]]));
  const reactDescriptor = Object.getOwnPropertyDescriptor(globalThis, "React");
  let suppliedDeviceToken = "";
  const challengeDeviceCookieName = "virki_device_challenge_expected";
  const deviceToken = "d".repeat(43);
  Object.defineProperty(globalThis, "React", { configurable: true, value: React });
  Object.assign(process.env, {
    NODE_ENV: "test",
    VIRKI_PORTAL_HOSTNAME: "portal.synthetic.invalid",
    VIRKI_HUB_HOSTNAME: "hub.synthetic.invalid"
  });
  context.after(() => {
    for (const name of envNames) {
      const value = priorEnv[name];
      if (value === undefined) delete process.env[name];
      else Reflect.set(process.env, name, value);
    }
    if (reactDescriptor) Object.defineProperty(globalThis, "React", reactDescriptor);
    else Reflect.deleteProperty(globalThis, "React");
  });

  context.mock.module("next/headers", {
    namedExports: {
      headers: async () => new Headers({ host: "portal.synthetic.invalid" }),
      cookies: async () => ({ get: (name: string) => name === challengeDeviceCookieName ? { name, value: deviceToken } : undefined })
    }
  });
  context.mock.module("next/navigation", {
    namedExports: {
      forbidden: () => { throw new Error("unexpected forbidden route"); },
      redirect: (location: string) => { throw new Error(`unexpected redirect to ${location}`); }
    }
  });
  context.mock.module("@virki/auth/csrf", {
    namedExports: { CSRF_FORM_FIELD_NAME: "csrfToken", createCsrfToken: () => "csrf-test" }
  });
  context.mock.module("@virki/auth/security", {
    namedExports: {
      DEVICE_COOKIE_NAME: "virki_device",
      getLoginCeremonyDeviceCookieName: () => challengeDeviceCookieName,
      getLoginBackupOption: async () => false,
      getLoginChallengeFactor: async (_ceremony: string, token: string) => {
        suppliedDeviceToken = token;
        return token === deviceToken ? "totp" : null;
      }
    }
  });
  context.mock.module("../../../lib/auth", { namedExports: { getCurrentSession: async () => null } });
  context.mock.module("../../../lib/cloudflare-access", {
    namedExports: { isCloudflareAccessAllowed: () => true, validateHubCloudflareAccess: async () => true }
  });

  const { default: LoginVerificationPage } = await import("./page");
  const markup = renderToStaticMarkup(await LoginVerificationPage({
    searchParams: Promise.resolve({ ceremony: "c".repeat(32), factor: "totp" })
  }));
  assert.equal(suppliedDeviceToken, deviceToken);
  assert.match(markup, /name="code"/u);
  assert.match(markup, /Código do autenticador/u);
  assert.match(markup, /Recuperar TOTP<\/a>/u);
  assert.doesNotMatch(markup, /desativa o autenticador/u);
});
