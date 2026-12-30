import assert from "node:assert/strict";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { test } from "node:test";

test("only the portal login links to the configured Hub hostname", async (context) => {
  const envNames = ["NODE_ENV", "VIRKI_PORTAL_HOSTNAME", "VIRKI_HUB_HOSTNAME", "VIRKI_HUB_URL"] as const;
  const mutableEnv = process.env as unknown as Record<string, string | undefined>;
  const priorEnv = Object.fromEntries(envNames.map((name) => [name, process.env[name]]));
  let host = "portal.synthetic.invalid";
  let session: { user: { role: string } } | null = null;
  let googleCredentials: { clientId: string } | null = null;
  let redirectedTo: string | null;
  mutableEnv.NODE_ENV = "test";
  process.env.VIRKI_PORTAL_HOSTNAME = "portal.synthetic.invalid";
  process.env.VIRKI_HUB_HOSTNAME = "hub.synthetic.invalid";
  process.env.VIRKI_HUB_URL = "https://hub.synthetic.invalid/";
  const reactDescriptor = Object.getOwnPropertyDescriptor(globalThis, "React");
  Object.defineProperty(globalThis, "React", { configurable: true, value: React });
  context.after(() => {
    for (const name of envNames) {
      const value = priorEnv[name];
      if (value === undefined) delete mutableEnv[name];
      else mutableEnv[name] = value;
    }
    if (reactDescriptor) Object.defineProperty(globalThis, "React", reactDescriptor);
    else Reflect.deleteProperty(globalThis, "React");
  });

  context.mock.module("next/headers", {
    namedExports: { headers: async () => new Headers({ host }) }
  });
  context.mock.module("next/navigation", {
    namedExports: {
      forbidden: () => { throw new Error("unexpected forbidden route"); },
      redirect: (location: string) => { redirectedTo = location; throw new Error(`unexpected redirect to ${location}`); }
    }
  });
  context.mock.module("@virki/auth/csrf", {
    namedExports: { CSRF_FORM_FIELD_NAME: "csrfToken", createCsrfToken: () => "csrf-test" }
  });
  context.mock.module("../../lib/auth", { namedExports: { getCurrentSession: async () => session } });
  context.mock.module("../../lib/cloudflare-access", {
    namedExports: { isCloudflareAccessAllowed: () => true, validateHubCloudflareAccess: async () => true }
  });
  context.mock.module("@virki/auth/passkeys", { namedExports: { passkeysEnabledForRequest: () => false } });
  context.mock.module("@virki/auth/google-oidc", {
    namedExports: { readGoogleOidcCredentials: () => googleCredentials }
  });
  context.mock.module("./passkey-login", { namedExports: { PasskeyLogin: () => null } });
  context.mock.module("../password-field", {
    namedExports: { PasswordField: ({ id }: { id: string }) => React.createElement("input", { id }) }
  });

  const { default: LoginPage } = await import("./page");
  const renderLogin = async () => renderToStaticMarkup(await LoginPage({ searchParams: Promise.resolve({}) }));
  const portalMarkup = await renderLogin();
  assert.match(portalMarkup, /href="https:\/\/hub\.synthetic\.invalid\/login">Sou administrador<\/a>/u);
  assert.doesNotMatch(portalMarkup, /hub\.biel\.dev\.br/u);
  assert.match(portalMarkup, /<nav class="auth-link-list" aria-label="Opções de conta">/u);
  assert.doesNotMatch(portalMarkup, /<p class="eyebrow">|A senha foi atualizada|Conta ativada/u);

  host = "hub.synthetic.invalid";
  mutableEnv.NODE_ENV = "test";
  const hubMarkup = await renderLogin();
  assert.doesNotMatch(hubMarkup, /Sou administrador/u);
  const hubReadyMarkup = renderToStaticMarkup(await LoginPage({ searchParams: Promise.resolve({ adminMfa: "ready" }) }));
  assert.doesNotMatch(hubReadyMarkup, /A verificação do e-mail e o fator ADMIN estão configurados/u);

  const reauthMarkup = renderToStaticMarkup(await LoginPage({ searchParams: Promise.resolve({ reauth: "1" }) }));
  assert.doesNotMatch(reauthMarkup, /Entre novamente para continuar/u);

  host = "portal.synthetic.invalid";
  const interactionReturnTo = "/interaction/abcdefgh?virki_auth_request=synthetic-marker";
  const unsupportedHintMarkup = renderToStaticMarkup(await LoginPage({
    searchParams: Promise.resolve({ idp_hint: "microsoft", returnTo: interactionReturnTo })
  }));
  assert.match(unsupportedHintMarkup, /name="email"/u);
  assert.doesNotMatch(unsupportedHintMarkup, /api\/login\/google\/start/u);

  googleCredentials = { clientId: "google-test-client" };
  redirectedTo = null;
  await assert.rejects(() => LoginPage({ searchParams: Promise.resolve({ idp_hint: "google", returnTo: interactionReturnTo }) }));
  assert.equal(redirectedTo, `/api/login/google/start?returnTo=${encodeURIComponent(interactionReturnTo)}`);

  redirectedTo = null;
  const callbackError = renderToStaticMarkup(await LoginPage({
    searchParams: Promise.resolve({ idp_hint: "google", error: "google-login", returnTo: interactionReturnTo })
  }));
  assert.match(callbackError, /Google/u);
  assert.match(callbackError, /name="email"/u);
  assert.equal(redirectedTo, null, "a Google callback error must leave the ordinary login screen available");

  googleCredentials = null;
  redirectedTo = null;
  await assert.rejects(() => LoginPage({ searchParams: Promise.resolve({ idp_hint: "google", returnTo: interactionReturnTo }) }));
  assert.equal(redirectedTo, `/api/login/google/start?returnTo=${encodeURIComponent(interactionReturnTo)}`,
    "the start route returns a project interaction failure directly when Google is unavailable");

  googleCredentials = { clientId: "google-test-client" };
  session = { user: { role: "USER" } };
  redirectedTo = null;
  await assert.rejects(() => LoginPage({ searchParams: Promise.resolve({ idp_hint: "google", returnTo: interactionReturnTo }) }));
  assert.equal(redirectedTo, interactionReturnTo, "an existing portal session must resume the interaction normally");

  redirectedTo = null;
  await assert.rejects(() => LoginPage({ searchParams: Promise.resolve({ idp_hint: "google", reauth: "1", returnTo: interactionReturnTo }) }));
  assert.equal(redirectedTo, `/api/login/google/start?returnTo=${encodeURIComponent(interactionReturnTo)}&reauth=1`,
    "a fresh Google reauthentication request must continue automatically to Google");

  host = "hub.synthetic.invalid";
  session = null;
  redirectedTo = null;
  const hubHintMarkup = renderToStaticMarkup(await LoginPage({
    searchParams: Promise.resolve({ idp_hint: "google", returnTo: interactionReturnTo })
  }));
  assert.match(hubHintMarkup, /name="email"/u);
  assert.doesNotMatch(hubHintMarkup, /api\/login\/google\/start/u,
    "a project Google hint must not send the ADMIN login to unavailable Hub Google routes");
  assert.equal(redirectedTo, null);
});
