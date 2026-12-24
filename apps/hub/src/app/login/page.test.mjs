import assert from "node:assert/strict";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { test } from "node:test";

test("Google login errors distinguish provider availability from account-link failures", async (t) => {
  t.mock.module("next/headers", {
    namedExports: { headers: async () => new Headers({ host: "portal.localhost" }) }
  });
  t.mock.module("next/navigation", {
    namedExports: {
      forbidden: () => { throw new Error("Unexpected forbidden response"); },
      redirect: () => { throw new Error("Unexpected redirect"); }
    }
  });
  t.mock.module("../../lib/auth", { namedExports: { getCurrentSession: async () => null } });
  t.mock.module("../../lib/cloudflare-access", {
    namedExports: {
      isCloudflareAccessAllowed: () => true,
      validateHubCloudflareAccess: async () => true
    }
  });
  t.mock.module("../../lib/surface", {
    namedExports: {
      getSurface: () => "portal",
      getPortalAdminLoginHref: () => null,
      safeReturnTo: () => null,
      requestHost: () => "portal.localhost"
    }
  });
  t.mock.module("@virki/auth/csrf", {
    namedExports: { createCsrfToken: () => "csrf-test", CSRF_FORM_FIELD_NAME: "csrfToken" }
  });
  t.mock.module("@virki/auth/passkeys", { namedExports: { passkeysEnabledForRequest: () => false } });
  t.mock.module("@virki/auth/google-oidc", { namedExports: { readGoogleOidcCredentials: () => null } });
  t.mock.module("./passkey-login", { namedExports: { PasskeyLogin: () => null } });
  t.mock.module("../password-field", { namedExports: { PasswordField: () => null } });

  const globals = globalThis;
  const previousReact = Object.getOwnPropertyDescriptor(globals, "React");
  globals.React = React;
  try {
    const { default: LoginPage } = await import("./page.tsx");
    const renderError = async (error) => renderToStaticMarkup(await LoginPage({
      searchParams: Promise.resolve({ error })
    }));

    const unavailable = await renderError("google-unavailable");
    assert.match(unavailable, /role="alert"/u);
    assert.match(unavailable, /O login com Google está indisponível/u);
    assert.match(unavailable, /Você ainda pode entrar com e-mail e senha/u);
    assert.doesNotMatch(unavailable, /Verifique se a conta está vinculada/u);
    assert.match(unavailable, /name="email"/u);

    const loginFailure = await renderError("google-login");
    assert.match(loginFailure, /Não foi possível entrar com Google/u);
    assert.match(loginFailure, /entre com ela e vincule o Google em Segurança/u);
    assert.match(loginFailure, /sign in and link Google under Security/u);
    assert.match(loginFailure, /Novas contas só são aceitas em projetos com cadastro Google ativado/u);
    assert.match(loginFailure, /New accounts are accepted only by projects with Google signup enabled/u);
  } finally {
    if (previousReact) Object.defineProperty(globals, "React", previousReact);
    else Reflect.deleteProperty(globals, "React");
  }
});
