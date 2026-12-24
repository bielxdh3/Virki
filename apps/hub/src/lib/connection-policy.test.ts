import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import test from "node:test";
import { ConnectionInputError, isExactRedirectUriAllowed, projectConnectionConfigurationRevision, validateProjectConnectionInput, validateProjectLaunchUrl } from "./connection-policy";
import { ConnectionEditForm } from "../app/admin/connections/connection-edit-form";
import { ConnectionForm } from "../app/admin/connections/connection-form";

function renderForm(element: React.ReactElement): string {
  const testGlobals = globalThis as typeof globalThis & { React?: typeof React };
  const reactDescriptor = Object.getOwnPropertyDescriptor(globalThis, "React");
  testGlobals.React = React;
  try {
    return renderToStaticMarkup(element);
  } finally {
    if (reactDescriptor) Object.defineProperty(globalThis, "React", reactDescriptor);
    else Reflect.deleteProperty(globalThis, "React");
  }
}

function slugInputContract(html: string): { maxLength: number | null; pattern: RegExp } {
  const field = html.match(/<input\b(?=[^>]*\bname="slug")[^>]*>/u)?.[0];
  assert.ok(field, "connection form renders a slug input");
  const maxLength = field.match(/\bmaxlength="(\d+)"/iu)?.[1];
  const pattern = field.match(/\bpattern="([^"]+)"/u)?.[1];
  assert.ok(pattern, "slug input exposes its validation pattern");
  return { maxLength: maxLength ? Number(maxLength) : null, pattern: new RegExp(`^(?:${pattern})$`, "u") };
}

function namedInput(html: string, name: string): string {
  const field = html.match(new RegExp(`<input\\b(?=[^>]*\\bname="${name}")[^>]*>`, "u"))?.[0];
  assert.ok(field, `connection form renders the ${name} input`);
  return field;
}

test("redirect URI separator lines are ignored while invalid, duplicate and oversized entries still fail", () => {
  const input = { name: "Alpha", slug: "alpha", origin: "https://project.example.invalid", redirectUris: "\n https://project.example.invalid/callback \r\n \n" };
  assert.deepEqual(validateProjectConnectionInput(input).redirectUris, ["https://project.example.invalid/callback"]);
  for (const redirectUris of ["\n \n", "https://project.example.invalid/callback\n\nhttps://project.example.invalid/callback", "\ninvalid\n", `https://project.example.invalid/${"a".repeat(2048)}`, Array.from({ length: 11 }, (_, i) => `https://project.example.invalid/${i}`).join("\n")]) {
    assert.throws(() => validateProjectConnectionInput({ ...input, redirectUris }), ConnectionInputError);
  }
});

test("connection configuration revision binds each editable field and the connection identity", () => {
  const connection = {
    id: "connection-1",
    name: "Project Alpha",
    slug: "project-alpha",
    origin: "https://project.example.invalid",
    launchUrl: "https://project.example.invalid/start",
    redirectUris: ["https://project.example.invalid/auth/callback"],
    allowGoogleSignup: false,
  };
  const revision = projectConnectionConfigurationRevision(connection);
  assert.equal(projectConnectionConfigurationRevision({ ...connection }), revision);
  assert.match(revision, /^[A-Za-z0-9_-]{43}$/u);
  for (const change of [
    { id: "connection-2" },
    { name: "Project Beta" },
    { slug: "project-beta" },
    { origin: "https://other.example.invalid" },
    { launchUrl: null },
    { redirectUris: ["https://project.example.invalid/changed"] },
    { allowGoogleSignup: true },
  ]) {
    assert.notEqual(projectConnectionConfigurationRevision({ ...connection, ...change }), revision);
  }
});

test("connection input accepts canonical origins and exact HTTPS redirect URIs", () => {
  assert.deepEqual(validateProjectConnectionInput({
    name: "Project Alpha",
    slug: "project-alpha",
    origin: "https://project.example.invalid",
    launchUrl: "",
    redirectUris: "https://project.example.invalid/auth/callback"
  }), {
    name: "Project Alpha",
    slug: "project-alpha",
    origin: "https://project.example.invalid",
    launchUrl: null,
    redirectUris: ["https://project.example.invalid/auth/callback"],
    allowGoogleSignup: false
  });
});

test("Google self-signup stays off by default and changes only when the connection setting is enabled", () => {
  const input = {
    name: "Project Alpha",
    slug: "project-alpha",
    origin: "https://project.example.invalid",
    launchUrl: "",
    redirectUris: "https://project.example.invalid/auth/callback"
  };

  assert.equal(validateProjectConnectionInput(input).allowGoogleSignup, false);
  assert.equal(validateProjectConnectionInput({ ...input, allowGoogleSignup: true }).allowGoogleSignup, true);
});

test("connection launch URL remains on its canonical HTTPS origin", () => {
  assert.equal(validateProjectLaunchUrl("https://project.example.invalid", "https://project.example.invalid/start"), "https://project.example.invalid/start");
  for (const value of ["http://project.example.invalid/start", "https://other.example.invalid/start", "https://user:secret@project.example.invalid/start", "https://project.example.invalid/start?next=/admin", "https://project.example.invalid/start#fragment"]) {
    assert.throws(() => validateProjectLaunchUrl("https://project.example.invalid", value));
  }
});

test("redirect URI matching is exact and does not accept wildcard or origin-only matches", () => {
  const allowlist = ["https://project.example.invalid/auth/callback"];
  assert.equal(isExactRedirectUriAllowed(allowlist, "https://project.example.invalid/auth/callback"), true);
  assert.equal(isExactRedirectUriAllowed(allowlist, "https://project.example.invalid/other"), false);
  assert.throws(() => validateProjectConnectionInput({ name: "Alpha", slug: "alpha", origin: "https://project.example.invalid", redirectUris: "https://project.example.invalid/*" }));
});

test("connection validation rejects HTTP, credentials, fragments, and noncanonical URLs", () => {
  assert.throws(() => validateProjectConnectionInput({ name: "Alpha", slug: "alpha", origin: "http://project.example.invalid", redirectUris: "https://project.example.invalid/callback" }), ConnectionInputError);
  for (const redirectUri of [
    "http://project.example.invalid/callback",
    "https://user:password@project.example.invalid/callback",
    "https://project.example.invalid/callback#fragment",
    "https://project.example.invalid:443/callback"
  ]) {
    assert.throws(() => validateProjectConnectionInput({ name: "Alpha", slug: "alpha", origin: "https://project.example.invalid", redirectUris: redirectUri }));
  }
});

test("connection creation and edit forms match the server slug contract", () => {
  const longSlug = `alpha--${"b".repeat(57)}`;
  const paddedLongSlug = `  ${longSlug}  `;
  const editConnection = {
    id: "connection-1",
    name: "Alpha",
    slug: longSlug,
    origin: "https://project.example.invalid",
    launchUrl: null,
    redirectUris: ["https://project.example.invalid/callback"],
    allowGoogleSignup: false,
    configurationRevision: "revision-1",
  };
  const forms = [
    renderForm(React.createElement(ConnectionForm, { csrf: "test-csrf" })),
    renderForm(React.createElement(ConnectionEditForm, { csrf: "test-csrf", csrfFieldName: "csrfToken", connection: editConnection })),
  ];
  const slugs = [
    { slug: "a", accepted: true },
    { slug: "alpha--beta", accepted: true },
    { slug: "Alpha--Beta", accepted: true },
    { slug: "  Alpha--Beta  ", accepted: true },
    { slug: longSlug, accepted: true },
    { slug: paddedLongSlug, accepted: true },
    { slug: "-alpha", accepted: false },
    { slug: "alpha-", accepted: false },
    { slug: "K", accepted: false },
    { slug: "a".repeat(65), accepted: false },
  ];

  for (const html of forms) {
    const contract = slugInputContract(html);
    assert.match(namedInput(html, "slug"), /aria-describedby="[^"]+"/u, "slug normalization guidance is associated with the field");
    assert.match(html, /Até 64 letras, números e hífens\. Espaços externos são removidos e o valor é salvo em minúsculas\./u);
    for (const { slug, accepted } of slugs) {
      const acceptedByForm = (contract.maxLength === null || slug.length <= contract.maxLength) && contract.pattern.test(slug);
      const serverSlug = (() => {
        try {
          return validateProjectConnectionInput({ name: "Alpha", slug, origin: "https://project.example.invalid", redirectUris: "https://project.example.invalid/callback" }).slug;
        } catch (error) {
          if (error instanceof ConnectionInputError) return null;
          throw error;
        }
      })();
      const acceptedByServer = serverSlug !== null;
      assert.equal(acceptedByForm, accepted, `form accepts ${JSON.stringify(slug)} according to the server contract`);
      assert.equal(acceptedByServer, accepted, `server accepts ${JSON.stringify(slug)} according to the server contract`);
      if (accepted) assert.equal(serverSlug, slug.trim().toLowerCase(), `server canonicalizes ${JSON.stringify(slug)}`);
    }
  }
  assert.match(forms[1], new RegExp(`value="${longSlug}"`, "u"), "editing retains the existing long slug in the form");
});

test("Google self-signup controls are unchecked by default, reflect the saved state, and explain their scope in Portuguese and English", () => {
  const createHtml = renderForm(React.createElement(ConnectionForm, { csrf: "test-csrf" }));
  const disabledEditHtml = renderForm(React.createElement(ConnectionEditForm, {
    csrf: "test-csrf",
    csrfFieldName: "csrfToken",
    connection: {
      id: "connection-disabled", name: "Alpha", slug: "alpha", origin: "https://project.example.invalid",
      launchUrl: null, redirectUris: ["https://project.example.invalid/callback"], allowGoogleSignup: false,
      configurationRevision: "revision-disabled"
    },
  }));
  const enabledEditHtml = renderForm(React.createElement(ConnectionEditForm, {
    csrf: "test-csrf",
    csrfFieldName: "csrfToken",
    connection: {
      id: "connection-enabled", name: "Beta", slug: "beta", origin: "https://project.example.invalid",
      launchUrl: null, redirectUris: ["https://project.example.invalid/callback"], allowGoogleSignup: true,
      configurationRevision: "revision-enabled"
    },
  }));

  for (const html of [createHtml, disabledEditHtml, enabledEditHtml]) {
    assert.match(html, /lang="pt-BR"/u);
    assert.match(html, /lang="en"/u);
    assert.match(html, /Para criar uma conta nova, o e-mail do Google precisa estar verificado/u);
    assert.match(html, /Essa conta recebe acesso apenas a esta conexão/u);
    assert.match(html, /Um USER ativo que já tem o Google vinculado pode receber acesso a esta conexão mesmo quando a resposta do Google não inclui a verificação do e-mail/u);
    assert.match(html, /Google email verification is required to create a new account/u);
    assert.match(html, /That account receives access only to this connection/u);
    assert.match(html, /An active USER already linked to Google can receive access to this connection even when the Google response does not include email verification/u);
    assert.match(html, /Contas existentes não são vinculadas só pelo e-mail/u);
    assert.match(html, /never linked by email alone/u);
    const signupField = namedInput(html, "allowGoogleSignup");
    assert.match(signupField, /aria-describedby="[^"]+"/u, "the signup control keeps its connected helper text");
    const checkboxPosition = html.indexOf(signupField);
    const labelStart = html.lastIndexOf("<label", checkboxPosition);
    const labelEnd = html.indexOf("</label>", checkboxPosition) + "</label>".length;
    assert.match(html.slice(labelStart, labelEnd), /<input\b[^>]*\bname="allowGoogleSignup"[^>]*>\s*<span><span lang="pt-BR">[^<]+<\/span> \/ <span lang="en">[^<]+<\/span><\/span><\/label>/u,
      "the checkbox and both language labels stay together as one grid item");
  }
  assert.doesNotMatch(namedInput(createHtml, "allowGoogleSignup"), /\bchecked/u, "new connections must start with self-signup disabled");
  assert.doesNotMatch(namedInput(disabledEditHtml, "allowGoogleSignup"), /\bchecked/u, "a disabled saved setting must stay unchecked");
  assert.match(namedInput(enabledEditHtml, "allowGoogleSignup"), /\bchecked/u, "an enabled saved setting must be visible to the administrator");
});

test("saved Google signup conflict values mark Portuguese and English separately", () => {
  const editForm = readFileSync(new URL("../app/admin/connections/connection-edit-form.tsx", import.meta.url), "utf8");
  const savedStatus = editForm.match(/<dt><span lang="pt-BR">Cadastro Google<\/span> \/ <span lang="en">Google signup<\/span><\/dt><dd>([\s\S]*?)<\/dd>/u)?.[1];
  assert.ok(savedStatus, "the saved Google signup status stays in the connection conflict summary");
  assert.match(savedStatus, /<span lang="pt-BR">Ativado<\/span>/u);
  assert.match(savedStatus, /<span lang="en">Enabled<\/span>/u);
  assert.match(savedStatus, /<span lang="pt-BR">Desativado<\/span>/u);
  assert.match(savedStatus, /<span lang="en">Disabled<\/span>/u);
});

test("new connection names reject C0, DEL, and C1 control characters before trimming", () => {
  const input = { name: "Alpha", slug: "alpha", origin: "https://project.example.invalid", redirectUris: "https://project.example.invalid/callback" };
  for (const name of ["Alpha\tProject", "Alpha\nProject", "Alpha\n", "Alpha\u007fProject", "Alpha\u0085Project", "Alpha\u009fProject"]) {
    assert.throws(() => validateProjectConnectionInput({ ...input, name }), ConnectionInputError, JSON.stringify(name));
  }
});

test("editing preserves an unchanged legacy control-character name but rejects a changed one", () => {
  const legacyName = "Legacy\nProject";
  const input = { name: "LegacyProject", slug: "legacy-project", origin: "https://project.example.invalid", redirectUris: "https://project.example.invalid/callback" };
  assert.equal(validateProjectConnectionInput(input, { existingName: legacyName, preserveExistingName: true }).name, legacyName);
  assert.equal(validateProjectConnectionInput({ ...input, name: legacyName }, { existingName: legacyName, preserveExistingName: true }).name, legacyName);
  assert.equal(validateProjectConnectionInput(input, { existingName: legacyName, preserveExistingName: false }).name, "LegacyProject");
  assert.throws(() => validateProjectConnectionInput({ ...input, name: "New\nProject" }, { existingName: legacyName, preserveExistingName: false }), ConnectionInputError);
});

test("new-name fields reject control characters while unchanged legacy edit names remain editable", () => {
  const createHtml = renderForm(React.createElement(ConnectionForm, { csrf: "test-csrf" }));
  const cleanEditHtml = renderForm(React.createElement(ConnectionEditForm, {
    csrf: "test-csrf",
    csrfFieldName: "csrfToken",
    connection: { id: "connection-clean", name: "Alpha", slug: "alpha", origin: "https://project.example.invalid", launchUrl: null, redirectUris: ["https://project.example.invalid/callback"], allowGoogleSignup: false, configurationRevision: "revision-clean" },
  }));
  const legacyEditHtml = renderForm(React.createElement(ConnectionEditForm, {
    csrf: "test-csrf",
    csrfFieldName: "csrfToken",
    connection: { id: "connection-legacy", name: "Legacy\nProject", slug: "legacy-project", origin: "https://project.example.invalid", launchUrl: null, redirectUris: ["https://project.example.invalid/callback"], allowGoogleSignup: false, configurationRevision: "revision-legacy" },
  }));

  for (const html of [createHtml, cleanEditHtml]) {
    const field = namedInput(html, "name");
    const pattern = field.match(/\bpattern="([^"]+)"/u)?.[1];
    assert.ok(pattern, "new names have a browser-side control-character check");
    const acceptsName = new RegExp(`^(?:${pattern})$`, "v");
    for (const name of ["Project Alpha", "Projeto 2", "Projeto\t2", "Projeto\n2", "Projeto\u007f2", "Projeto\u00852"]) {
      const acceptedByForm = acceptsName.test(name);
      const acceptedByServer = (() => {
        try {
          validateProjectConnectionInput({ name, slug: "alpha", origin: "https://project.example.invalid", redirectUris: "https://project.example.invalid/callback" });
          return true;
        } catch (error) {
          if (error instanceof ConnectionInputError) return false;
          throw error;
        }
      })();
      assert.equal(acceptedByForm, acceptedByServer, `name ${JSON.stringify(name)} follows the server contract`);
    }
  }

  assert.doesNotMatch(namedInput(legacyEditHtml, "name"), /\bpattern=/u, "the original legacy value is not blocked by browser validation");
  assert.match(legacyEditHtml, /type="checkbox" name="cleanLegacyName" value="true"/u);
  assert.match(legacyEditHtml, /Salvar o nome exibido e remover controles legados/u);
});

test("callback registration allows explicitly approved foreign origins but never arbitrary redirect targets", () => {
  const registration = validateProjectConnectionInput({
    name: "Federated project", slug: "federated", origin: "https://project.example.invalid",
    redirectUris: "https://project.example.invalid/callback\nhttps://login.partner.example.invalid/oidc/callback"
  });
  assert.deepEqual(registration.redirectUris, ["https://project.example.invalid/callback", "https://login.partner.example.invalid/oidc/callback"]);
  for (const candidate of ["https://login.partner.example.invalid/oidc/callback/", "https://evil.example.invalid/oidc/callback", "http://login.partner.example.invalid/oidc/callback", "https://project.example.invalid/callback?other=1"]) {
    assert.equal(isExactRedirectUriAllowed(registration.redirectUris, candidate), false, candidate);
  }
  assert.equal(isExactRedirectUriAllowed(registration.redirectUris, "https://login.partner.example.invalid/oidc/callback"), true);
});
