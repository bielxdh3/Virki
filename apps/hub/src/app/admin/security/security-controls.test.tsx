import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import test from "node:test";

async function loadSecurityControls() {
  const module = await import("./security-fields");
  const controls = module as unknown as Record<string, unknown>;
  assert.equal(typeof controls.AdminSecurityTaskFields, "function", "the task panel must render fields for one selected task");
  assert.equal(typeof controls.AdminSecurityProofSelection, "function", "the factor selector must be independently renderable");
  return controls as unknown as {
    AdminSecurityTaskFields: (props: {
      task: string;
      recoveryCount?: number;
      recoveryRequests?: unknown[];
      continuationLocked?: boolean;
      selectedRecoveryRequestId?: string;
      onRecoveryRequestChange?: (requestId: string) => void;
    }) => React.ReactNode;
    AdminSecurityProofSelection: (props: {
      selectedMethods: string[];
      availableMethods?: string[];
      hiddenMethods?: string[];
      emailPending?: boolean;
      proofLocked?: boolean;
      proofComplete?: boolean;
    }) => React.ReactNode;
    isAdminTaskAvailable: (task: "access" | "recovery" | "credential" | "passkeys" | "sessions" | "super-elevation", credentialReady: boolean, hasAdminPasskey: boolean, adminPasskeysEnabled: boolean) => boolean;
  };
}

test("only the selected ADMIN security task renders its task-specific fields", async () => {
  const controls = await loadSecurityControls();
  const cases = [
    { task: "access", required: /name="scope"/u, forbidden: /name="newPassword"|name="requestId"|name="passkeyAction"/u },
    { task: "recovery", required: /name="requestId"/u, forbidden: /name="scope"|name="newPassword"|name="passkeyAction"/u },
    { task: "credential", required: /name="newPassword"/u, forbidden: /name="scope"|name="requestId"|name="passkeyAction"/u },
    { task: "passkeys", required: /name="passkeyAction"/u, forbidden: /name="scope"|name="newPassword"|name="requestId"/u }
  ];

  for (const item of cases) {
    const markup = renderToStaticMarkup(React.createElement(controls.AdminSecurityTaskFields, { task: item.task, recoveryCount: 2 }));
    assert.match(markup, item.required, `${item.task} must show its own fields`);
    assert.doesNotMatch(markup, item.forbidden, `${item.task} must not render fields from another task`);
  }

  assert.equal(renderToStaticMarkup(React.createElement(controls.AdminSecurityTaskFields, { task: "sessions" })), "",
    "the Sair dos outros aparelhos task keeps its title without an explanatory sentence");
});

test("ADMIN factor inputs stay hidden until exactly two distinct methods are selected", async () => {
  const controls = await loadSecurityControls();
  for (const selectedMethods of [[], ["ADMIN_PASSWORD"], ["ADMIN_PASSWORD", "ADMIN_PASSWORD"]]) {
    const markup = renderToStaticMarkup(React.createElement(controls.AdminSecurityProofSelection, { selectedMethods }));
    assert.match(markup, /de 2/u);
    assert.doesNotMatch(markup, /name="administrativePassword"|name="totpCode"|name="emailCode"/u);
  }

  const completeSelection = renderToStaticMarkup(React.createElement(controls.AdminSecurityProofSelection, {
    selectedMethods: ["ADMIN_PASSWORD", "TOTP"]
  }));
  assert.match(completeSelection, /name="administrativePassword"/u);
  assert.match(completeSelection, /name="totpCode"/u);
  assert.doesNotMatch(completeSelection, /name="emailCode"/u);
});

test("pending proof keeps the email code retryable and locks the selected factors", async () => {
  const controls = await loadSecurityControls();
  const markup = renderToStaticMarkup(React.createElement(controls.AdminSecurityProofSelection, {
    selectedMethods: ["ADMIN_PASSWORD", "EMAIL"], emailPending: true, proofLocked: true
  }));
  assert.match(markup, /name="emailCode"/u);
  assert.match(markup, /aria-pressed="true" disabled=""/u);
});

test("unconfigured methods link to setup and a disabled passkey method is absent", async () => {
  const controls = await loadSecurityControls();
  const unconfigured = renderToStaticMarkup(React.createElement(controls.AdminSecurityProofSelection, {
    selectedMethods: [], availableMethods: ["ADMIN_PASSWORD", "EMAIL"]
  }));
  assert.match(unconfigured, /href="\/account\/security#totp"/u);
  assert.match(unconfigured, /href="\/admin\/security\?task=passkeys#admin-security-task-panel"/u);
  assert.match(unconfigured, /Ainda não configurado/u);

  const disabled = renderToStaticMarkup(React.createElement(controls.AdminSecurityProofSelection, {
    selectedMethods: [], hiddenMethods: ["PASSKEY"]
  }));
  assert.doesNotMatch(disabled, /Chave de acesso/u);
});

test("completed ADMIN proof keeps the selected cards and hides stale factor inputs", async () => {
  const controls = await loadSecurityControls();
  const markup = renderToStaticMarkup(React.createElement(controls.AdminSecurityProofSelection, {
    selectedMethods: ["ADMIN_PASSWORD", "TOTP"], proofLocked: true, proofComplete: true
  }));
  assert.match(markup, /aria-pressed="true" disabled=""/u);
  assert.doesNotMatch(markup, /name="administrativePassword"|name="totpCode"|name="emailCode"/u);
});

test("pending proof disables task selectors whose original values are bound to the ceremony", async () => {
  const controls = await loadSecurityControls();
  const access = renderToStaticMarkup(React.createElement(controls.AdminSecurityTaskFields, {
    task: "access", continuationLocked: true
  }));
  const recovery = renderToStaticMarkup(React.createElement(controls.AdminSecurityTaskFields, {
    task: "recovery", continuationLocked: true, recoveryCount: 1
  }));
  assert.match(access, /name="scope"[^>]*disabled=""/u);
  assert.match(access, /name="duration"[^>]*disabled=""/u);
  assert.match(access, /disabled="" name="manualConfirmed"/u);
  assert.match(recovery, /name="requestId"[^>]*disabled=""/u);
});

test("selected recovery request stays selected while ADMIN proof is continued", async () => {
  const controls = await loadSecurityControls();
  const request = {
    id: "recovery-request-123",
    createdAt: new Date("2026-12-19T12:00:00Z"),
    expiresAt: new Date("2026-12-19T12:30:00Z"),
    emailVerifiedAt: null,
    recoveryProofs: ["PASSKEY"],
    recoveryAdminReview: true,
    recoveryComment: null,
    user: { emailNormalized: "owned-user@example.test", displayName: "Owned USER", role: "USER" }
  };
  const markup = renderToStaticMarkup(React.createElement(controls.AdminSecurityTaskFields, {
    task: "recovery", recoveryRequests: [request], selectedRecoveryRequestId: request.id,
    continuationLocked: true, onRecoveryRequestChange: () => undefined
  }));

  assert.match(markup, /<option value="recovery-request-123" selected="">/u,
    "the selected recovery request must remain bound when the reviewer form is rendered for the email proof step");
});

test("ADMIN security workspace omits explanatory paragraphs removed by issue 235", () => {
  const controlsSource = readFileSync(new URL("./security-controls.tsx", import.meta.url), "utf8");
  assert.equal(controlsSource.includes("hint:"), false);
  assert.equal(controlsSource.includes("Tarefa selecionada"), false);
  assert.equal(controlsSource.includes("Fecha as outras sess\u00f5es"), false);
  const superElevation = readFileSync(new URL("./super-elevation-passkey.tsx", import.meta.url), "utf8");
  assert.equal(superElevation.includes("Concede todas as permiss\u00f5es"), false);
});

test("ADMIN passkey management stays available for first enrollment only when enabled", async () => {
  const controls = await loadSecurityControls();
  assert.equal(controls.isAdminTaskAvailable("passkeys", true, false, false), false);
  assert.equal(controls.isAdminTaskAvailable("passkeys", true, false, true), true);
  assert.equal(controls.isAdminTaskAvailable("passkeys", true, true, true), true);
  assert.equal(controls.isAdminTaskAvailable("passkeys", true, true, false), false);
});

test("full passkey elevation is offered only when its credential, feature, and ADMIN passkey exist", async () => {
  const controls = await loadSecurityControls();
  assert.equal(controls.isAdminTaskAvailable("super-elevation", true, true, true), true);
  assert.equal(controls.isAdminTaskAvailable("super-elevation", true, false, true), false);
  assert.equal(controls.isAdminTaskAvailable("super-elevation", true, true, false), false);
  assert.equal(controls.isAdminTaskAvailable("super-elevation", false, true, true), false);
  assert.equal(controls.isAdminTaskAvailable("access", false, false, false), true);
});
