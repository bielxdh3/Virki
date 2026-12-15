import assert from "node:assert/strict";
import test from "node:test";
import { configuredPasskeyRPs, configuredSurfaceHostnames, expectedConfiguredPasskeyRP, isValidPasskeyRPHostname } from "./surface-hostnames";

test("production surface hostnames preserve existing domains and accept a separate installation domain", () => {
  assert.deepEqual(configuredSurfaceHostnames({
    NODE_ENV: "production",
    VIRKI_PORTAL_HOSTNAME: "portal.biel.dev.br",
    VIRKI_HUB_HOSTNAME: "hub.biel.dev.br"
  }), { portal: "portal.biel.dev.br", hub: "hub.biel.dev.br" });
  assert.deepEqual(configuredSurfaceHostnames({
    NODE_ENV: "production",
    VIRKI_PORTAL_HOSTNAME: "portal.example.test",
    VIRKI_HUB_HOSTNAME: "hub.example.test"
  }), { portal: "portal.example.test", hub: "hub.example.test" });
});

test("passkey RP IDs and origins use configured hosts for existing and new installations", () => {
  const existing = {
    NODE_ENV: "production", VIRKI_PORTAL_HOSTNAME: "portal.biel.dev.br", VIRKI_HUB_HOSTNAME: "hub.biel.dev.br"
  };
  const custom = {
    NODE_ENV: "production", VIRKI_PORTAL_HOSTNAME: "portal.example.test", VIRKI_HUB_HOSTNAME: "hub.example.test"
  };
  assert.deepEqual(configuredPasskeyRPs(existing), {
    USER: { rpID: "portal.biel.dev.br", origin: "https://portal.biel.dev.br" },
    ADMIN: { rpID: "hub.biel.dev.br", origin: "https://hub.biel.dev.br" }
  });
  assert.deepEqual(configuredPasskeyRPs(custom), {
    USER: { rpID: "portal.example.test", origin: "https://portal.example.test" },
    ADMIN: { rpID: "hub.example.test", origin: "https://hub.example.test" }
  });
  const failure = new Error("Passkey ceremony rejected.");
  assert.deepEqual(expectedConfiguredPasskeyRP(custom, "portal.example.test", "USER", failure), {
    rpID: "portal.example.test", origin: "https://portal.example.test"
  });
  assert.throws(() => expectedConfiguredPasskeyRP(custom, "evil.portal.example.test", "USER", failure), /Passkey ceremony rejected/u);
});

test("production surface hostnames fail clearly when missing, invalid, or overlapping", () => {
  assert.throws(() => configuredSurfaceHostnames({ NODE_ENV: "production" }),
    /VIRKI_PORTAL_HOSTNAME is required in production/u);
  assert.throws(() => configuredSurfaceHostnames({
    NODE_ENV: "production", VIRKI_PORTAL_HOSTNAME: "portal.example.test"
  }), /VIRKI_HUB_HOSTNAME is required in production/u);
  assert.throws(() => configuredSurfaceHostnames({
    NODE_ENV: "production", VIRKI_PORTAL_HOSTNAME: "portal.example.test", VIRKI_HUB_HOSTNAME: "hub.portal.example.test"
  }), /non-overlapping/u);
  assert.throws(() => configuredSurfaceHostnames({
    NODE_ENV: "production", VIRKI_PORTAL_HOSTNAME: "Portal.example.test", VIRKI_HUB_HOSTNAME: "hub.example.test"
  }), /valid lowercase DNS hostname/u);
});

test("passkey RP host validation keeps role domains apart and excludes local-only names", () => {
  assert.equal(isValidPasskeyRPHostname("portal.biel.dev.br"), true);
  assert.equal(isValidPasskeyRPHostname("portal.example.test"), true);
  assert.equal(isValidPasskeyRPHostname("portal.localhost"), false);
  assert.equal(isValidPasskeyRPHostname("192.0.2.12"), false);
  assert.equal(isValidPasskeyRPHostname("xn--portl-4sa.example"), false);
});
