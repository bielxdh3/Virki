import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const modulePath = fileURLToPath(new URL("./lib/production-domains.mjs", import.meta.url));

test("production evidence domains are required operator configuration, not embedded owner defaults", async () => {
  assert.equal(existsSync(modulePath), true, "production domain configuration helper must exist");
  const { readConfiguredProductionDomains } = await import(pathToFileURL(modulePath));
  const domains = readConfiguredProductionDomains({
    VIRKI_PUBLIC_SITE_HOSTNAME: "public.example.test",
    VIRKI_PORTAL_HOSTNAME: "portal.example.test",
    VIRKI_HUB_HOSTNAME: "hub.example.test",
  });
  assert.deepEqual(domains, {
    publicSite: "public.example.test",
    portal: "portal.example.test",
    hub: "hub.example.test",
  });
});

test("production domain configuration rejects missing, malformed, or aliased hosts", async () => {
  assert.equal(existsSync(modulePath), true, "production domain configuration helper must exist");
  const { readConfiguredProductionDomains } = await import(pathToFileURL(modulePath));
  const valid = {
    VIRKI_PUBLIC_SITE_HOSTNAME: "public.example.test",
    VIRKI_PORTAL_HOSTNAME: "portal.example.test",
    VIRKI_HUB_HOSTNAME: "hub.example.test",
  };
  for (const env of [
    { ...valid, VIRKI_HUB_HOSTNAME: "" },
    { ...valid, VIRKI_PORTAL_HOSTNAME: "https://portal.example.test" },
    { ...valid, VIRKI_HUB_HOSTNAME: "hub.example.test:443" },
    { ...valid, VIRKI_PUBLIC_SITE_HOSTNAME: "portal.example.test" },
  ]) {
    assert.throws(() => readConfiguredProductionDomains(env));
  }
});

test("production domain validation matches the build's DNS and portal/hub separation contract", async () => {
  const { readConfiguredProductionDomains } = await import(pathToFileURL(modulePath));
  const valid = {
    VIRKI_PUBLIC_SITE_HOSTNAME: "www.example.test",
    VIRKI_PORTAL_HOSTNAME: "portal.example.test",
    VIRKI_HUB_HOSTNAME: "hub.example.test",
  };
  for (const env of [
    { ...valid, VIRKI_PUBLIC_SITE_HOSTNAME: "192.0.2.1" },
    { ...valid, VIRKI_PORTAL_HOSTNAME: "192.0.2.1" },
    { ...valid, VIRKI_HUB_HOSTNAME: "192.0.2.1" },
    { ...valid, VIRKI_PORTAL_HOSTNAME: "portal.example.test", VIRKI_HUB_HOSTNAME: "example.test" },
    { ...valid, VIRKI_PORTAL_HOSTNAME: "example.test", VIRKI_HUB_HOSTNAME: "portal.example.test" },
    { ...valid, VIRKI_PUBLIC_SITE_HOSTNAME: "WWW.example.test" },
  ]) {
    assert.throws(() => readConfiguredProductionDomains(env));
  }

  assert.deepEqual(readConfiguredProductionDomains(valid), {
    publicSite: "www.example.test",
    portal: "portal.example.test",
    hub: "hub.example.test",
  });
});
