export type VirkiSurface = "portal" | "hub";
export type VirkiSurfaceHostnames = Record<VirkiSurface, string>;
export type ConfiguredPasskeyRP = { rpID: string; origin: string };
export type ConfiguredPasskeyRPs = Record<"USER" | "ADMIN", ConfiguredPasskeyRP>;

const DEVELOPMENT_HOSTNAMES: VirkiSurfaceHostnames = {
  portal: "portal.localhost",
  hub: "hub.localhost"
};

export function configuredSurfaceHostnames(env: Readonly<Record<string, string | undefined>>): VirkiSurfaceHostnames {
  const portal = configuredHostname(env, "portal");
  const hub = configuredHostname(env, "hub");
  if (overlappingHostnames(portal, hub)) {
    throw new Error("VIRKI_PORTAL_HOSTNAME and VIRKI_HUB_HOSTNAME must be non-overlapping hostnames.");
  }
  return { portal, hub };
}

export function configuredSurfaceHostname(env: Readonly<Record<string, string | undefined>>, surface: VirkiSurface): string {
  return configuredSurfaceHostnames(env)[surface];
}

export function configuredPasskeyRPs(env: Readonly<Record<string, string | undefined>>): ConfiguredPasskeyRPs {
  const { portal, hub } = configuredSurfaceHostnames(env);
  if (!isValidPasskeyRPHostname(portal) || !isValidPasskeyRPHostname(hub)) {
    throw new Error("Configured passkey RP hostnames must be public DNS hostnames.");
  }
  return {
    USER: { rpID: portal, origin: `https://${portal}` },
    ADMIN: { rpID: hub, origin: `https://${hub}` }
  };
}

export function expectedConfiguredPasskeyRP(
  env: Readonly<Record<string, string | undefined>>,
  host: string | undefined,
  role: "USER" | "ADMIN",
  failure: Error
): ConfiguredPasskeyRP {
  const expected = configuredPasskeyRPs(env)[role];
  if (host === undefined || host === expected.rpID) return expected;
  throw failure;
}

export function isValidPasskeyRPHostname(hostname: string): boolean {
  if (!isValidHostname(hostname) || isIPv4(hostname)) return false;
  return !hostname.split(".").some((label) => label === "localhost" || label.startsWith("xn--"));
}

export function overlappingHostnames(left: string, right: string): boolean {
  return left === right || left.endsWith(`.${right}`) || right.endsWith(`.${left}`);
}

function configuredHostname(env: Readonly<Record<string, string | undefined>>, surface: VirkiSurface): string {
  const name = surface === "portal" ? "VIRKI_PORTAL_HOSTNAME" : "VIRKI_HUB_HOSTNAME";
  const value = env[name];
  if (!value) {
    if (env.NODE_ENV === "production") throw new Error(`${name} is required in production.`);
    return DEVELOPMENT_HOSTNAMES[surface];
  }
  if (value !== value.trim() || !isValidHostname(value)) {
    throw new Error(`${name} must be a valid lowercase DNS hostname without a port.`);
  }
  return value;
}

function isValidHostname(value: string): boolean {
  return value.length <= 253 &&
    /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/u.test(value);
}

function isIPv4(value: string): boolean {
  return /^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/u.test(value);
}
