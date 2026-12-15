const hostnamePattern = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u;
const ipv4Pattern = /^(?:[0-9]+\.){3}[0-9]+$/u;

export function validateProductionDomains(domains) {
  if (!domains || typeof domains !== "object" || Array.isArray(domains)) {
    throw new Error("Production evidence domains are missing or invalid.");
  }
  const configured = {
    publicSite: domains.publicSite,
    portal: domains.portal,
    hub: domains.hub,
  };
  const hosts = Object.values(configured);
  if (hosts.some((host) => typeof host !== "string" || host !== host.trim() ||
      !hostnamePattern.test(host) || ipv4Pattern.test(host)) ||
    new Set(hosts.map((host) => host.toLowerCase())).size !== hosts.length ||
    configured.portal === configured.hub ||
    configured.portal.endsWith("." + configured.hub) ||
    configured.hub.endsWith("." + configured.portal)) {
    throw new Error("Production evidence domains are missing or invalid.");
  }
  return Object.freeze(configured);
}

export function readConfiguredProductionDomains(env = process.env) {
  return validateProductionDomains({
    publicSite: env.VIRKI_PUBLIC_SITE_HOSTNAME,
    portal: env.VIRKI_PORTAL_HOSTNAME,
    hub: env.VIRKI_HUB_HOSTNAME,
  });
}
