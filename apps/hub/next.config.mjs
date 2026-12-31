import path from "node:path";
import { fileURLToPath } from "node:url";

const appDir = path.dirname(fileURLToPath(import.meta.url));
const workspaceRoot = path.resolve(appDir, "../..");

/** @type {import('next').NextConfig} */
const nextConfig = {
  poweredByHeader: false,
  devIndicators: process.env.CI === "true" ? false : undefined,
  experimental: {
    authInterrupts: true,
    // Keep the framework's existing raw Server Action body cap explicit.
    serverActions: { bodySizeLimit: "1mb" }
  },
  outputFileTracingRoot: workspaceRoot,
  serverExternalPackages: ["@node-rs/argon2", "@prisma/client"],
  transpilePackages: ["@virki/auth", "@virki/database"],
  // Content-Security-Policy is set per request (with a nonce) by src/proxy.ts; do not add a second one here.
  async headers() {
    const headers = [
      { key: "Permissions-Policy", value: "camera=(), geolocation=(), microphone=()" },
      { key: "Referrer-Policy", value: "strict-origin" },
      { key: "X-Content-Type-Options", value: "nosniff" },
      { key: "X-Frame-Options", value: "DENY" }
    ];
    if (process.env.NODE_ENV === "production") headers.push({ key: "Strict-Transport-Security", value: "max-age=31536000" });
    return [{ source: "/:path*", headers }];
  },
  async rewrites() {
    let issuer;
    try {
      const proxyUrl = new URL(process.env.VIRKI_OIDC_PROXY_URL ?? "http://oidc-issuer:3003");
      if (!["http:", "https:"].includes(proxyUrl.protocol) ||
          proxyUrl.username || proxyUrl.password || proxyUrl.search || proxyUrl.hash) {
        throw new Error();
      }
      issuer = `${proxyUrl.origin}${proxyUrl.pathname.replace(/\/+$/u, "")}`;
    } catch {
      throw new Error("Invalid OIDC proxy URL.");
    }
    const portalHost = configuredSurfaceHostname("VIRKI_PORTAL_HOSTNAME", "portal.localhost");
    const hubHost = configuredSurfaceHostname("VIRKI_HUB_HOSTNAME", "hub.localhost");
    if (portalHost === hubHost || portalHost.endsWith(`.${hubHost}`) || hubHost.endsWith(`.${portalHost}`)) {
      throw new Error("VIRKI_PORTAL_HOSTNAME and VIRKI_HUB_HOSTNAME must be non-overlapping hostnames.");
    }
    // Next's has:host value is a regular expression, not a literal string.
    // Escape DNS dots so an adjacent lookalike hostname cannot match.
    const exactPortalHost = portalHost.replaceAll(".", String.raw`\.`);
    const paths = ["/.well-known/:path*", "/auth", "/auth/:uid", "/token", "/token/revocation", "/jwks", "/me", "/session/end", "/session/end/:path*", "/interaction/:path*", "/resume/:path*"];
    return paths.map((source) => ({ source, has: [{ type: "host", value: exactPortalHost }], destination: `${issuer}${source}` }));
  },
  webpack: (config, { isServer }) => {
    if (isServer) {
      config.externals = [
        ...(Array.isArray(config.externals) ? config.externals : [config.externals].filter(Boolean)),
        {
          "@node-rs/argon2": "commonjs @node-rs/argon2"
        }
      ];
    }

    return config;
  }
};

function configuredSurfaceHostname(name, developmentFallback) {
  const hostname = process.env[name];
  if (!hostname) {
    if (process.env.NODE_ENV === "production") throw new Error(`${name} is required in production.`);
    return developmentFallback;
  }
  if (hostname.length > 253 || hostname !== hostname.trim() ||
      !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/u.test(hostname)) {
    throw new Error(`${name} must be a valid lowercase DNS hostname without a port.`);
  }
  return hostname;
}

export default nextConfig;
