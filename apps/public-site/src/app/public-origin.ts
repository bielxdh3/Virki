export function readPublicOrigin(env: Readonly<Record<string, string | undefined>> = process.env): string {
  const configured = env.PUBLIC_SITE_URL?.trim();
  if (!configured) {
    if (env.NODE_ENV === "production") throw new Error("PUBLIC_SITE_URL is required in production.");
    return "http://localhost:3000";
  }
  try {
    const url = new URL(configured);
    if (url.protocol === "https:" && !url.username && !url.password && url.pathname === "/" && !url.search && !url.hash) return url.origin;
  } catch {
    // Invalid optional development metadata must not break public routes.
  }
  if (env.NODE_ENV === "production") throw new Error("PUBLIC_SITE_URL must be a canonical HTTPS origin in production.");
  return "http://localhost:3000";
}
