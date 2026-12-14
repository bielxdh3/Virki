export function getLoginRedirectPath(returnTo: string | null, recoveredFallback: string | undefined, defaultPath: string): string {
  const safeReturnTo = getSameOriginPath(returnTo);
  if (recoveredFallback && safeReturnTo) {
    const notice = new URL(recoveredFallback, "https://virki.invalid");
    notice.searchParams.set("returnTo", safeReturnTo);
    return `${notice.pathname}${notice.search}`;
  }
  return safeReturnTo ?? recoveredFallback ?? defaultPath;
}

function getSameOriginPath(value: string | null): string | null {
  if (!value?.startsWith("/") || value.startsWith("//")) return null;

  try {
    const base = new URL("https://virki.invalid");
    const destination = new URL(value, base);
    if (destination.origin !== base.origin) return null;
    return `${destination.pathname}${destination.search}${destination.hash}`;
  } catch {
    return null;
  }
}
