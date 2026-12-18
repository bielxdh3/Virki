import React from "react";

export const dynamic = "force-dynamic";

function getPortalUrl(value: string | undefined): string | null {
  if (!value?.trim()) return null;
  try {
    const url = new URL(value.trim());
    if (url.protocol !== "https:" || url.username || url.password || url.pathname !== "/" || url.search || url.hash) return null;
    return url.origin;
  } catch {
    return null;
  }
}

export default function PublicLandingPage() {
  const portalUrl = getPortalUrl(process.env.VIRKI_PORTAL_URL);
  return (
    <main className="public-page">
      <section className="public-panel" aria-labelledby="virki-title">
        <div className="public-brand">
          <img src="/virki-escuro.svg" alt="" aria-hidden="true" width={113} height={44} />
          <div><p className="eyebrow">Identidade e acesso</p><h1 id="virki-title" className="sr-only">Virki</h1></div>
        </div>
        <p>Identidade e acesso para projetos privados.</p>
        {portalUrl ? <a className="button-primary" href={portalUrl}>Entrar</a> : <p className="muted" role="status">A entrada ao portal está temporariamente indisponível. Tente novamente mais tarde.</p>}
      </section>
    </main>
  );
}
