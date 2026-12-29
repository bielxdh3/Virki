import React from "react";

export default function PublicNotFoundPage() {
  return (
    <main className="public-page">
      <section className="public-panel" aria-labelledby="not-found-title">
        <img className="public-panel-logo" src="/virki-mark.svg" alt="Virki" width={64} height={64} />
        <h1 id="not-found-title">Página não encontrada</h1>
        <a className="button-primary" href="/">Voltar ao início</a>
      </section>
    </main>
  );
}
