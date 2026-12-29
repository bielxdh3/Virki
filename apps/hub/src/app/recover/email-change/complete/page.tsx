import { createCsrfToken } from "@virki/auth/csrf";
import { finalizeRecoveryEmailChangeAction } from "./actions";

export const dynamic = "force-dynamic";
export const metadata = { referrer: "no-referrer" };

export default async function CompleteRecoveryEmailChangePage({ searchParams }: { searchParams: Promise<{ token?: string; complete?: string }> }) {
  const params = await searchParams;
  const token = typeof params.token === "string" && /^[A-Za-z0-9_-]{43}$/u.test(params.token) ? params.token : "";
  const csrf = createCsrfToken({ scope: "recovery-email-change-complete" });
  return <main className="auth-page">
    <section className="auth-panel" aria-labelledby="email-change-complete-title">
      <h1 id="email-change-complete-title">Concluir troca de e-mail</h1>
      {params.complete === "1" ? <p role="status">Se o link era válido e o prazo de espera terminou, a solicitação foi concluída.</p> : <>
        <p>O endereço anterior pode cancelar a troca durante o prazo de espera.</p>
        {token ? <form action={finalizeRecoveryEmailChangeAction} className="form-stack">
          <input type="hidden" name="csrfToken" value={csrf} />
          <input type="hidden" name="token" value={token} />
          <button className="button-primary" type="submit">Concluir troca de e-mail</button>
        </form> : <p>O link de conclusão está indisponível ou incompleto.</p>}
      </>}
    </section>
  </main>;
}
