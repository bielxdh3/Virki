import { createCsrfToken } from "@virki/auth/csrf";
import { cancelRecoveryEmailChangeAction } from "./actions";

export const dynamic = "force-dynamic";
export const metadata = { referrer: "no-referrer" };

export default async function CancelRecoveryEmailChangePage({ searchParams }: { searchParams: Promise<{ token?: string; complete?: string }> }) {
  const params = await searchParams;
  const token = typeof params.token === "string" && /^[A-Za-z0-9_-]{43}$/u.test(params.token) ? params.token : "";
  const csrf = createCsrfToken({ scope: "recovery-email-change-cancel" });
  return <main className="auth-page">
    <section className="auth-panel" aria-labelledby="email-change-cancel-title">
      <p className="eyebrow">Virki</p>
      <h1 id="email-change-cancel-title">Revisar troca de e-mail</h1>
      {params.complete === "1" ? <p role="status">Se o link ainda era válido, a solicitação foi processada.</p> : <>
        <p>Se você não solicitou esta troca, cancele durante o prazo de espera. Este link de uso único se aplica somente à troca de recuperação descrita no e-mail.</p>
        {token ? <form action={cancelRecoveryEmailChangeAction} className="form-stack">
          <input type="hidden" name="csrfToken" value={csrf} />
          <input type="hidden" name="token" value={token} />
          <button className="button-danger" type="submit">Cancelar troca de e-mail</button>
        </form> : <p>O link de cancelamento está indisponível ou incompleto.</p>}
      </>}
    </section>
  </main>;
}
