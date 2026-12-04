"use client";

import { useState } from "react";

// Super elevation proven by the separate administrative password and a passkey
// of this Hub with user verification. The normal password and the emailed code
// are not requested.
export function SuperElevationPasskey({ csrf }: { csrf: string }) {
  const [administrativePassword, setAdministrativePassword] = useState("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState(false);

  async function post(body: Record<string, unknown>) {
    const response = await fetch("/api/passkeys", {
      method: "POST", headers: { "content-type": "application/json" }, cache: "no-store", credentials: "same-origin",
      body: JSON.stringify({ ...body, csrfToken: csrf })
    });
    if (!response.ok) throw new Error("rejected");
    return response.json() as Promise<Record<string, unknown>>;
  }

  async function activate(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(false);
    setPending(true);
    try {
      const { options } = await post({ action: "admin-super-elevation-options", administrativePassword });
      setAdministrativePassword("");
      const { startAuthentication } = await import("@simplewebauthn/browser");
      const response = await startAuthentication({ optionsJSON: options as Parameters<typeof startAuthentication>[0]["optionsJSON"] });
      await post({ action: "admin-super-elevation-verify", response });
      window.location.replace("/admin/security?status=super-elevation#admin-content");
    } catch {
      setAdministrativePassword("");
      setError(true);
      setPending(false);
    }
  }

  return <form onSubmit={activate} className="form-stack" data-super-elevation="passkey">
    <h3>Elevação completa com passkey</h3>
    <p>Concede todas as permissões de elevação nesta sessão por até uma hora. Confirme a senha administrativa separada e use uma passkey deste hub. A senha normal e o código por e-mail não são solicitados.</p>
    <label>Senha administrativa separada<input name="administrativePassword" type="password" autoComplete="current-password" maxLength={256} required value={administrativePassword} onChange={(event) => setAdministrativePassword(event.target.value)} disabled={pending} /></label>
    <button type="submit" disabled={pending || !administrativePassword}>{pending ? "Aguardando passkey…" : "Ativar com passkey por até uma hora"}</button>
    {error && <p className="form-error" role="alert">Não foi possível ativar. Confira a senha administrativa e tente a passkey novamente.</p>}
  </form>;
}
