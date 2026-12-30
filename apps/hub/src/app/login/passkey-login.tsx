"use client";

import { startAuthentication } from "@simplewebauthn/browser";
import { useState } from "react";

export function PasskeyLogin({ returnTo, role = "USER" }: { returnTo: string; role?: "USER" | "ADMIN" }) {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const [accountSelection, setAccountSelection] = useState(false);

  async function login() {
    setError("");
    const email = (document.getElementById("login-email") as HTMLInputElement | null)?.value ?? "";
    const password = (document.getElementById("login-password") as HTMLInputElement | null)?.value ?? "";
    if (accountSelection && (!email || !password)) {
      setError("Informe o e-mail e a senha para selecionar uma chave cadastrada.");
      return;
    }
    setPending(true);
    try {
      const prefix = role === "ADMIN" ? "admin-" : "";
      const start = await fetch("/api/passkeys", { method: "POST", headers: { "content-type": "application/json" }, credentials: "same-origin", cache: "no-store", body: JSON.stringify({
        action: `${prefix}login-options`, email: accountSelection ? email : undefined, password: accountSelection ? password : undefined
      }) });
      if (!start.ok) throw new Error("request rejected");
      const { options } = await start.json();
      const response = await startAuthentication({ optionsJSON: options });
      const finish = await fetch("/api/passkeys", { method: "POST", headers: { "content-type": "application/json" }, credentials: "same-origin", cache: "no-store", body: JSON.stringify({ action: `${prefix}login-verify`, response }) });
      if (!finish.ok) throw new Error("request rejected");
      window.location.assign(returnTo);
    } catch {
      setError("A chave de acesso não foi validada. Tente novamente.");
      setPending(false);
    }
  }

  return <div className="passkey-login form-stack">
    <button className="button-primary" type="button" disabled={pending} onClick={login}>{pending ? "Verificando…" : "Entrar com chave de acesso"}</button>
    {accountSelection
      ? <><p role="status">Seleção por conta. Use o e-mail e a senha acima.</p><a className="subtle-link" href="#login-email" onClick={(event) => { event.preventDefault(); setAccountSelection(false); setError(""); }}>Buscar chave automaticamente</a></>
      : <a className="subtle-link" href="#login-email" onClick={(event) => { event.preventDefault(); setAccountSelection(true); setError(""); document.getElementById("login-email")?.focus(); }}>Selecionar chave por conta</a>}
    {error && <p className="form-error" role="alert">{error}</p>}
  </div>;
}
