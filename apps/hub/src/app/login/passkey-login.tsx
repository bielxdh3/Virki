"use client";

import { startAuthentication } from "@simplewebauthn/browser";
import { useEffect, useState } from "react";

export function PasskeyLogin({ returnTo, role = "USER" }: { returnTo: string; role?: "USER" | "ADMIN" }) {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const [canStart, setCanStart] = useState(true);

  useEffect(() => {
    const emailInput = document.getElementById("login-email");
    const passwordInput = document.getElementById("login-password");
    if (!(emailInput instanceof HTMLInputElement) || !(passwordInput instanceof HTMLInputElement)) return;
    const update = () => setCanStart(!emailInput.value || Boolean(passwordInput.value));
    update();
    emailInput.addEventListener("input", update);
    passwordInput.addEventListener("input", update);
    return () => {
      emailInput.removeEventListener("input", update);
      passwordInput.removeEventListener("input", update);
    };
  }, []);

  async function login() {
    setError("");
    setPending(true);
    try {
      const email = (document.getElementById("login-email") as HTMLInputElement | null)?.value ?? "";
      const password = (document.getElementById("login-password") as HTMLInputElement | null)?.value ?? "";
      const prefix = role === "ADMIN" ? "admin-" : "";
      const start = await fetch("/api/passkeys", { method: "POST", headers: { "content-type": "application/json" }, credentials: "same-origin", cache: "no-store", body: JSON.stringify({ action: `${prefix}login-options`, email, password }) });
      if (!start.ok) throw new Error("request rejected");
      const { options } = await start.json();
      const response = await startAuthentication({ optionsJSON: options });
      const finish = await fetch("/api/passkeys", { method: "POST", headers: { "content-type": "application/json" }, credentials: "same-origin", cache: "no-store", body: JSON.stringify({ action: `${prefix}login-verify`, response }) });
      if (!finish.ok) throw new Error("request rejected");
      window.location.assign(returnTo);
    } catch {
      setError("A chave de acesso não foi validada. Tente novamente ou entre com sua senha e a verificação exigida.");
      setPending(false);
    }
  }

  return <div className="passkey-login">
    <button className="button-primary" type="button" disabled={pending || !canStart} onClick={login}>{pending ? "Verificando…" : "Entrar com chave de acesso"}</button>
    {error && <p className="form-error" role="alert">{error}</p>}
  </div>;
}
