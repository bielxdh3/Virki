"use client";

import { startRegistration } from "@simplewebauthn/browser";
import { useState } from "react";
import { passkeyManagerProofPayload } from "./passkey-manager-proof";

type PasskeyRow = { id: string; name: string; createdAt: string; lastUsedAt: string | null; backupEligible: boolean; backupState: boolean };

export function PasskeyManager({ csrfToken, initialPasskeys, requiresTotp, role = "USER", adminMfaEnrollmentOnly = false, adminElevationOnly = false }: { csrfToken: string; initialPasskeys: PasskeyRow[]; requiresTotp: boolean; role?: "USER" | "ADMIN"; adminMfaEnrollmentOnly?: boolean; adminElevationOnly?: boolean }) {
  const [passkeys, setPasskeys] = useState(initialPasskeys);
  const [password, setPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [name, setName] = useState("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  async function post(body: Record<string, unknown>) {
    const prefix = role === "ADMIN" ? adminMfaEnrollmentOnly ? "admin-enroll-" : adminElevationOnly ? "admin-elevated-" : "admin-" : "";
    const response = await fetch("/api/passkeys", { method: "POST", headers: { "content-type": "application/json" }, cache: "no-store", credentials: "same-origin", body: JSON.stringify({ ...body, action: `${prefix}${body.action}`, csrfToken }) });
    if (!response.ok) throw new Error("rejected");
    return response.json();
  }

  async function run(action: "register" | "rename" | "revoke", id?: string) {
    setError(""); setMessage(""); setPending(true);
    try {
      if (!adminElevationOnly && !password) throw new Error("password required");
      if (action === "register") {
        if (!name.trim()) throw new Error("name required");
        const { options } = await post({ action: "register-options", ...passkeyManagerProofPayload(adminElevationOnly, password, totpCode) });
        const response = await startRegistration({ optionsJSON: options });
        const registration = await post({ action: "register-verify", response, name });
        if (!registration.passkey) throw new Error("passkey details unavailable");
        setPasskeys(current => [registration.passkey, ...current]);
      } else {
        await post({ action, id, name, ...passkeyManagerProofPayload(adminElevationOnly, password, totpCode) });
        if (action === "revoke") setPasskeys(current => current.filter(item => item.id !== id));
        if (action === "rename") setPasskeys(current => current.map(item => item.id === id ? { ...item, name: name.trim() } : item));
      }
      setPassword(""); setName(""); setTotpCode("");
      setMessage(action === "register"
        ? adminMfaEnrollmentOnly ? "Chave de acesso cadastrada." : "Chave de acesso adicionada."
        : action === "rename" ? "Nome da chave de acesso atualizado." : "Chave de acesso revogada.");
    } catch { setError(adminElevationOnly ? "Não foi possível concluir. A elevação pode ter expirado; confirme dois meios novamente." : "Não foi possível confirmar a alteração. Confira sua senha e tente novamente."); }
    finally { setPending(false); }
  }

  return <section className="surface" aria-labelledby="passkey-title">
    <h2 id="passkey-title">Chaves de acesso ({passkeys.length})</h2>
    <div className="form-stack">
      {!adminElevationOnly && <label>Senha atual para autorizar alterações<input type="password" autoComplete="current-password" value={password} onChange={event => setPassword(event.target.value)} maxLength={256} disabled={pending} /></label>}
      {!adminElevationOnly && requiresTotp && <label>Código atual do aplicativo autenticador<input inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" maxLength={6} value={totpCode} onChange={event => setTotpCode(event.target.value)} disabled={pending} /></label>}
      <label>Nome da chave de acesso<input value={name} onChange={event => setName(event.target.value)} maxLength={80} disabled={pending} /></label>
      <button type="button" disabled={pending || (!adminElevationOnly && !password) || (!adminElevationOnly && requiresTotp && totpCode.length !== 6) || !name.trim() || passkeys.length >= 20} onClick={() => run("register")}>{pending ? "Aguarde…" : adminMfaEnrollmentOnly ? "Cadastrar chave de acesso para o Hub" : "Adicionar chave de acesso"}</button>
    </div>
    {error && <p className="form-error" role="alert">{error}</p>}
    {message && <p className="form-success" role="status">{message}</p>}
    {!adminMfaEnrollmentOnly && passkeys.length ? <div className="row-list">{passkeys.map(item => <article className="list-row" key={item.id}>
      <div className="row-main"><strong>{item.name}</strong><span>Criada {new Date(item.createdAt).toLocaleDateString("pt-BR")} · {item.backupEligible ? item.backupState ? "Sincronizada" : "Pode ser sincronizada" : "Vinculada ao autenticador"}{item.lastUsedAt ? ` · Último uso ${new Date(item.lastUsedAt).toLocaleDateString("pt-BR")}` : ""}</span></div>
      <div className="row-actions"><button type="button" disabled={pending || (!adminElevationOnly && !password) || (!adminElevationOnly && requiresTotp && totpCode.length !== 6) || !name.trim()} onClick={() => run("rename", item.id)} aria-label={`Renomear a chave de acesso ${item.name} com o nome informado`}>Renomear</button><button type="button" className="button-danger" disabled={pending || (!adminElevationOnly && !password) || (!adminElevationOnly && requiresTotp && totpCode.length !== 6)} onClick={() => run("revoke", item.id)} aria-label={`Revogar a chave de acesso ${item.name}`}>Revogar</button></div>
    </article>)}</div> : null}
  </section>;
}
