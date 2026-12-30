import React from "react";
import { formatDateTime } from "@virki/auth/date-time";
import { ELEVATION_SCOPES, type ElevationScope } from "@virki/auth/elevation-scopes";
import { RecoveryReviewDetails, recoveryNeedsAdministrativeReview } from "./recovery-review-details";

export type AdminTask = "access" | "recovery" | "credential" | "passkeys" | "sessions" | "super-elevation";
export function isAdminTaskAvailable(task: AdminTask, credentialReady: boolean, hasAdminPasskey: boolean, adminPasskeysEnabled: boolean): boolean {
  if (task === "passkeys") return adminPasskeysEnabled;
  return task !== "super-elevation" || (credentialReady && adminPasskeysEnabled && hasAdminPasskey);
}
export type ProofMethod = "ADMIN_PASSWORD" | "TOTP" | "PASSKEY" | "EMAIL";
export type RecoveryRequest = {
  id: string;
  createdAt: Date | string;
  expiresAt: Date | string;
  emailVerifiedAt: Date | string | null;
  recoveryProofs: string[];
  recoveryAdminReview: boolean | null;
  recoveryComment: string | null;
  user: { emailNormalized: string | null; displayName: string | null; role: "ADMIN" | "USER" };
};

const proofMethods: Array<{ id: ProofMethod; title: string }> = [
  { id: "ADMIN_PASSWORD", title: "Senha de administrador" },
  { id: "TOTP", title: "App autenticador" },
  { id: "PASSKEY", title: "Chave de acesso" },
  { id: "EMAIL", title: "Código por e-mail" }
];

const proofSetupLinks: Record<ProofMethod, string> = {
  ADMIN_PASSWORD: "/account/security",
  TOTP: "/account/security#totp",
  PASSKEY: "/admin/security?task=passkeys#admin-security-task-panel",
  EMAIL: "/account/security"
};

export const scopeLabels: Record<ElevationScope, string> = {
  ACCOUNT_STATE_CHANGE: "Alterar contas",
  PROJECT_ACCESS_CHANGE: "Alterar acessos",
  PROJECT_CONNECTION_MANAGE: "Gerenciar conexões",
  ADMIN_CREDENTIAL_CHANGE: "Alterar segurança do administrador"
};

export function isPair(methods: string[]): boolean {
  return methods.length === 2 && new Set(methods).size === 2 && methods.every((item) => proofMethods.some(({ id }) => id === item));
}

export function AdminSecurityProofSelection({
  selectedMethods,
  availableMethods = ["ADMIN_PASSWORD", "TOTP", "PASSKEY", "EMAIL"],
  emailPending = false,
  setupMode = false,
  proofLocked = false,
  proofComplete = false,
  hiddenMethods = [],
  onToggle
}: {
  selectedMethods: string[];
  availableMethods?: ProofMethod[];
  emailPending?: boolean;
  setupMode?: boolean;
  proofLocked?: boolean;
  proofComplete?: boolean;
  hiddenMethods?: ProofMethod[];
  onToggle?: (method: ProofMethod) => void;
}) {
  const validPair = isPair(selectedMethods);
  const selectedCount = new Set(selectedMethods).size;
  return <section className="admin-security-proof" aria-labelledby="admin-security-proof-title">
    <h3 id="admin-security-proof-title">Confirme que é você — escolha 2 meios ({selectedCount} de 2)</h3>
    <div className="admin-security-proof-cards">
      {proofMethods.filter((method) => !hiddenMethods.includes(method.id)).map((method) => {
        const selected = selectedMethods.includes(method.id);
        const unavailable = !availableMethods.includes(method.id);
        if (unavailable) return <a
          className="admin-security-proof-link"
          href={proofSetupLinks[method.id]}
          key={method.id}
          aria-label={`${method.title}: ainda não configurado; abrir cadastro`}
        ><strong>{method.title}</strong><span>Ainda não configurado</span></a>;
        return <button
          className={`admin-security-proof-card${selected ? " is-selected" : ""}`}
          type="button"
          key={method.id}
          aria-pressed={selected}
          disabled={proofLocked || (!selected && selectedCount >= 2)}
          onClick={() => onToggle?.(method.id)}
        >
          <strong>{method.title}</strong>
        </button>;
      })}
    </div>
    {validPair && !proofComplete && emailPending ? <div key="email-proof" className="form-stack admin-security-factor-inputs">
      {emailPending && selectedMethods.includes("EMAIL") && <label>Código por e-mail<input name="emailCode" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" minLength={6} maxLength={6} required /></label>}
    </div> : validPair && !proofComplete ? <div key="factor-proof" className="form-stack admin-security-factor-inputs">
      {selectedMethods.includes("ADMIN_PASSWORD") && <label>{setupMode ? "Senha atual da conta" : "Senha de administrador"}<input name="administrativePassword" type="password" autoComplete="current-password" maxLength={256} required /></label>}
      {selectedMethods.includes("TOTP") && <label>Código do app autenticador<input name="totpCode" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" minLength={6} maxLength={6} required /></label>}
    </div> : null}
  </section>;
}

export function AdminSecurityTaskFields({ task, recoveryCount = 0, recoveryRequests = [], continuationLocked = false,
  selectedRecoveryRequestId = "", onRecoveryRequestChange }: {
  task: string;
  recoveryCount?: number;
  recoveryRequests?: RecoveryRequest[];
  continuationLocked?: boolean;
  selectedRecoveryRequestId?: string;
  onRecoveryRequestChange?: (requestId: string) => void;
}) {
  if (task === "access") return <div className="form-stack admin-security-task-fields">
    <label>O que você vai fazer<select name="scope" defaultValue="ACCOUNT_STATE_CHANGE" required disabled={continuationLocked}>{ELEVATION_SCOPES.map((scope) => <option value={scope} key={scope}>{scopeLabels[scope]}</option>)}</select></label>
    <label>Por quanto tempo<select name="duration" defaultValue="60" disabled={continuationLocked}><option value="15">15 minutos</option><option value="60">1 hora</option><option value="240">4 horas</option><option value="1440">24 horas</option><option value="manual">Até encerrar manualmente</option></select></label>
    <label className="admin-security-confirm"><input type="checkbox" name="manualConfirmed" value="true" disabled={continuationLocked} /> Confirmo acesso até encerrar manualmente</label>
  </div>;
  if (task === "recovery") return <div className="form-stack admin-security-task-fields">
    <label>Pedido para aprovar<select name="requestId" required value={selectedRecoveryRequestId} onChange={(event) => onRecoveryRequestChange?.(event.currentTarget.value)} disabled={continuationLocked}>{recoveryRequests.length === 0 ? <option value="" disabled>Nenhum pedido pendente ({recoveryCount})</option> : <><option value="" disabled>Escolha um pedido</option>{recoveryRequests.filter(recoveryNeedsAdministrativeReview).map((request) => <option value={request.id} key={request.id}>{request.user.displayName || request.user.emailNormalized} · {request.user.emailNormalized}</option>)}</>}</select></label>
    {recoveryRequests.filter(recoveryNeedsAdministrativeReview).map((request) => <article className="list-row" key={request.id}><div className="row-main"><strong>{request.user.displayName || request.user.emailNormalized}</strong><span>{request.user.role === "ADMIN" ? "Administrador" : "Usuário"} · {request.user.emailNormalized} · expira {formatDateTime(request.expiresAt)}</span><RecoveryReviewDetails request={request} /></div></article>)}
  </div>;
  if (task === "credential") return <div className="form-stack admin-security-task-fields">
    <label>Nova senha (16 caracteres ou mais)<input name="newPassword" type="password" autoComplete="new-password" minLength={16} maxLength={256} required /></label>
    <label>Confirme a nova senha<input name="confirmPassword" type="password" autoComplete="new-password" minLength={16} maxLength={256} required /></label>
  </div>;
  if (task === "passkeys") return <div className="form-stack admin-security-task-fields">
    <input type="hidden" name="passkeyAction" value="manage" />
  </div>;
  if (task === "sessions") return null;
  return null;
}
