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

const proofMethods: Array<{ id: ProofMethod; title: string; hint: string }> = [
  { id: "ADMIN_PASSWORD", title: "Senha de administrador", hint: "Senha separada para o Hub" },
  { id: "TOTP", title: "App autenticador", hint: "Código atual de seis dígitos" },
  { id: "PASSKEY", title: "Chave de acesso", hint: "Digital, rosto ou chave física" },
  { id: "EMAIL", title: "Código por e-mail", hint: "Enviado ao endereço verificado" }
];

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
  proofComplete = false,
  setupMode = false,
  proofLocked = false,
  onToggle
}: {
  selectedMethods: string[];
  availableMethods?: ProofMethod[];
  emailPending?: boolean;
  proofComplete?: boolean;
  setupMode?: boolean;
  proofLocked?: boolean;
  onToggle?: (method: ProofMethod) => void;
}) {
  const validPair = isPair(selectedMethods);
  const selectedCount = new Set(selectedMethods).size;
  return <section className="admin-security-proof" aria-labelledby="admin-security-proof-title">
    <h3 id="admin-security-proof-title">Confirme que é você — escolha 2 meios ({selectedCount} de 2)</h3>
    <div className="admin-security-proof-cards">
      {proofMethods.map((method) => {
        const selected = selectedMethods.includes(method.id);
        const unavailable = !availableMethods.includes(method.id);
        return <button
          className={`admin-security-proof-card${selected ? " is-selected" : ""}`}
          type="button"
          key={method.id}
          aria-pressed={selected}
          disabled={proofLocked || unavailable || (!selected && selectedCount >= 2)}
          onClick={() => onToggle?.(method.id)}
        >
          <strong>{method.title}</strong><span>{unavailable ? "Ainda não configurado" : method.hint}</span>
        </button>;
      })}
    </div>
    {validPair && (emailPending || proofComplete) ? <div key="email-proof" className="form-stack admin-security-factor-inputs">
      {emailPending && selectedMethods.includes("EMAIL") && <label>Código por e-mail<input name="emailCode" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" minLength={6} maxLength={6} required /></label>}
      {proofComplete && <p className="muted">Os dois meios foram confirmados.</p>}
    </div> : validPair ? <div key="factor-proof" className="form-stack admin-security-factor-inputs">
      {selectedMethods.includes("ADMIN_PASSWORD") && <label>{setupMode ? "Senha atual da conta" : "Senha de administrador"}<input name="administrativePassword" type="password" autoComplete="current-password" maxLength={256} required /></label>}
      {selectedMethods.includes("TOTP") && <label>Código do app autenticador<input name="totpCode" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" minLength={6} maxLength={6} required /></label>}
      {selectedMethods.includes("PASSKEY") && <p className="muted">Ao confirmar, o dispositivo pedirá sua chave de acesso.</p>}
    </div> : <p className="muted">Escolha exatamente dois meios diferentes para continuar.</p>}
  </section>;
}

export function AdminSecurityTaskFields({ task, recoveryCount = 0, credentialReady, recoveryRequests = [], continuationLocked = false,
  selectedRecoveryRequestId = "", onRecoveryRequestChange }: {
  task: string;
  recoveryCount?: number;
  credentialReady?: boolean;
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
    {credentialReady === false && <p>Configure uma senha administrativa separada para este Hub.</p>}
    <label>Nova senha (16 caracteres ou mais)<input name="newPassword" type="password" autoComplete="new-password" minLength={16} maxLength={256} required /></label>
    <label>Confirme a nova senha<input name="confirmPassword" type="password" autoComplete="new-password" minLength={16} maxLength={256} required /></label>
  </div>;
  if (task === "passkeys") return <div className="form-stack admin-security-task-fields">
    <input type="hidden" name="passkeyAction" value="manage" />
    <p>Adicione, renomeie ou remova uma chave depois de confirmar dois meios.</p>
  </div>;
  if (task === "sessions") return <div className="admin-security-task-fields"><p>Sair dos outros aparelhos encerra todas as sessões ativas, menos esta.</p></div>;
  return null;
}
