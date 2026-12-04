"use client";

import { formatDateTime } from "@virki/auth/date-time";

import { useActionState, useEffect, useRef, useState } from "react";
import { flushSync } from "react-dom";
import { useSensitiveFormAction } from "../../../lib/use-sensitive-form-action";
import { SuperElevationPasskey } from "./super-elevation-passkey";
import type { ElevationScope } from "@virki/auth/administration";
import { SUPER_ELEVATION_SCOPE } from "@virki/auth/elevation-scopes";
import { changeAdminPasswordAction, completeAdminEmailRecoveryAction, completeCredentialSetupAction, recoverAdminCredentialAction, recoverAdminCredentialWithTotpAction, regenerateAdminRecoveryCodesAction, startAdminEmailRecoveryAction, startCredentialSetupAction, startElevationAction, startSuperElevationAction, verifyElevationAction, revokeElevationAction, revokeOtherSessionsAction, type SecurityFormState } from "./actions";

const initialState: SecurityFormState = { status: "idle" };
const passwordReuseMessage = "A senha administrativa precisa ser diferente da senha de login.";
const elevationPasswordReuseMessage = "A senha administrativa precisa ser diferente da senha de login. Altere a senha administrativa para continuar.";
const scopes: Array<[ElevationScope, string]> = [
  ["ACCOUNT_STATE_CHANGE", "Alterar contas"],
  ["PROJECT_ACCESS_CHANGE", "Alterar acessos"],
  ["PROJECT_CONNECTION_MANAGE", "Gerenciar conexões"],
  ["ADMIN_CREDENTIAL_CHANGE", "Alterar credencial administrativa"],
  ["ADMIN_RECOVERY_REGENERATE", "Gerar códigos de recuperação"]
];

export function CredentialSetup({ csrf, activeCredential, totpActive }: { csrf: string; activeCredential?: { keyVersion: number; updatedAt: string }; totpActive: boolean }) {
  const [start, startAction, starting] = useSensitiveFormAction(startCredentialSetupAction, initialState);
  const [complete, completeAction, completing] = useSensitiveFormAction(completeCredentialSetupAction, initialState);
  const [recovery, recoveryAction, recovering] = useSensitiveFormAction(recoverAdminCredentialAction, initialState);
  const [emailStart, emailStartAction, emailing] = useSensitiveFormAction(startAdminEmailRecoveryAction, initialState);
  const [emailComplete, emailCompleteAction, emailCompleting] = useSensitiveFormAction(completeAdminEmailRecoveryAction, initialState);
  const [totpRecovery, totpRecoveryAction, totpRecovering] = useSensitiveFormAction(recoverAdminCredentialWithTotpAction, initialState);
  const [recoveryCodesAcknowledged, setRecoveryCodesAcknowledged] = useState(false);
  const [recoveryCodesSaved, setRecoveryCodesSaved] = useState(false);
  const acknowledgingRecoveryCodes = useRef(false);
  const showRecoveryCodes = Boolean(complete.recoveryCodes && !recoveryCodesAcknowledged);
  return (
    <section className="surface">
      <h2>Credencial administrativa</h2>
      <p>{activeCredential ? "Credencial administrativa separada configurada. Gerencie-a com elevação de segurança." : "Configure uma senha administrativa separada e guarde os códigos de recuperação fora deste dispositivo."}</p>
      {showRecoveryCodes && complete.recoveryCodes ? (
        <>
          <RecoveryCodes codes={complete.recoveryCodes} />
          <label><input type="checkbox" checked={recoveryCodesSaved} onChange={(event) => setRecoveryCodesSaved(event.target.checked)} /> Guardei os dez códigos de recuperação fora do Virki. Sei que não serão exibidos novamente.</label>
          <button
            className="button-secondary"
            type="button"
            disabled={!recoveryCodesSaved}
            onClick={(event) => {
              event.preventDefault();
              if (acknowledgingRecoveryCodes.current) return;
              acknowledgingRecoveryCodes.current = true;
              // An unhydrated <a href> navigates with PUSH, bypassing this
              // scrub-and-REPLACE handler. A native button without an action
              // cannot navigate before React attaches its listener.
              // Commit dismissal before the outgoing document can enter BFCache.
              flushSync(() => setRecoveryCodesAcknowledged(true));
              window.location.replace("/admin/security?status=credential#admin-content");
            }}
          >
            Continuar para elevação
          </button>
        </>
      ) : activeCredential ? (
        <>
          <p>Ativa · versão {activeCredential.keyVersion} · atualizada em {activeCredential.updatedAt}</p>
          <p><a href="/account/security">Gerenciar MFA, códigos de recuperação e sessões da conta</a></p>
          <h3>Esqueceu a senha administrativa? Recuperar por e-mail</h3>
          <p>Use a senha normal da sua conta e um código enviado ao e-mail verificado. Não é necessário ter os códigos administrativos anteriores. O código expira em 10 minutos, e a recuperação revoga elevações, sessões antigas e dispositivos lembrados.</p>
          {emailComplete.recoveryCodes ? (
            <OneTimeRecoveryCodes
              codes={emailComplete.recoveryCodes}
              destination="/admin/security?status=email-recovered#admin-content"
              label="Já guardei os novos códigos"
            />
          ) : emailStart.requestKey ? (
            <form action={emailCompleteAction} className="form-stack">
              <input type="hidden" name="csrfToken" value={csrf} />
              <input type="hidden" name="requestKey" value={emailStart.requestKey} />
              <label>Código recebido por e-mail<input name="code" inputMode="numeric" autoComplete="one-time-code" minLength={6} maxLength={6} required /></label>
              <label>Confirme a senha normal atual<input name="normalPassword" type="password" autoComplete="current-password" required /></label>
              <label>Nova senha administrativa (16 caracteres ou mais)<input name="newPassword" type="password" autoComplete="new-password" minLength={16} maxLength={256} required /></label>
              <label>Confirme a nova senha administrativa<input name="confirmPassword" type="password" autoComplete="new-password" minLength={16} maxLength={256} required /></label>
              <button type="submit" disabled={emailCompleting}>{emailCompleting ? "Recuperando…" : "Confirmar código e trocar senha"}</button>
              {emailComplete.status === "password-mismatch" && <p className="form-error" role="alert">As duas senhas administrativas precisam ser iguais. Preencha novamente todos os campos.</p>}
              {emailComplete.status === "password-reuse" && <p className="form-error" role="alert">{passwordReuseMessage}</p>}
              {emailComplete.status === "error" && <p className="form-error" role="alert">Não foi possível concluir. Confira a senha normal e o código, ou solicite outro código.</p>}
              <a className="subtle-link" href="/admin/security?restart=email-recovery#admin-content">Solicitar novo código</a>
            </form>
          ) : (
            <form action={emailStartAction} className="form-stack">
              <input type="hidden" name="csrfToken" value={csrf} />
              <label>Senha normal atual<input name="normalPassword" type="password" autoComplete="current-password" required /></label>
              <button type="submit" disabled={emailing}>{emailing ? "Enviando…" : "Enviar código de recuperação por e-mail"}</button>
              {emailStart.status === "error" && <p className="form-error" role="alert">Não foi possível enviar o código. Verifique a senha normal e se o e-mail está confirmado.</p>}
            </form>
          )}
          {totpActive && !emailComplete.recoveryCodes && !recovery.recoveryCodes && (
            <>
              <h3>Recuperar credencial por aplicativo autenticador (TOTP)</h3>
              <p>Use a senha normal atual e o código de seis dígitos do seu TOTP ativo para substituir a senha administrativa. Os códigos administrativos antigos serão invalidados.</p>
              {totpRecovery.recoveryCodes ? (
                <OneTimeRecoveryCodes
                  codes={totpRecovery.recoveryCodes}
                  destination="/admin/security?status=totp-recovered#admin-content"
                  label="Já guardei os novos códigos"
                />
              ) : (
                <form action={totpRecoveryAction} className="form-stack">
                  <input type="hidden" name="csrfToken" value={csrf} />
                  <label>Senha normal atual<input name="normalPassword" type="password" autoComplete="current-password" required /></label>
                  <label>Código do aplicativo autenticador<input name="totpCode" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" minLength={6} maxLength={6} required /></label>
                  <label>Nova senha administrativa (16 caracteres ou mais)<input name="newPassword" type="password" autoComplete="new-password" minLength={16} maxLength={256} required /></label>
                  <label>Confirme a nova senha administrativa<input name="confirmPassword" type="password" autoComplete="new-password" minLength={16} maxLength={256} required /></label>
                  <button type="submit" disabled={totpRecovering}>{totpRecovering ? "Recuperando…" : "Recuperar por TOTP"}</button>
                  {totpRecovery.status === "password-mismatch" && <p className="form-error" role="alert">As duas senhas administrativas precisam ser iguais. Preencha novamente todos os campos.</p>}
                  {totpRecovery.status === "password-reuse" && <p className="form-error" role="alert">{passwordReuseMessage}</p>}
                  {totpRecovery.status === "error" && <p className="form-error" role="alert">Não foi possível recuperar a credencial. Confira a senha normal e o código atual do aplicativo.</p>}
                </form>
              )}
            </>
          )}
          {!emailComplete.recoveryCodes && !totpRecovery.recoveryCodes && <>
          <h3>Recuperar credencial administrativa</h3>
          <p>Alternativa: use sua senha normal e um código administrativo de recuperação que ainda tenha guardado. A recuperação revoga elevações ativas e emite novos códigos.</p>
          {recovery.recoveryCodes ? (
            <OneTimeRecoveryCodes
              codes={recovery.recoveryCodes}
              destination="/admin/security?status=recovered#admin-content"
              label="Já guardei os novos códigos"
            />
          ) : (
            <form action={recoveryAction} className="form-stack">
              <input type="hidden" name="csrfToken" value={csrf} />
              <label>Senha normal atual<input name="normalPassword" type="password" autoComplete="current-password" required /></label>
              <label>Código de recuperação administrativa<input name="recoveryCode" autoComplete="one-time-code" maxLength={32} required /></label>
              <label>Nova senha administrativa (16 caracteres ou mais)<input name="newPassword" type="password" autoComplete="new-password" minLength={16} maxLength={256} required /></label>
              <button type="submit" disabled={recovering}>{recovering ? "Recuperando…" : "Recuperar credencial"}</button>
              {recovery.status === "error" && <p className="form-error" role="alert">Não foi possível recuperar a credencial. Confira a senha e o código de uso único.</p>}
              {recovery.status === "password-reuse" && <p className="form-error" role="alert">{passwordReuseMessage}</p>}
            </form>
          )}
          </>}
        </>
      ) : start.requestKey ? (
        <form action={completeAction} className="form-stack">
          <input type="hidden" name="csrfToken" value={csrf} />
          <input type="hidden" name="requestKey" value={start.requestKey} />
          <label>Código enviado por e-mail<input name="code" inputMode="numeric" autoComplete="one-time-code" minLength={6} maxLength={6} required /></label>
          <label>Nova senha administrativa (16 caracteres ou mais)<input name="newPassword" type="password" autoComplete="new-password" minLength={16} maxLength={256} required /></label>
          <label>Confirme a nova senha administrativa<input name="confirmPassword" type="password" autoComplete="new-password" minLength={16} maxLength={256} required /></label>
          <button type="submit" disabled={completing}>{completing ? "Configurando…" : "Configurar credencial"}</button>
          {complete.status === "error" && <><p className="form-error" role="alert">Código inválido ou expirado. Inicie novamente para receber outro código.</p><a className="subtle-link" href="/admin/security?restart=credential#admin-content">Iniciar configuração novamente</a></>}
          {complete.status === "password-mismatch" && <p className="form-error" role="alert">As duas senhas administrativas precisam ser iguais.</p>}
          {complete.status === "password-reuse" && <p className="form-error" role="alert">{passwordReuseMessage}</p>}
        </form>
      ) : (
        <form action={startAction} className="form-stack">
          <input type="hidden" name="csrfToken" value={csrf} />
          <label>Senha normal atual<input name="normalPassword" type="password" autoComplete="current-password" required /></label>
          <button type="submit" disabled={starting}>{starting ? "Enviando…" : "Enviar código de confirmação"}</button>
          {start.status === "error" && <p className="form-error" role="alert">Não foi possível iniciar a configuração. Confira o e-mail validado e tente novamente.</p>}
        </form>
      )}
    </section>
  );
}

export function ElevationControls({ csrf, credentialReady, totpActive, passkeyAvailable = false, active }: { csrf: string; credentialReady: boolean; totpActive: boolean; passkeyAvailable?: boolean; active: Array<{ requestKey: string; scope: string; manualUntilRevoked: boolean; expiresAt: Date | string }> }) {
  const [state, action, pending] = useActionState(startElevationAction, initialState);
  const [superState, superAction, superPending] = useActionState(startSuperElevationAction, initialState);
  const [verificationState, verificationAction, verifying] = useActionState(verifyElevationAction, initialState);
  const [passwordState, passwordAction, passwordPending] = useActionState(changeAdminPasswordAction, initialState);
  const [recoveryState, recoveryAction, recoveryPending] = useSensitiveFormAction(regenerateAdminRecoveryCodesAction, initialState);
  useEffect(() => {
    if (superState.status === "complete") {
      window.location.replace("/admin/security?status=super-elevation#admin-content");
    }
    if (verificationState.status === "complete") {
      window.location.replace("/admin/security?status=elevation#admin-content");
    }
  }, [superState.status, verificationState.status]);
  return <section className="surface"><h2>Elevação temporária</h2><p>As ações sensíveis exigem senha normal, credencial administrativa e código de e-mail por sessão.</p>
    {credentialReady && !totpActive && !passkeyAvailable && <p className="muted">Ative o TOTP na segurança da conta ou cadastre uma passkey deste hub para usar a elevação completa. <a href="/account/security">Configurar TOTP</a></p>}
    {credentialReady && passkeyAvailable && <SuperElevationPasskey csrf={csrf} />}
    {credentialReady && totpActive && <form action={superAction} className="form-stack"><h3>Elevação completa da sessão</h3><p>Concede todas as permissões de elevação nesta sessão por até uma hora. A senha normal e o código por e-mail não são solicitados.</p><input type="hidden" name="csrfToken" value={csrf} /><label>Senha administrativa separada<input name="administrativePassword" type="password" autoComplete="current-password" maxLength={256} required /></label><label>Código do aplicativo autenticador<input name="totpCode" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" minLength={6} maxLength={6} required /></label><button type="submit" disabled={superPending}>{superPending ? "Ativando…" : "Ativar elevação completa por até uma hora"}</button>{superState.status === "error" && <p className="form-error" role="alert">Não foi possível ativar. Confira a senha administrativa e o código TOTP atual.</p>}{superState.status === "password-reuse" && <p className="form-error" role="alert">Use a senha administrativa separada, diferente da senha normal da conta.</p>}</form>}
    {!credentialReady ? <p className="muted">Configure a credencial administrativa primeiro.</p> : <form action={action} className="form-stack"><input type="hidden" name="csrfToken" value={csrf} /><label>Permissão<select name="scope" required>{scopes.map(([scope, label]) => <option value={scope} key={scope}>{label}</option>)}</select></label><label>Validade<select name="duration" defaultValue="60"><option value="15">15 minutos</option><option value="60">1 hora</option><option value="240">4 horas</option><option value="1440">24 horas</option><option value="manual">Até revogar (alto risco)</option></select></label><label>Senha normal atual<input name="normalPassword" type="password" autoComplete="current-password" required /></label><label>Senha administrativa<input name="administrativePassword" type="password" autoComplete="current-password" required /></label><label><span><input type="checkbox" name="manualConfirmed" value="true" /> Confirmo validade até revogação (obrigatório para essa opção)</span></label><button type="submit" disabled={pending}>{pending ? "Enviando…" : "Solicitar elevação"}</button>{state.status === "error" && <p className="form-error" role="alert">Não foi possível solicitar. Confira as credenciais e o tipo de elevação.</p>}{state.status === "password-reuse" && <p className="form-error" role="alert">{elevationPasswordReuseMessage}</p>}</form>}
    {state.requestKey && <form action={verificationAction} className="form-stack"><input type="hidden" name="csrfToken" value={csrf} /><input type="hidden" name="requestKey" value={state.requestKey} /><p>Digite o código enviado por e-mail para ativar “{scopes.find(([scope]) => scope === state.scope)?.[1]}”.</p><label>Código<input name="code" inputMode="numeric" autoComplete="one-time-code" minLength={6} maxLength={6} required /></label><button type="submit" disabled={verifying}>{verifying ? "Ativando…" : "Ativar elevação"}</button>{verificationState.status === "error" && <p className="form-error" role="alert">Código inválido ou expirado. Solicite uma nova elevação.</p>}</form>}
    <h3>Elevações ativas nesta sessão</h3>{active.length === 0 ? <p className="muted">Nenhuma elevação ativa.</p> : <div className="row-list">{active.map((item) => <article className="list-row" key={item.requestKey}><div className="row-main"><strong>{item.scope === SUPER_ELEVATION_SCOPE ? "Todas as permissões de elevação" : scopes.find(([scope]) => scope === item.scope)?.[1] ?? "Permissão"}</strong><span>{item.manualUntilRevoked ? "Até revogação" : `Expira ${formatDateTime(item.expiresAt)}`}</span></div><form action={revokeElevationAction}><input type="hidden" name="csrfToken" value={csrf} /><input type="hidden" name="requestKey" value={item.requestKey} /><button type="submit">Revogar</button></form></article>)}</div>}
    <form action={revokeOtherSessionsAction} className="form-stack"><input type="hidden" name="csrfToken" value={csrf} /><button className="button-danger" type="submit">Revogar outras sessões deste admin</button></form>
    {credentialReady && <><h3>Recuperação da credencial</h3><form action={passwordAction} className="form-stack"><input type="hidden" name="csrfToken" value={csrf} /><label>Nova senha administrativa<input name="newPassword" type="password" autoComplete="new-password" minLength={16} maxLength={256} required /></label><button type="submit" disabled={passwordPending}>Alterar senha administrativa</button>{passwordState.status === "error" && <p className="form-error" role="alert">A alteração requer elevação ativa para essa ação.</p>}{passwordState.status === "password-reuse" && <p className="form-error" role="alert">{passwordReuseMessage}</p>}{passwordState.status === "complete" && <p className="form-success">Senha alterada. Elevações anteriores foram revogadas.</p>}</form><form action={recoveryAction} className="form-stack"><input type="hidden" name="csrfToken" value={csrf} /><button type="submit" disabled={recoveryPending}>Gerar novos códigos de recuperação administrativa</button>{recoveryState.status === "error" && <p className="form-error" role="alert">A ação requer elevação ativa para códigos de recuperação.</p>}{recoveryState.recoveryCodes && (
  <OneTimeRecoveryCodes
    codes={recoveryState.recoveryCodes}
    destination="/admin/security?status=recovery-codes#admin-content"
    label="Já guardei os novos códigos"
  />
)}</form></>}
  </section>;
}

function OneTimeRecoveryCodes({ codes, destination, label }: { codes: string[]; destination: string; label: string }) {
  const [acknowledged, setAcknowledged] = useState(false);
  const [saved, setSaved] = useState(false);
  const acknowledging = useRef(false);
  if (acknowledged) return null;
  return (
    <>
      <RecoveryCodes codes={codes} />
      <label><input type="checkbox" checked={saved} onChange={(event) => setSaved(event.target.checked)} /> Guardei os dez códigos de recuperação fora do Virki. Sei que não serão exibidos novamente.</label>
      <button
        className="button-secondary"
        type="button"
        disabled={!saved}
        onClick={(event) => {
          event.preventDefault();
          if (acknowledging.current) return;
          acknowledging.current = true;
          flushSync(() => setAcknowledged(true));
          window.location.replace(destination);
        }}
      >
        {label}
      </button>
    </>
  );
}

function RecoveryCodes({ codes }: { codes: string[] }) {
  return <section className="surface form-success" aria-live="polite" data-sensitive-one-time-value="true"><h3>Códigos de recuperação — exibidos uma vez</h3><p>Guarde-os em local seguro. A página não poderá recuperá-los.</p><ul>{codes.map((code) => <li key={code}><code>{code}</code></li>)}</ul></section>;
}
