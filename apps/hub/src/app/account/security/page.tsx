import { formatDateTime } from "@virki/auth/date-time";
import { CSRF_FORM_FIELD_NAME } from "@virki/auth/csrf";
import { createSessionCsrfToken } from "../../../lib/session-csrf";
import { headers } from "next/headers";
import { redirect } from "next/navigation";
import { finalizeRecoveryEmailChangeAction, finishAdminMfaEnrollmentAction, getAccountSecurityData, revokeAccountSessionAction, revokeTrustedDeviceAction, updateRecoveryEmailChangeDelayAction } from "./actions";
import { RecoveryEmailRebindControl, SessionRevocationControl, TotpControls } from "./security-controls";
import { canOfferRecoveryEmailRebind } from "@virki/auth/recovery-email-rebind";
import { getSurface, safeReturnTo, requestHost } from "../../../lib/surface";
import { listUserPasskeys, passkeysEnabledForRequest } from "@virki/auth/passkeys";
import { PasskeyManager } from "./passkey-manager";
import { ProtectedPageLifecycle } from "../../protected-page-lifecycle";
import { AccountSecurityErrorMessage, RecoveryEmailDelayErrorMessage } from "./account-security-error-message";
import { getGoogleIdentityLinkedAt } from "@virki/auth/google-federation";
import { readGoogleOidcCredentials } from "@virki/auth/google-oidc";

export const dynamic = "force-dynamic";

export default async function AccountSecurityPage({ searchParams }: { searchParams: Promise<{ status?: string; error?: string; recovered?: string; returnTo?: string }> }) {
  const [data, params, requestHeaders] = await Promise.all([getAccountSecurityData(), searchParams, headers()]);
  if (!data) redirect("/login");
  const surface = getSurface(requestHeaders);
  if ((surface === "hub" && data.session.user.role !== "ADMIN") || (surface === "portal" && data.session.user.role !== "USER")) redirect("/");
  const recoveryContinueTo = safeReturnTo(params.returnTo, surface, data.session.user.role);
  const csrf = await createSessionCsrfToken("account-security");
  const role = data.session.user.role as "USER" | "ADMIN";
  const googleLinkedAt = role === "USER" ? await getGoogleIdentityLinkedAt(data.session.user.id) : null;
  const googleLinkEnabled = role === "USER" && readGoogleOidcCredentials() !== null;
  const passkeyCsrf = role === "ADMIN" ? await createSessionCsrfToken("admin-security") : csrf;
  const passkeyHost = requestHost(requestHeaders);
  const userPasskeysEnabled = role === "USER" && passkeysEnabledForRequest(surface, passkeyHost, process.env, "USER");
  const adminEnrollmentPasskeysEnabled = role === "ADMIN" && data.adminEnrollmentOnly && data.state?.emailVerified && !data.adminReady && passkeysEnabledForRequest(surface, passkeyHost, process.env, "ADMIN");
  const passkeys = userPasskeysEnabled
    ? await listUserPasskeys(data.session.user.id, "USER", passkeyHost)
    : adminEnrollmentPasskeysEnabled ? await listUserPasskeys(data.session.user.id, "ADMIN", passkeyHost) : [];
  const logoutCsrf = await createSessionCsrfToken("logout");
  const totpPending = data.state?.totpStatus === "PENDING";
  const showRecoveryEmailRebind = await canOfferRecoveryEmailRebind(data.session);
  if (data.adminEnrollmentOnly) {
    const enrollmentSession = data.session.authenticationMethods.includes("admin-enrollment");
    const pendingEmailChange = data.recoveryEmailChange?.pendingChange;
    const canFinalizeEmailChange = Boolean(pendingEmailChange && pendingEmailChange.holdUntil <= new Date());
    return <>
      <ProtectedPageLifecycle />
      <main className="admin-main" data-protected-page-content>
        <header className="page-header"><div><p className="eyebrow">Virki / Admin setup</p><h1>Secure admin access / Proteja o acesso administrativo</h1></div></header>
        <AccountSecurityErrorMessage error={params.error} />
        {data.state?.emailVerified ? <p role="status">Confirme seu fator ADMIN por TOTP ou cadastre uma passkey deste Hub. O painel permanece bloqueado até concluir uma dessas opções.</p> : <section className="surface"><h2>Verifique seu e-mail</h2><p>O acesso ADMIN exige e-mail confirmado e TOTP ou passkey. Saia e entre novamente para receber o código de verificação do e-mail.</p><form action="/api/logout" method="post"><input type="hidden" name={CSRF_FORM_FIELD_NAME} value={logoutCsrf} /><button type="submit">Sair e verificar e-mail</button></form></section>}
        {data.state?.emailVerified && !data.adminReady ? <>
          <TotpControls csrf={csrf} active={data.state?.totpStatus === "ACTIVE"} pending={totpPending} />
          {adminEnrollmentPasskeysEnabled ? <PasskeyManager csrfToken={passkeyCsrf} initialPasskeys={passkeys.map(({ createdAt, lastUsedAt, ...item }) => ({ ...item, createdAt: createdAt.toISOString(), lastUsedAt: lastUsedAt?.toISOString() ?? null }))} requiresTotp={false} role="ADMIN" adminMfaEnrollmentOnly /> : null}
        </> : null}
        {data.adminReady && enrollmentSession ? <section className="surface"><h2>Configuração concluída</h2><p>Seu e-mail e o fator ADMIN estão prontos. Esta sessão restrita não acessa o painel. Encerre-a e entre novamente com TOTP ou passkey.</p><form action={finishAdminMfaEnrollmentAction}><input type="hidden" name={CSRF_FORM_FIELD_NAME} value={csrf} /><button className="button-primary" type="submit">Continuar para entrar</button></form></section> : null}
        {data.adminReady && !data.adminSessionReady && !enrollmentSession ? <section className="surface"><h2>Confirme o fator para esta sessão</h2><p>Esta sessão confirmou a senha e o e-mail. Saia e entre novamente com TOTP ou passkey para abrir o painel ADMIN.</p><form action="/api/logout" method="post"><input type="hidden" name={CSRF_FORM_FIELD_NAME} value={logoutCsrf} /><button type="submit">Sair</button></form></section> : null}
        {pendingEmailChange ? <section className="surface"><h2>Pending recovery email change / Troca de e-mail pendente</h2><p>The new address {pendingEmailChange.newEmail} was verified. The change can finalize after {formatDateTime(pendingEmailChange.holdUntil)}. / O novo endereço {pendingEmailChange.newEmail} foi verificado. A troca poderá ser concluída após {formatDateTime(pendingEmailChange.holdUntil)}.</p>{canFinalizeEmailChange ? <form action={finalizeRecoveryEmailChangeAction}><input type="hidden" name={CSRF_FORM_FIELD_NAME} value={csrf} /><button type="submit">Finalize email change / Concluir troca de e-mail</button></form> : null}</section> : null}
      </main>
    </>;
  }
  return <>
    <ProtectedPageLifecycle />
    <main className="admin-main" data-protected-page-content>
    <a className="text-link" href={data.session.user.role === "ADMIN" ? "/admin/security" : "/"}>← Voltar</a>
    <header className="page-header"><div><p className="eyebrow">Minha conta</p><h1>Segurança</h1><p>{data.session.user.displayName || data.session.user.email}</p></div></header>
    {params.status === "sessions" ? <p className="form-success" role="status">Outras sessões encerradas. Esta sessão continua ativa.</p> : params.status === "no-sessions" ? <p className="form-success" role="status">Nenhuma outra sessão ativa foi encontrada. Esta sessão continua ativa.</p> : params.status ? <p className="form-success" role="status">Alteração concluída.</p> : null}
    {params.error && params.error !== "email-delay" && <p className="form-error" role="alert">{params.error === "sessions" ? "Não foi possível encerrar as outras sessões. Confira a senha e tente novamente." : "A ação não foi concluída. Confira o código e tente novamente."}</p>}
    {params.recovered === "totp" ? <section className="surface" aria-labelledby="totp-recovered-title"><h2 id="totp-recovered-title">Autenticador anterior revogado</h2><p className="form-success" role="status">Configure o TOTP novamente e guarde os novos códigos de recuperação.</p>{recoveryContinueTo ? <a className="button-primary" href={recoveryContinueTo}>Continuar para o acesso solicitado</a> : null}</section> : null}
    {params.status === "google-linked" ? <p className="form-success" role="status">Conta Google vinculada. O segundo fator Virki continua obrigatorio no login.</p> : null}
    {params.error === "google-link" ? <p className="form-error" role="alert">Nao foi possivel vincular essa conta Google. Confirme sua sessao com MFA ou passkey recente e tente novamente.</p> : null}
    {showRecoveryEmailRebind ? <RecoveryEmailRebindControl csrf={csrf} oldEmail={data.session.user.email} /> : null}
    {data.recoveryEmailChange ? <section className="surface" aria-labelledby="recovery-email-delay-title">
      <h2 id="recovery-email-delay-title">Recovery email safety / Segurança da troca de e-mail</h2>
      <p>After recovery, a verified new address waits 24, 48, or 72 hours before it becomes the account email. The previous address receives a one-use cancellation link. / Depois da recuperação, um novo e-mail verificado aguarda 24, 48 ou 72 horas antes de se tornar o e-mail da conta. O endereço anterior recebe um link de cancelamento de uso único.</p>
      <form action={updateRecoveryEmailChangeDelayAction} className="form-stack"><input type="hidden" name={CSRF_FORM_FIELD_NAME} value={csrf} /><label>Waiting period / Prazo de espera<select name="delayHours" defaultValue={String(data.recoveryEmailChange.delayHours)}><option value="24">24 hours / 24 horas</option><option value="48">48 hours / 48 horas</option><option value="72">72 hours / 72 horas</option></select></label><button type="submit">Save setting / Salvar preferência</button></form>
      <RecoveryEmailDelayErrorMessage error={params.error} />
      {data.recoveryEmailChange.pendingChange ? <div className="form-stack"><p>The new address {data.recoveryEmailChange.pendingChange.newEmail} is verified and held until {formatDateTime(data.recoveryEmailChange.pendingChange.holdUntil)}. / O novo endereço {data.recoveryEmailChange.pendingChange.newEmail} está verificado e aguardando até {formatDateTime(data.recoveryEmailChange.pendingChange.holdUntil)}.</p>{data.recoveryEmailChange.pendingChange.holdUntil <= new Date() ? <form action={finalizeRecoveryEmailChangeAction}><input type="hidden" name={CSRF_FORM_FIELD_NAME} value={csrf} /><button className="button-primary" type="submit">Finalize email change / Concluir troca de e-mail</button></form> : null}</div> : null}
    </section> : null}
    {data.state && !data.state.emailVerified ? <section className="surface"><h2>Confirme seu e-mail</h2><p>O endereço ainda não foi confirmado. Encerre esta sessão e entre novamente para receber um código de verificação.</p><form action="/api/logout" method="post"><input type="hidden" name={CSRF_FORM_FIELD_NAME} value={logoutCsrf} /><button type="submit">Sair e verificar e-mail</button></form></section> : null}
    <TotpControls csrf={csrf} active={data.state?.totpStatus === "ACTIVE"} pending={totpPending} />
    {userPasskeysEnabled ? <PasskeyManager csrfToken={csrf} requiresTotp={data.state?.totpStatus === "ACTIVE"} initialPasskeys={passkeys.map(({ createdAt, lastUsedAt, ...item }) => ({ ...item, createdAt: createdAt.toISOString(), lastUsedAt: lastUsedAt?.toISOString() ?? null }))} /> : null}
    {googleLinkedAt ? <section className="surface" aria-labelledby="google-identity-title"><h2 id="google-identity-title">Login com Google</h2><p className="form-success" role="status">Uma conta Google esta vinculada a esta conta Virki.</p></section> : googleLinkEnabled ? <section className="surface" aria-labelledby="google-identity-title"><h2 id="google-identity-title">Login com Google</h2><p>Vincule uma conta Google a esta conta Virki. A verificacao de MFA ou passkey continua obrigatoria para entrar. A vinculacao exige uma sessao recente confirmada por MFA ou passkey.</p><form action="/api/account/security/google/start" method="post"><input type="hidden" name={CSRF_FORM_FIELD_NAME} value={csrf} /><button className="button-secondary" type="submit">Vincular conta Google</button></form></section> : null}
      <section className="surface"><h2>Dispositivos lembrados ({data.devices.length})</h2><p className="muted">Revogar um dispositivo remove sua autorização para pular verificações de login.</p>{data.devices.length === 0 ? <p className="muted">Nenhum dispositivo lembrado.</p> : <div className="row-list">{data.devices.map((device) => <article className="list-row" key={device.id}><div className="row-main"><strong>{device.label || "Dispositivo sem nome"}</strong><span>Último uso {formatDateTime(device.lastSeenAt)}</span></div><form action={revokeTrustedDeviceAction}><input type="hidden" name={CSRF_FORM_FIELD_NAME} value={csrf} /><input type="hidden" name="deviceId" value={device.id} /><button type="submit">Revogar</button></form></article>)}</div>}</section>
    <section className="surface"><h2>Sessões ativas ({data.otherSessionCount + 1})</h2><p className="muted">A lista mostra esta sessão e até 49 outras. Exibimos apenas criação e expiração; dispositivo, navegador e último acesso não são registrados para estas sessões.</p><SessionRevocationControl csrf={csrf} otherSessionCount={data.otherSessionCount} role={data.session.user.role} /><div className="row-list">{data.sessions.map((item) => <article className="list-row" key={item.id}><div className="row-main"><strong>{item.id === data.session.id ? "Esta sessão" : "Outra sessão"}</strong><span>Criada {formatDateTime(item.createdAt)} · expira {formatDateTime(item.expiresAt)}</span></div>{item.id !== data.session.id && <form action={revokeAccountSessionAction}><input type="hidden" name={CSRF_FORM_FIELD_NAME} value={csrf} /><input type="hidden" name="sessionId" value={item.id} /><button className="button-danger" type="submit">Encerrar</button></form>}</article>)}</div></section>
    </main>
  </>;
}
