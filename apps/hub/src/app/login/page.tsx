import { createCsrfToken, CSRF_FORM_FIELD_NAME } from "@virki/auth/csrf";
import { headers } from "next/headers";
import { forbidden, redirect } from "next/navigation";
import { getCurrentSession } from "../../lib/auth";
import { isCloudflareAccessAllowed, validateHubCloudflareAccess } from "../../lib/cloudflare-access";
import { getPortalAdminLoginHref, getSurface, safeReturnTo, requestHost } from "../../lib/surface";
import { passkeysEnabledForRequest } from "@virki/auth/passkeys";
import { PasskeyLogin } from "./passkey-login";
import { PasswordField } from "../password-field";
import { readGoogleOidcCredentials } from "@virki/auth/google-oidc";

export const dynamic = "force-dynamic";

export default async function LoginPage({ searchParams }: { searchParams?: Promise<{ error?: string; idp_hint?: string; invited?: string; reauth?: string; recovered?: string; returnTo?: string; adminMfa?: string }> }) {
  const requestHeaders = await headers();
  const surface = getSurface(requestHeaders);
  if (surface === "unknown") forbidden();
  if (surface === "hub" && !isCloudflareAccessAllowed(await validateHubCloudflareAccess(requestHeaders, "admin-login-page"))) forbidden();
  const session = await getCurrentSession();
  const params = await searchParams;
  const reauth = params?.reauth === "1";
  if (session && ((surface === "hub" && session.user.role !== "ADMIN") || (surface === "portal" && session.user.role !== "USER"))) forbidden();
  const returnTo = safeReturnTo(params?.returnTo, surface, session?.user.role);
  const loginRole = surface === "hub" ? "ADMIN" : "USER";
  const adminLoginHref = getPortalAdminLoginHref(surface);
  if (session && !reauth) redirect(returnTo ?? (session.user.role === "ADMIN" ? "/admin/accounts" : "/"));
  const csrfToken = createCsrfToken({ scope: "login" });
  const googleLoginEnabled = (surface === "portal" || surface === "local") && readGoogleOidcCredentials() !== null;
  const googleLoginHref = `/api/login/google/start?returnTo=${encodeURIComponent(returnTo ?? "/")}${reauth ? "&reauth=1" : ""}`;
  if ((surface === "portal" || surface === "local") && (!session || reauth) && params?.idp_hint === "google" && !params?.error) redirect(googleLoginHref);

  return (
    <main className="auth-page">
      <section className="auth-panel" aria-labelledby="login-title">
        <p className="eyebrow">Virki</p>
        <h1 id="login-title">{reauth ? "Confirmar identidade" : "Entrar"}</h1>
        {reauth ? <p>Entre novamente para continuar com a confirmação de segurança solicitada pelo projeto.</p> : null}
        {params?.recovered ? <p className="form-success" role="status">A senha foi atualizada. Entre com sua nova senha.</p> : null}
        {params?.invited ? <p className="form-success" role="status">Conta ativada. Entre com sua senha para continuar.</p> : null}
        {surface === "hub" && params?.adminMfa === "ready" ? <p className="form-success" role="status">A verificação do e-mail e o fator ADMIN estão configurados. Entre com TOTP ou chave de acesso para acessar o Hub.</p> : null}
        <form className="form-stack" action="/api/login" method="post">
          <input type="hidden" name={CSRF_FORM_FIELD_NAME} value={csrfToken} />
          <input type="hidden" name="returnTo" value={returnTo ?? ""} />
          {reauth ? <input type="hidden" name="reauth" value="1" /> : null}
          <label>E-mail<input type="email" name="email" autoComplete="username" maxLength={320} required /></label>
          <div className="password-control">
            <label htmlFor="login-password">Senha</label>
            <PasswordField id="login-password" name="password" autoComplete="current-password" maxLength={256} required />
          </div>
          {params?.error && params.error !== "google-login" && params.error !== "google-unavailable" ? <p className="form-error" role="alert">E-mail ou senha inválidos.</p> : null}
          {params?.error === "google-login" ? <p className="form-error" role="alert"><span lang="pt-BR">Não foi possível entrar com Google. Se já tem uma conta Virki, entre com ela e vincule o Google em Segurança. Novas contas só são aceitas em projetos com cadastro Google ativado.</span> <span lang="en">Google sign-in could not be completed. If you already have a Virki account, sign in and link Google under Security. New accounts are accepted only by projects with Google signup enabled.</span></p> : null}
          {params?.error === "google-unavailable" ? <p className="form-error" role="alert">O login com Google está indisponível. Você ainda pode entrar com e-mail e senha, seguindo as verificações de segurança da sua conta.</p> : null}
          <button className="button-primary" type="submit">Entrar</button>
        </form>
        {googleLoginEnabled ? <p><a className="button-secondary" href={googleLoginHref}>Continuar com Google</a></p> : null}
        {passkeysEnabledForRequest(surface, requestHost(requestHeaders), process.env, loginRole) ? <PasskeyLogin role={loginRole} returnTo={returnTo ?? "/"} /> : null}
        <a className="subtle-link" href="/recover">Recuperar conta</a>
        {adminLoginHref ? <a className="subtle-link" href={adminLoginHref}>Sou administrador</a> : null}
      </section>
    </main>
  );
}
