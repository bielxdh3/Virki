"use client";

import { useActionState, useEffect, useId, useRef, useState } from "react";
import { updateProjectConnectionAction, type ConnectionEditActionState } from "../actions";

const connectionSlugPattern = String.raw`^\s*[A-Za-z0-9](?:[A-Za-z0-9\-]{0,62}[A-Za-z0-9])?\s*$`;
const initialState: ConnectionEditActionState = { status: "idle" };

type ConnectionEditValues = {
  id: string;
  name: string;
  slug: string;
  origin: string;
  launchUrl: string | null;
  redirectUris: string[];
  allowGoogleSignup: boolean;
  configurationRevision: string;
};

export function ConnectionEditForm({ csrf, csrfFieldName, connection }: { csrf: string; csrfFieldName: string; connection: ConnectionEditValues }) {
  const [state, action, pending] = useActionState(updateProjectConnectionAction, initialState);
  const slugHelpId = useId();
  const googleSignupHelpId = useId();
  const reapplyButtonRef = useRef<HTMLButtonElement | null>(null);
  const saveButtonRef = useRef<HTMLButtonElement | null>(null);
  const [focusSaveAfterReapply, setFocusSaveAfterReapply] = useState(false);
  const [cleanLegacyName, setCleanLegacyName] = useState(false);
  const detailsRef = useRef<HTMLDetailsElement | null>(null);
  const [draft, setDraft] = useState(() => ({
    name: connection.name,
    slug: connection.slug,
    origin: connection.origin,
    launchUrl: connection.launchUrl ?? "",
    redirectUris: connection.redirectUris.join("\n"),
    allowGoogleSignup: connection.allowGoogleSignup,
    expectedRevision: connection.configurationRevision,
  }));

  const conflictRevision = state.status === "conflict" ? state.latest.configurationRevision : null;
  const canReapplyDraft = state.status === "conflict" && draft.expectedRevision !== state.latest.configurationRevision;
  const nameHasLegacyControlCharacter = /\p{Cc}/u.test(connection.name);
  const namePattern = nameHasLegacyControlCharacter && !cleanLegacyName && draft.name === connection.name ? undefined : "[^\\p{Cc}]*";

  useEffect(() => {
    // <details> can be toggled natively before React finishes hydration.
    // Expose an effect-time readiness marker so browser journeys only toggle
    // it after hydration, while retaining native progressive enhancement.
    if (detailsRef.current) detailsRef.current.dataset.hydrated = "true";
  }, []);

  useEffect(() => {
    if (state.status !== "idle") {
      if (detailsRef.current) detailsRef.current.open = true;
      if ("draft" in state) setDraft(state.draft);
    }
  }, [state]);

  useEffect(() => {
    if (conflictRevision) reapplyButtonRef.current?.focus();
  }, [conflictRevision]);

  useEffect(() => {
    if (focusSaveAfterReapply && !canReapplyDraft) {
      saveButtonRef.current?.focus();
      setFocusSaveAfterReapply(false);
    }
  }, [canReapplyDraft, focusSaveAfterReapply]);

  return <details ref={detailsRef}>
    <summary>Editar configuração</summary>
    <p className="muted">Alterar origem ou redirect URIs encerra fluxos OIDC pendentes. As concessões dos usuários permanecem.</p>
    <form action={action} className="form-stack">
      <input type="hidden" name={csrfFieldName} value={csrf} />
      <input type="hidden" name="connectionId" value={connection.id} />
      <input type="hidden" name="expectedRevision" value={draft.expectedRevision} />
      <label>Nome<input name="name" required maxLength={80} pattern={namePattern} title={namePattern ? "Não use caracteres de controle no nome." : undefined} value={draft.name} onChange={(event) => setDraft((current) => ({ ...current, name: event.target.value }))} /></label>
      {nameHasLegacyControlCharacter && <label><input type="checkbox" name="cleanLegacyName" value="true" checked={cleanLegacyName} onChange={(event) => {
        const shouldCleanLegacyName = event.currentTarget.checked;
        setCleanLegacyName(shouldCleanLegacyName);
        setDraft((current) => ({
          ...current,
          name: shouldCleanLegacyName
            ? current.name.replace(/\p{Cc}/gu, "")
            : current.name === connection.name.replace(/\p{Cc}/gu, "") ? connection.name : current.name,
        }));
      }} />Salvar o nome exibido e remover controles legados</label>}
      <label>Identificador (slug)<input name="slug" required pattern={connectionSlugPattern} aria-describedby={slugHelpId} value={draft.slug} onChange={(event) => setDraft((current) => ({ ...current, slug: event.target.value }))} /></label>
      <p id={slugHelpId} className="muted">Até 64 letras, números e hífens. Espaços externos são removidos e o valor é salvo em minúsculas.</p>
      <label>Origem HTTPS<input name="origin" type="url" required value={draft.origin} onChange={(event) => setDraft((current) => ({ ...current, origin: event.target.value }))} /></label>
      <label>URL de entrada (opcional)<input name="launchUrl" type="url" value={draft.launchUrl} onChange={(event) => setDraft((current) => ({ ...current, launchUrl: event.target.value }))} /></label>
      <label>Redirect URIs exatas<textarea name="redirectUris" required value={draft.redirectUris} onChange={(event) => setDraft((current) => ({ ...current, redirectUris: event.target.value }))} /></label>
      <label><input type="checkbox" name="allowGoogleSignup" value="true" checked={draft.allowGoogleSignup} aria-describedby={googleSignupHelpId} onChange={(event) => {
        const allowGoogleSignup = event.currentTarget.checked;
        setDraft((current) => ({ ...current, allowGoogleSignup }));
      }} /> <span><span lang="pt-BR">Permitir que usuários criem uma conta com Google para este projeto</span> / <span lang="en">Let users create a Virki account with Google for this project</span></span></label>
      <p id={googleSignupHelpId} className="muted"><span lang="pt-BR">Para criar uma conta nova, o e-mail do Google precisa estar verificado. Essa conta recebe acesso apenas a esta conexão. Um USER ativo que já tem o Google vinculado pode receber acesso a esta conexão mesmo quando a resposta do Google não inclui a verificação do e-mail. Contas existentes não são vinculadas só pelo e-mail; contas suspensas e acessos revogados não são reativados.</span> <span lang="en">Google email verification is required to create a new account. That account receives access only to this connection. An active USER already linked to Google can receive access to this connection even when the Google response does not include email verification. Existing accounts are never linked by email alone; suspended accounts and revoked access are not reactivated.</span></p>
      {state.status === "saved" && <p className="form-success" role="status">Configuração salva.</p>}
      {state.status === "invalid" && <p className="form-error" role="alert">Não foi possível salvar. Use uma origem HTTPS canônica, uma URL de entrada na mesma origem e de 1 a 10 redirect URIs HTTPS exatas, únicas e sem fragmentos; confira também o nome e o formato do slug. Os valores enviados foram mantidos.</p>}
      {state.status === "authorization" && <p className="form-error" role="alert">Não foi possível confirmar sua autorização para salvar. Atualize a página e autentique-se novamente. Os valores enviados foram mantidos.</p>}
      {state.status === "elevation-required" && <p className="form-error" role="alert">A elevação de segurança para gerenciar conexões expirou ou não está ativa. Solicite uma nova elevação antes de salvar. Os valores enviados foram mantidos.</p>}
      {state.status === "error" && <p className="form-error" role="alert">Ocorreu um erro ao salvar a configuração. Confira os dados e tente novamente. Se persistir, consulte outro ADMIN. Os valores enviados foram mantidos.</p>}
      {state.status === "conflict" && <>
        <p className="form-error" role="alert">Outro ADMIN alterou esta conexão. Os valores enviados foram mantidos. Compare os valores atuais abaixo; confirme se quer reaplicar seu rascunho antes de salvar.</p>
        <section className="conflict-summary" aria-label="Configuração salva atualmente">
          <h3>Valores salvos atualmente</h3>
          <dl>
            <div><dt>Nome</dt><dd>{state.latest.name}</dd></div>
            <div><dt>Slug</dt><dd>{state.latest.slug}</dd></div>
            <div><dt>Origem</dt><dd><code>{state.latest.origin}</code></dd></div>
            <div><dt>URL de entrada</dt><dd><code>{state.latest.launchUrl ?? "Não configurada"}</code></dd></div>
            <div><dt>Redirect URIs</dt><dd><ul>{state.latest.redirectUris.map((uri) => <li key={uri}><code>{uri}</code></li>)}</ul></dd></div>
            <div><dt><span lang="pt-BR">Cadastro Google</span> / <span lang="en">Google signup</span></dt><dd>{state.latest.allowGoogleSignup
              ? <><span lang="pt-BR">Ativado</span> / <span lang="en">Enabled</span></>
              : <><span lang="pt-BR">Desativado</span> / <span lang="en">Disabled</span></>}</dd></div>
          </dl>
          {canReapplyDraft && <button ref={reapplyButtonRef} type="button" onClick={() => { setDraft((current) => ({ ...current, expectedRevision: state.latest.configurationRevision })); setFocusSaveAfterReapply(true); }}>Reaplicar meu rascunho sobre esta versão</button>}
        </section>
      </>}
      <button ref={saveButtonRef} type="submit" disabled={pending || state.status === "conflict" && draft.expectedRevision !== state.latest.configurationRevision}>{pending ? "Salvando…" : "Salvar configuração"}</button>
    </form>
  </details>;
}
