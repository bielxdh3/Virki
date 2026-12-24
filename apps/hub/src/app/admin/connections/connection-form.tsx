"use client";

import { useEffect, useId, useState } from "react";
import { useSensitiveFormAction } from "../../../lib/use-sensitive-form-action";
import { createProjectConnectionAction, type ConnectionActionState } from "../actions";

const connectionSlugPattern = String.raw`^\s*[A-Za-z0-9](?:[A-Za-z0-9\-]{0,62}[A-Za-z0-9])?\s*$`;
const initialState: ConnectionActionState = { status: "idle" };

export function ConnectionForm({ csrf }: { csrf: string }) {
  const [state, action, pending] = useSensitiveFormAction(createProjectConnectionAction, initialState);
  const googleSignupHelpId = useId();
  const [copied, setCopied] = useState(false);
  useEffect(() => { setCopied(false); }, [state.secret]);
  return <form action={action} className="form-stack">
    <input type="hidden" name="csrfToken" value={csrf} />
    <label>Nome<input name="name" required maxLength={80} pattern={"[^\\p{Cc}]*"} title="Use até 80 caracteres sem caracteres de controle." /></label>
    <label>Identificador (slug)<input name="slug" required pattern={connectionSlugPattern} aria-describedby="connection-slug-help" /></label>
    <p id="connection-slug-help" className="muted">Até 64 letras, números e hífens. Espaços externos são removidos e o valor é salvo em minúsculas.</p>
    <label>Origem HTTPS<input name="origin" type="url" required placeholder="https://project.example.invalid" /></label>
    <label>URL de entrada (opcional)<input name="launchUrl" type="url" placeholder="https://project.example.invalid/login" /></label>
    <label>Redirect URIs exatas<textarea name="redirectUris" required placeholder="https://project.example.invalid/oidc/callback" /></label>
    <p className="muted">A URL de entrada precisa ficar na origem cadastrada. As Redirect URIs usam uma URI exata por linha; apenas HTTPS, sem curingas.</p>
    <label><input type="checkbox" name="allowGoogleSignup" value="true" aria-describedby={googleSignupHelpId} /> <span><span lang="pt-BR">Permitir que usuários criem uma conta com Google para este projeto</span> / <span lang="en">Let users create a Virki account with Google for this project</span></span></label>
    <p id={googleSignupHelpId} className="muted"><span lang="pt-BR">Desligado por padrão. Para criar uma conta nova, o e-mail do Google precisa estar verificado. Essa conta recebe acesso apenas a esta conexão. Um USER ativo que já tem o Google vinculado pode receber acesso a esta conexão mesmo quando a resposta do Google não inclui a verificação do e-mail. Contas existentes não são vinculadas só pelo e-mail; contas suspensas e acessos revogados não são reativados.</span> <span lang="en">Off by default. Google email verification is required to create a new account. That account receives access only to this connection. An active USER already linked to Google can receive access to this connection even when the Google response does not include email verification. Existing accounts are never linked by email alone; suspended accounts and revoked access are not reactivated.</span></p>
    {state.status === "error" && <p className="form-error" role="alert">A conexão não foi criada. Revise os campos e a elevação de segurança.</p>}
    {state.secret && <section className="surface form-success" aria-live="polite" data-sensitive-one-time-value="true"><h2>Credenciais exibidas uma vez</h2><p>Guarde-as no cofre de segredos do projeto agora. Esta tela não as recupera depois.</p><p><strong>Client ID</strong><br /><code>{state.clientId}</code></p><p><strong>Client secret</strong><br /><code>{state.secret}</code></p><button type="button" onClick={async () => { await navigator.clipboard.writeText(`${state.clientId}\n${state.secret}`); setCopied(true); }}>{copied ? "Copiado" : "Copiar credenciais"}</button></section>}
    <button className="button-primary" type="submit" disabled={pending}>{pending ? "Criando…" : "Registrar conexão"}</button>
  </form>;
}
