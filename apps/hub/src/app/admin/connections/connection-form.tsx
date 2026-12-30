"use client";

import { useEffect, useState } from "react";
import { useSensitiveFormAction } from "../../../lib/use-sensitive-form-action";
import { createProjectConnectionAction, type ConnectionActionState } from "../actions";

const connectionSlugPattern = String.raw`^\s*[A-Za-z0-9](?:[A-Za-z0-9\-]{0,62}[A-Za-z0-9])?\s*$`;
const initialState: ConnectionActionState = { status: "idle" };

export function ConnectionForm({ csrf }: { csrf: string }) {
  const [state, action, pending] = useSensitiveFormAction(createProjectConnectionAction, initialState);
  const [copied, setCopied] = useState(false);
  useEffect(() => { setCopied(false); }, [state.secret]);
  return <form action={action} className="form-stack">
    <input type="hidden" name="csrfToken" value={csrf} />
    <label>Nome<input name="name" required maxLength={80} pattern={"[^\\p{Cc}]*"} title="Use até 80 caracteres sem caracteres de controle." /></label>
    <label>Identificador<input name="slug" required pattern={connectionSlugPattern} /></label>
    <label>Origem HTTPS<input name="origin" type="url" required /></label>
    <label>URL de entrada (opcional)<input name="launchUrl" type="url" /></label>
    <label>URIs de redirecionamento<textarea name="redirectUris" required /></label>
    <label className="form-checkbox"><input type="checkbox" name="allowGoogleSignup" value="true" /> <span><span lang="pt-BR">Permitir que usuários criem uma conta com Google para este projeto</span> / <span lang="en">Let users create a Virki account with Google for this project</span></span></label>
    {state.status === "error" && <p className="form-error" role="alert">A conexão não foi criada. Revise os campos e a elevação de segurança.</p>}
    {state.secret && <section className="surface form-success" aria-live="polite" data-sensitive-one-time-value="true"><h2>Credenciais exibidas uma vez</h2><p>Guarde-as no cofre de segredos do projeto agora. Esta tela não as recupera depois.</p><p><strong>Client ID</strong><br /><code>{state.clientId}</code></p><p><strong>Client secret</strong><br /><code>{state.secret}</code></p><button type="button" onClick={async () => { await navigator.clipboard.writeText(`${state.clientId}\n${state.secret}`); setCopied(true); }}>{copied ? "Copiado" : "Copiar credenciais"}</button></section>}
    <button className="button-primary" type="submit" disabled={pending}>{pending ? "Criando…" : "Registrar conexão"}</button>
  </form>;
}
