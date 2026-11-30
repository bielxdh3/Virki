"use client";

import { useActionState, useEffect, useState } from "react";
import { switchRecoveryAction, type RecoverySwitchActionState } from "./actions";

const initialState: RecoverySwitchActionState = { status: "idle" };

export function RecoverySwitchForm({ csrf, csrfFieldName, requestId, purpose, hasExistingRecovery }: {
  csrf: string;
  csrfFieldName: string;
  requestId: string;
  purpose: "INVITATION" | "RECOVERY";
  hasExistingRecovery: boolean;
}) {
  const [hydrated, setHydrated] = useState(false);
  useEffect(() => { setHydrated(true); }, []);
  const [state, action, pending] = useActionState(async (previous: RecoverySwitchActionState, formData: FormData): Promise<RecoverySwitchActionState> => {
    // A delayed modern start may still set its bearer cookies after this
    // explicit legacy adoption. Hold the same per-origin browser lock across
    // the entire Server Action response, including its Set-Cookie processing.
    if (!navigator.locks?.request) return { status: "error" };
    try {
      return await navigator.locks.request("virki-recovery-start-v1", async () => {
        const result = await switchRecoveryAction(previous, formData);
        if (result.status === "complete" && result.requestId) {
          // The Server Action can refresh the RSC tree and unmount this form
          // before a state-driven effect runs. Navigate from the still-running
          // action callback, after its response has installed Set-Cookie and
          // while the shared recovery lock still serializes browser writers.
          window.location.replace(`/recover?requestId=${encodeURIComponent(result.requestId)}`);
        }
        return result;
      });
    } catch {
      // If the lock cannot be acquired, leave the existing bearer untouched.
      return { status: "error" };
    }
  }, initialState);

  const status = hasExistingRecovery
    ? purpose === "INVITATION"
      ? "Outro link está aberto nesta sessão. Continuar com este convite vai encerrar o progresso atual de recuperação neste navegador."
      : "Outro link está aberto nesta sessão. Continuar com este link vai encerrar o progresso atual de recuperação neste navegador."
    : purpose === "INVITATION"
      ? "Confirme a abertura deste convite para ativar sua conta. Nenhuma solicitação anterior foi substituída ao visualizar o link."
      : "Confirme a abertura deste link para continuar a recuperação. Nenhuma recuperação foi substituída ao visualizar o link.";
  const error = purpose === "INVITATION"
    ? "Não foi possível usar este convite. Abra o convite mais recente enviado por e-mail ou solicite um novo."
    : "Não foi possível usar este link. Abra o link mais recente enviado por e-mail ou solicite novas instruções.";

  return <form className="form-stack" action={action}>
    <input type="hidden" name={csrfFieldName} value={csrf} />
    <input type="hidden" name="requestId" value={requestId} />
    <p role="status">{status}</p>
    {state.status === "error" ? <p className="form-error" role="alert">{error}</p> : null}
    <button className="button-primary" type="submit" disabled={!hydrated || pending}>{pending ? "Trocando link…" : purpose === "INVITATION" ? "Continuar ativação" : "Continuar recuperação"}</button>
  </form>;
}
