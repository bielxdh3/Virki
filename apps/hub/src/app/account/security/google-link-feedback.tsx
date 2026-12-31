import React from "react";
import { CSRF_FORM_FIELD_NAME } from "@virki/auth/csrf";

export function AccountSecurityFeedback({ status, error }: { status?: string; error?: string }) {
  if (error === "google-link") {
    return <p className="form-error" role="alert">Não foi possível vincular essa conta Google. Confirme sua sessão com MFA ou passkey recente e tente novamente.</p>;
  }
  if (error === "google-unlink") {
    return <p className="form-error" role="alert">Não foi possível desvincular a conta Google. Confirme MFA ou passkey recente e mantenha uma senha ou passkey configurada antes de tentar novamente.</p>;
  }
  if (status === "google-linked") {
    return <p className="form-success" role="status">Conta Google vinculada.</p>;
  }
  if (status === "google-unlinked") {
    return <p className="form-success" role="status">Conta Google desvinculada. Outras sessões iniciadas com Google foram encerradas; esta sessão continua ativa.</p>;
  }

  return <>
    {status === "sessions" ? <p className="form-success" role="status">Outras sessões encerradas. Esta sessão continua ativa.</p> : status === "no-sessions" ? <p className="form-success" role="status">Nenhuma outra sessão ativa foi encontrada. Esta sessão continua ativa.</p> : status === "email-delay" ? <p className="sr-only" role="status">Preferência salva.</p> : null}
    {error && error !== "email-delay" && <p className="form-error" role="alert">{error === "sessions" ? "Não foi possível encerrar as outras sessões. Confira a senha e tente novamente." : "A ação não foi concluída. Confira o código e tente novamente."}</p>}
  </>;
}

export function GoogleIdentityUnlinkControl({ csrf }: { csrf: string }) {
  return <form action="/api/account/security/google/unlink" method="post" className="form-stack">
    <input type="hidden" name={CSRF_FORM_FIELD_NAME} value={csrf} />
    <label className="form-checkbox"><input type="checkbox" name="confirmed" value="yes" required /> Confirmo que quero desvincular esta conta Google e encerrar as outras sessões iniciadas com Google.</label>
    <button className="button-danger" type="submit">Desvincular conta Google</button>
  </form>;
}
