import React from "react";

export function AccountSecurityFeedback({ status, error }: { status?: string; error?: string }) {
  if (error === "google-link") {
    return <p className="form-error" role="alert">Não foi possível vincular essa conta Google. Confirme sua sessão com MFA ou passkey recente e tente novamente.</p>;
  }
  if (status === "google-linked") {
    return <p className="form-success" role="status">Conta Google vinculada. O segundo fator Virki continua obrigatório no login.</p>;
  }

  return <>
    {status === "sessions" ? <p className="form-success" role="status">Outras sessões encerradas. Esta sessão continua ativa.</p> : status === "no-sessions" ? <p className="form-success" role="status">Nenhuma outra sessão ativa foi encontrada. Esta sessão continua ativa.</p> : status ? <p className="form-success" role="status">Alteração concluída.</p> : null}
    {error && error !== "email-delay" && <p className="form-error" role="alert">{error === "sessions" ? "Não foi possível encerrar as outras sessões. Confira a senha e tente novamente." : "A ação não foi concluída. Confira o código e tente novamente."}</p>}
  </>;
}
