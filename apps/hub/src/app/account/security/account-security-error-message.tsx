export function AccountSecurityErrorMessage({ error }: { error?: string }) {
  if (error !== "email-change") return null;
  return <p className="form-error" role="alert">Não foi possível concluir a troca de e-mail. Confira o estado da solicitação e tente novamente.</p>;
}

export function RecoveryEmailDelayErrorMessage({ error }: { error?: string }) {
  if (error !== "email-delay") return null;
  return <p className="form-error" role="alert">{"N\u00e3o foi poss\u00edvel salvar o prazo de espera. Tente novamente."}</p>;
}
