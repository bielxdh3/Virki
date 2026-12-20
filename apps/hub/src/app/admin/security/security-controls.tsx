"use client";

import { startAuthentication } from "@simplewebauthn/browser";
import { useEffect, useState, type FormEvent } from "react";
import { useRouter } from "next/navigation";
import { formatDateTime } from "@virki/auth/date-time";
import { SUPER_ELEVATION_SCOPE, type ElevationScope } from "@virki/auth/elevation-scopes";
import { executeAdminSecurityTaskAction, revokeElevationAction } from "./actions";
import type { AdminSecurityTaskState } from "./actions";
import { PasskeyManager } from "../../account/security/passkey-manager";
import { SuperElevationPasskey } from "./super-elevation-passkey";
import { AdminSecurityProofSelection, AdminSecurityTaskFields, isAdminTaskAvailable, isPair, scopeLabels } from "./security-fields";
import type { AdminTask, ProofMethod, RecoveryRequest } from "./security-fields";
import { hasCompletedAdminProof, hasPendingAdminEmailProof, recordCompletedAdminRecoveryRequest, retainAdminSecurityContinuation, shouldStartAdminSecurityPasskeyCeremony, visibleAdminRecoveryRequests } from "./security-continuation";
import { recoveryNeedsAdministrativeReview } from "./recovery-review-details";

type ActiveElevation = { id: string; scope: string; manualUntilRevoked: boolean; expiresAt: Date | string };
type PasskeyRow = { id: string; name: string; createdAt: string; lastUsedAt: string | null; backupEligible: boolean; backupState: boolean };

const taskChoices: Array<{ id: AdminTask; title: (recoveryCount: number, credentialReady: boolean) => string; hint: string }> = [
  { id: "access", title: () => "Liberar acesso", hint: "Para mudanças importantes, por tempo limitado" },
  { id: "recovery", title: (count) => `Aprovar recuperação (${count})`, hint: "Alguém perdeu o acesso" },
  { id: "credential", title: (_count, ready) => ready ? "Trocar senha de administrador" : "Configurar senha de administrador", hint: "Ou se esqueceu a atual" },
  { id: "passkeys", title: () => "Chaves de acesso", hint: "Digital, rosto ou chave física" },
  { id: "sessions", title: () => "Sair dos outros aparelhos", hint: "Fecha as outras sessões" },
  { id: "super-elevation", title: () => "Acesso completo com passkey", hint: "Até uma hora, com senha administrativa e passkey deste Hub" }
];

export function AdminSecurityWorkspace({
  csrf,
  credentialReady,
  totpActive,
  emailVerified,
  adminPasskeysEnabled,
  hasAdminPasskey,
  nativePerimeter,
  passkeys,
  active,
  recoveryRequests,
  activeSessions
}: {
  csrf: string;
  credentialReady: boolean;
  totpActive: boolean;
  emailVerified: boolean;
  adminPasskeysEnabled: boolean;
  hasAdminPasskey: boolean;
  nativePerimeter: boolean;
  passkeys: PasskeyRow[];
  active: ActiveElevation[];
  recoveryRequests: RecoveryRequest[];
  activeSessions: number;
}) {
  const router = useRouter();
  const [hydrated, setHydrated] = useState(false);
  useEffect(() => { setHydrated(true); }, []);
  const [task, setTask] = useState<AdminTask>("access");
  const [selectedMethods, setSelectedMethods] = useState<ProofMethod[]>([]);
  const [result, setResult] = useState<AdminSecurityTaskState>({ status: "idle" });
  const [selectedRecoveryRequestId, setSelectedRecoveryRequestId] = useState("");
  const [completedRecoveryRequestIds, setCompletedRecoveryRequestIds] = useState<string[]>([]);
  const [continuationValues, setContinuationValues] = useState<Record<string, string>>({});
  const [pending, setPending] = useState(false);
  const [passkeysUnlocked, setPasskeysUnlocked] = useState(false);
  const accessReleased = active.length > 0;
  const visibleRecoveryRequests = visibleAdminRecoveryRequests(recoveryRequests, completedRecoveryRequestIds);
  const visibleTaskChoices = taskChoices.filter((choice) => isAdminTaskAvailable(choice.id, credentialReady, hasAdminPasskey, adminPasskeysEnabled));
  const availableMethods: ProofMethod[] = emailVerified ? [
    "ADMIN_PASSWORD",
    ...(totpActive ? ["TOTP" as const] : []),
    ...(adminPasskeysEnabled && hasAdminPasskey ? ["PASSKEY" as const] : []),
    "EMAIL"
  ] : [];

  function toggleMethod(method: ProofMethod) {
    if (!hydrated || pending || result.requestKey || result.alreadyElevated) return;
    setResult({ status: "idle" });
    setSelectedMethods((current) => current.includes(method)
      ? current.filter((item) => item !== method)
      : current.length < 2 ? [...current, method] : current);
  }

  async function postPasskey(action: "admin-security-options" | "admin-security-verify", body: Record<string, unknown>) {
    const response = await fetch("/api/passkeys", {
      method: "POST", headers: { "content-type": "application/json" }, cache: "no-store", credentials: "same-origin",
      body: JSON.stringify({ ...body, action, csrfToken: csrf })
    });
    const data = await response.json() as { error?: string; options?: Parameters<typeof startAuthentication>[0]["optionsJSON"]; status?: "active" | "email-sent" | "setup-ready"; requestKey?: string };
    if (!response.ok) throw new Error(data.error || "Passkey confirmation failed.");
    return data;
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!isPair(selectedMethods)) {
      setResult({ status: "error" });
      return;
    }
    setPending(true);
    setResult({ status: "idle" });
    const form = event.currentTarget;
    const formData = new FormData(form);
    const continuation = result.requestKey;
    const submittedTaskFields = {
      scope: String(formData.get("scope") ?? ""),
      duration: String(formData.get("duration") ?? ""),
      manualConfirmed: formData.get("manualConfirmed") === "true" ? "true" : "false",
      requestId: String(formData.get("requestId") ?? "")
    };

    function clearCompletedTaskForm() {
      form.reset();
      setSelectedMethods([]);
      setSelectedRecoveryRequestId("");
      setContinuationValues({});
    }

    formData.set("task", task);
    if (result.alreadyElevated) formData.set("alreadyElevated", "true");
    formData.delete("proofMethod");
    for (const method of selectedMethods) formData.append("proofMethod", method);
    try {
      if (shouldStartAdminSecurityPasskeyCeremony(selectedMethods, result)) {
        let scope = "ACCOUNT_STATE_CHANGE";
        if (task === "access") scope = String(formData.get("scope") || "ACCOUNT_STATE_CHANGE");
        else if (task === "credential") scope = credentialReady ? "ADMIN_CREDENTIAL_CHANGE" : "ADMIN_CREDENTIAL_SETUP";
        else if (task === "passkeys") scope = "ADMIN_CREDENTIAL_CHANGE";
        const duration = String(formData.get("duration") || (task === "access" ? "60" : "15"));
        const factorPayload = {
          proofMethods: selectedMethods,
          administrativePassword: String(formData.get("administrativePassword") || ""),
          totpCode: String(formData.get("totpCode") || ""), scope, duration,
          manualConfirmed: formData.get("manualConfirmed") === "true"
        };
        const ceremony = await postPasskey("admin-security-options", factorPayload);
        if (!ceremony.options) throw new Error("Passkey options unavailable.");
        const assertion = await startAuthentication({ optionsJSON: ceremony.options });
        const finished = await postPasskey("admin-security-verify", { ...factorPayload, response: assertion });
        if (finished.status === "email-sent" || finished.status === "setup-ready") {
          if (!finished.requestKey) throw new Error("Passkey continuation is missing.");
          setResult({ status: finished.status, requestKey: finished.requestKey });
          setContinuationValues(submittedTaskFields);
          return;
        }
        if (task === "passkeys") {
          setPasskeysUnlocked(true);
          setResult({ status: "complete" });
          setContinuationValues({});
          return;
        }
        formData.set("alreadyElevated", "true");
        const completed = await executeAdminSecurityTaskAction({ status: "idle" }, formData);
        const next = retainAdminSecurityContinuation(completed, continuation);
        setResult(next);
        setContinuationValues(next.requestKey || next.alreadyElevated ? submittedTaskFields : {});
        if (completed.status === "complete") {
          const completedRecoveryRequestId = completed.completedRecoveryRequestId;
          if (completedRecoveryRequestId) setCompletedRecoveryRequestIds(current => recordCompletedAdminRecoveryRequest(current, completed, completedRecoveryRequestId));
          clearCompletedTaskForm();
          router.refresh();
        }
        return;
      }

      if (continuation) formData.set("requestKey", continuation);
      const completed = await executeAdminSecurityTaskAction(result, formData);
      const next = retainAdminSecurityContinuation(completed, continuation);
      setResult(next);
      setContinuationValues(next.requestKey || next.alreadyElevated ? submittedTaskFields : {});
      if (completed.status === "complete") {
        const completedRecoveryRequestId = completed.completedRecoveryRequestId;
        if (completedRecoveryRequestId) setCompletedRecoveryRequestIds(current => recordCompletedAdminRecoveryRequest(current, completed, completedRecoveryRequestId));
        if (task === "passkeys") setPasskeysUnlocked(true);
        else clearCompletedTaskForm();
        router.refresh();
      }
    } catch {
      setResult({ status: "error", ...(continuation ? { requestKey: continuation } : {}) });
      setContinuationValues(continuation ? submittedTaskFields : {});
    } finally {
      setPending(false);
    }
  }

  const credentialSetup = task === "credential" && !credentialReady;
  const hasEmailCode = hasPendingAdminEmailProof(result, selectedMethods);
  const proofComplete = hasCompletedAdminProof(result, selectedMethods);
  const primaryLabel = pending ? "Aguarde…" : hasEmailCode ? "Confirmar código e continuar" : "Confirmar ação";
  const selectedTask = visibleTaskChoices.find((choice) => choice.id === task) ?? visibleTaskChoices[0]!;

  return <section className="admin-security-workspace" aria-busy={!hydrated} aria-label="Tarefas de segurança do administrador">
    <aside className="admin-security-task-list">
      <div className="admin-security-task-buttons" role="group" aria-label="Escolha uma tarefa">
        {visibleTaskChoices.map((choice) => <button
          key={choice.id}
          type="button"
          className={`admin-security-task-button${choice.id === task ? " is-selected" : ""}`}
          aria-pressed={choice.id === task}
          disabled={!hydrated || pending}
          onClick={() => { setTask(choice.id); setSelectedRecoveryRequestId(""); setSelectedMethods([]); setResult({ status: "idle" }); setContinuationValues({}); setPasskeysUnlocked(false); }}
        ><strong>{choice.title(visibleRecoveryRequests.filter(recoveryNeedsAdministrativeReview).length, credentialReady)}</strong><span>{choice.hint}</span></button>)}
      </div>
      <p className="admin-security-status" aria-live="polite">
        <span>Senha: <strong>{credentialReady ? "configurada" : "pendente"}</strong></span>
        <span>Acesso: <strong>{accessReleased ? "liberado" : "bloqueado"}</strong></span>
        <span>Dispositivos ativos: <strong>{activeSessions}</strong></span>
      </p>
    </aside>

    <div className="admin-security-task-panel">
      <div className="admin-security-task-panel-heading"><p className="eyebrow">Tarefa selecionada</p><h2>{selectedTask.title(visibleRecoveryRequests.filter(recoveryNeedsAdministrativeReview).length, credentialReady)}</h2><p>{selectedTask.hint}.</p></div>
      {task === "super-elevation" ? <SuperElevationPasskey csrf={csrf} /> : <form className="form-stack" onSubmit={handleSubmit}>
        <input type="hidden" name="csrfToken" value={csrf} />
        <input type="hidden" name="task" value={task} />
        <AdminSecurityTaskFields task={task} credentialReady={credentialReady} recoveryCount={visibleRecoveryRequests.length} recoveryRequests={visibleRecoveryRequests} continuationLocked={pending || Boolean(result.requestKey) || (Boolean(result.alreadyElevated) && task === "access")} selectedRecoveryRequestId={selectedRecoveryRequestId} onRecoveryRequestChange={setSelectedRecoveryRequestId} />
        {(result.requestKey || result.alreadyElevated) && task === "access" && <>
          <input type="hidden" name="scope" value={continuationValues.scope || "ACCOUNT_STATE_CHANGE"} />
          <input type="hidden" name="duration" value={continuationValues.duration || "60"} />
          <input type="hidden" name="manualConfirmed" value={continuationValues.manualConfirmed || "false"} />
        </>}
        {result.requestKey && task === "recovery" && <input type="hidden" name="requestId" value={continuationValues.requestId || ""} />}
        {!emailVerified && <p className="form-error" role="alert">Confirme o e-mail da conta antes de liberar ações de segurança do administrador.</p>}
        {!passkeysUnlocked && <AdminSecurityProofSelection
          selectedMethods={selectedMethods}
          availableMethods={availableMethods}
          emailPending={hasEmailCode}
          proofComplete={proofComplete}
          setupMode={credentialSetup}
          proofLocked={!hydrated || pending || Boolean(result.requestKey) || Boolean(result.alreadyElevated)}
          onToggle={toggleMethod}
        />}
        {task === "passkeys" && passkeysUnlocked && <PasskeyManager
          csrfToken={csrf} initialPasskeys={passkeys} requiresTotp={false} role="ADMIN"
          nativePerimeter={nativePerimeter} adminElevationOnly
        />}
        {result.requestKey && <input type="hidden" name="requestKey" value={result.requestKey} />}
        {!passkeysUnlocked && <button className="button-primary admin-security-submit" type="submit" disabled={pending || !isPair(selectedMethods) || (task === "recovery" && visibleRecoveryRequests.filter(recoveryNeedsAdministrativeReview).length === 0)}>{primaryLabel}</button>}
        {result.status === "error" && <p className="form-error" role="alert">{result.alreadyElevated ? "A prova já foi confirmada. Revise os dados e tente novamente." : "Não foi possível concluir. Confira os dados e escolha dois meios válidos."}</p>}
        {result.status === "password-reuse" && <p className="form-error" role="alert">Use uma senha administrativa diferente da senha da conta.</p>}
        {result.status === "password-mismatch" && <p className="form-error" role="alert">As duas senhas precisam ser iguais.</p>}
        {result.status === "email-sent" && <p className="form-success" role="status">Um código de confirmação foi enviado ao e-mail verificado.</p>}
        {result.status === "setup-ready" && <p className="form-success" role="status">Os dois meios foram confirmados. Defina sua senha administrativa.</p>}
      </form>}
      {task === "access" && active.length > 0 && <section className="admin-security-active"><h3>Acessos liberados nesta sessão</h3>{active.map((item) => <article className="list-row" key={item.id}><div className="row-main"><strong>{item.scope === SUPER_ELEVATION_SCOPE ? "Acesso administrativo completo" : scopeLabels[item.scope as ElevationScope] ?? "Acesso de segurança"}</strong><span>{item.manualUntilRevoked ? "Até encerrar" : `Expira ${formatDateTime(item.expiresAt)}`}</span></div><form action={revokeElevationAction}><input type="hidden" name="csrfToken" value={csrf} /><input type="hidden" name="requestId" value={item.id} /><button className="button-secondary" type="submit">Encerrar</button></form></article>)}</section>}
    </div>
  </section>;
}
