"use client";

import { useEffect, useState } from "react";
import { RECOVERY_RESTART_METHOD_SUFFIX, recoveryMethodFromChoices, recoveryPolicyFromMethod } from "./recovery-method-selection";
import type { RecoveryMethodChoice, RecoveryRequestMethod } from "./recovery-method-selection";
export type { RecoveryRequestMethod } from "./recovery-method-selection";

type RecoveryChoiceOption = { value: RecoveryMethodChoice; label: string };

const methodOptions: readonly RecoveryChoiceOption[] = [
  { value: "EMAIL", label: "Código no e-mail" },
  { value: "TOTP", label: "Aplicativo autenticador" },
  { value: "PASSKEY", label: "Chave de acesso" },
  { value: "RECOVERY_CODE", label: "Código de reserva" },
  { value: "ADMIN_REVIEW", label: "Aprovação de outro administrador" }
];

export function truncateRecoveryComment(value: string): string {
  return [...value].slice(0, 300).join("");
}

export function RecoveryRequestForm({ action, resumeAction, csrf, csrfFieldName, availableMethods, hasOtherActiveAdmin, initialMethod, hasExistingBrowserRecovery = false }: {
  action: (formData: FormData) => void | Promise<void>;
  resumeAction: (formData: FormData) => Promise<{ requestId: string | null }>;
  csrf: string;
  csrfFieldName: string;
  availableMethods: readonly RecoveryRequestMethod[];
  hasOtherActiveAdmin: boolean;
  initialMethod?: RecoveryRequestMethod;
  hasExistingBrowserRecovery?: boolean;
}) {
  const selectableOptions = methodOptions.filter(({ value }) => {
    if (value === "ADMIN_REVIEW" && !hasOtherActiveAdmin) return false;
    return availableMethods.some((method) => {
      const policy = recoveryPolicyFromMethod(method);
      return policy && (value === "ADMIN_REVIEW" ? policy.adminReview : policy.proofs.includes(value));
    });
  });
  const initialPolicy = initialMethod ? recoveryPolicyFromMethod(initialMethod) : null;
  const [selectedChoices, setSelectedChoices] = useState<RecoveryMethodChoice[]>(() => initialPolicy
    ? [...initialPolicy.proofs, ...(initialPolicy.adminReview ? ["ADMIN_REVIEW" as const] : [])]
        .filter((choice) => selectableOptions.some((option) => option.value === choice))
    : []);
  const [comment, setComment] = useState("");
  const [browserLockUnavailable, setBrowserLockUnavailable] = useState(false);
  const [hydrated, setHydrated] = useState(false);
  useEffect(() => { setHydrated(true); }, []);
  const selectedMethod = recoveryMethodFromChoices(selectedChoices);
  const method = selectedMethod && availableMethods.includes(selectedMethod) ? selectedMethod : "";
  const isAssisted = selectedChoices.includes("ADMIN_REVIEW");
  const canSubmit = method !== "";

  function toggleChoice(choice: RecoveryMethodChoice): void {
    setSelectedChoices((current) => {
      if (current.includes(choice)) return current.filter((selected) => selected !== choice);
      if (current.length >= 2) return current;
      return [...current, choice];
    });
  }

  async function resumeWithBrowserLock(formData: FormData): Promise<void> {
    if (!navigator.locks?.request) {
      setBrowserLockUnavailable(true);
      return;
    }
    const result = await navigator.locks.request("virki-recovery-start-v1", () => resumeAction(formData));
    // A full same-origin document request keeps Hub vs Portal identity and
    // Access provenance intact, unlike an internal action-RSC navigation.
    window.location.replace(result.requestId
      ? "/recover?requestId=" + encodeURIComponent(result.requestId)
      : "/recover?restart=1");
  }

  async function resumeFromButton(): Promise<void> {
    const formData = new FormData();
    formData.set(csrfFieldName, csrf);
    await resumeWithBrowserLock(formData);
  }

  async function submitWithBrowserLock(formData: FormData): Promise<void> {
    // The first two tabs may submit before EITHER has a recovery cookie.
    // Serializing only after server-side cookie inspection is too late: two
    // responses can arrive out of order and the second can erase a newly
    // proven first recovery. The lock must cover the fetch+Set-Cookie itself.
    // Web Locks are per-origin; Hub and Portal remain separately isolated.
    // An insecure/unsupported browser must not silently fall back to an
    // unsafe concurrent submission.
    if (!navigator.locks?.request) {
      setBrowserLockUnavailable(true);
      return;
    }
    // The submitted FormData, not asynchronously hydrated React state, is the
    // server action's only reliable source. The hidden pair identifier is
    // checked against a fixed two-method server whitelist.
    const confirmed = hasExistingBrowserRecovery && formData.get("confirmRecoveryRestart") === "yes";
    if (hasExistingBrowserRecovery && !confirmed) {
      // A missing URL or damaged intent must not strand a previously proven
      // browser. Neither this lookup nor its navigation alters capabilities.
      await resumeWithBrowserLock(formData);
      return;
    }
    const selected = formData.get("method");
    if (confirmed && typeof selected === "string" && recoveryPolicyFromMethod(selected)) {
      // Use the existing host/CSRF-validated Server Action rather than a
      // second RPC with different Access provenance.
      formData.set("method", selected + RECOVERY_RESTART_METHOD_SUFFIX);
    }
    await navigator.locks.request("virki-recovery-start-v1", async () => {
      await action(formData);
    });
  }

  return <form action={submitWithBrowserLock} className="form-stack">
    <input type="hidden" name={csrfFieldName} value={csrf} />
    <input type="hidden" name="method" value={method} />
    <label>E-mail da conta<input type="email" name="email" autoComplete="email" maxLength={320} required /></label>
    <p className="muted">A lista não informa quais métodos estão cadastrados na conta.</p>
    <div className="recovery-method-list" role="group" aria-labelledby="recovery-method-prompt">
      <p id="recovery-method-prompt">Marque 2</p>
      {selectableOptions.map(({ value, label }) => {
        const selected = selectedChoices.includes(value);
        return <label className="recovery-method-choice" key={value}>
          <input type="checkbox" value={value} checked={selected} disabled={!hydrated || (selectedChoices.length === 2 && !selected)} onChange={() => toggleChoice(value)} />
          <span>{label}</span>
        </label>;
      })}
    </div>
    {isAssisted ? <label>Comentário para análise (opcional, até 300 caracteres)
      <textarea name="comment" maxLength={600} value={comment} onChange={(event) => setComment(truncateRecoveryComment(event.target.value))} rows={3} />
      <small aria-live="polite">{[...comment].length}/300</small>
    </label> : null}
    {hasExistingBrowserRecovery ? <label>
      <input type="checkbox" name="confirmRecoveryRestart" value="yes" disabled={!hydrated} />
      Confirmo que quero substituir a recuperação anterior neste navegador e posso perder o progresso que ainda não foi concluído em outra aba.
    </label> : null}
    {hasExistingBrowserRecovery ? <button type="button" className="button-secondary"
      disabled={!hydrated} onClick={resumeFromButton}>Retomar recuperação anterior</button> : null}
    <button className="button-primary" type="submit" disabled={!canSubmit || !hydrated}>Solicitar recuperação</button>
    {browserLockUnavailable ? <p role="alert" className="form-error">
      Não foi possível iniciar a recuperação neste navegador. Use uma versão atualizada com acesso seguro (HTTPS).
    </p> : null}
    {selectableOptions.length === 0 ? <p className="muted" role="status">Nenhum método de recuperação está disponível neste momento.</p> : null}
  </form>;
}
