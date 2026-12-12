"use server";

import { redirect } from "next/navigation";
import { headers } from "next/headers";
import { validateCsrfToken } from "@virki/auth/csrf";
import { finalizeRecoveryEmailChangeByToken } from "@virki/auth/recovery-email-rebind";
import { hasSameOrigin } from "../../../../lib/surface";
import { readActionFormString } from "../../../../lib/action-input-limits";

export async function finalizeRecoveryEmailChangeAction(formData: FormData): Promise<void> {
  const requestHeaders = await headers();
  const validCsrf = validateCsrfToken(readActionFormString(formData, "csrfToken"), { scope: "recovery-email-change-complete" }).valid;
  const token = readActionFormString(formData, "token");
  if (validCsrf && hasSameOrigin(requestHeaders)) {
    try { await finalizeRecoveryEmailChangeByToken(token, requestHeaders.get("cf-connecting-ip")?.trim() ?? undefined); }
    catch { /* Keep invalid, early, cancelled and used links indistinguishable. */ }
  }
  redirect("/recover/email-change/complete?complete=1");
}
