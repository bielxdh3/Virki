"use server";

import { redirect } from "next/navigation";
import { headers } from "next/headers";
import { validateCsrfToken } from "@virki/auth/csrf";
import { cancelRecoveryEmailChange } from "@virki/auth/recovery-email-rebind";
import { hasSameOrigin } from "../../../../lib/surface";
import { readActionFormString } from "../../../../lib/action-input-limits";

export async function cancelRecoveryEmailChangeAction(formData: FormData): Promise<void> {
  const requestHeaders = await headers();
  const validCsrf = validateCsrfToken(readActionFormString(formData, "csrfToken"), { scope: "recovery-email-change-cancel" }).valid;
  const token = readActionFormString(formData, "token");
  if (validCsrf && hasSameOrigin(requestHeaders)) {
    try { await cancelRecoveryEmailChange(token, requestHeaders.get("cf-connecting-ip")?.trim() ?? undefined); }
    catch { /* The response stays identical for invalid, expired and used links. */ }
  }
  redirect("/recover/email-change/cancel?complete=1");
}
