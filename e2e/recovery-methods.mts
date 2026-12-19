import { expect, type Page } from "@playwright/test";

export const recoveryMethodChoices = {
  PASSKEY_TOTP: ["PASSKEY", "TOTP"],
  PASSKEY_EMAIL: ["PASSKEY", "EMAIL"],
  TOTP_EMAIL: ["TOTP", "EMAIL"],
  EMAIL_RECOVERY_CODE: ["EMAIL", "RECOVERY_CODE"],
  PASSKEY_RECOVERY_CODE: ["PASSKEY", "RECOVERY_CODE"],
  TOTP_RECOVERY_CODE: ["TOTP", "RECOVERY_CODE"],
  EMAIL_ADMIN: ["EMAIL", "ADMIN_REVIEW"],
  PASSKEY_ADMIN: ["PASSKEY", "ADMIN_REVIEW"],
  TOTP_ADMIN: ["TOTP", "ADMIN_REVIEW"],
  RECOVERY_CODE_ADMIN: ["RECOVERY_CODE", "ADMIN_REVIEW"]
} as const;

export type RecoveryRequestMethod = keyof typeof recoveryMethodChoices;
export type RecoveryMethodChoice = (typeof recoveryMethodChoices)[RecoveryRequestMethod][number];

export function recoveryChoiceLocator(page: Page, choice: RecoveryMethodChoice) {
  return page.locator(`input[type="checkbox"][value="${choice}"]`);
}

export async function selectRecoveryMethod(page: Page, method: RecoveryRequestMethod): Promise<void> {
  for (const choice of recoveryMethodChoices[method]) {
    await recoveryChoiceLocator(page, choice).check();
  }
  await expect(page.locator('input[type="hidden"][name="method"]')).toHaveValue(method);
}
