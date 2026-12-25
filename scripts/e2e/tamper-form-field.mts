import type { Locator } from "@playwright/test";

/**
 * Overwrites a server-rendered form field the way an attacker would.
 *
 * React hydration assigns the server value back to inputs it renders (for
 * type="hidden" that replaces the current value), so writing too early sends the
 * genuine value. Wait until React owns the element before writing to it.
 */
export async function tamperFormField(field: Locator, forged: string): Promise<void> {
  await field.evaluate(async (element, value) => {
    const deadline = Date.now() + 60_000;
    while (!Object.keys(element).some((key) => key.startsWith("__reactProps$"))) {
      if (Date.now() > deadline) throw new Error("Form field was never hydrated; refusing to tamper with it.");
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    (element as HTMLInputElement).value = value;
  }, forged);
}
