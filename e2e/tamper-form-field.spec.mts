import { expect, test } from "@playwright/test";
import { tamperFormField } from "../scripts/e2e/tamper-form-field.mts";

const portal = process.env.VIRKI_E2E_HUB_MODE === "production" ? "https://portal.localhost" : "https://portal.localhost:3001";

// Hydration writes the server value back into React-rendered hidden inputs. A
// forged CSRF token written before it is silently replaced by the genuine one,
// so the "forged" POST is accepted. Holding the client scripts makes that order
// deterministic instead of depending on how fast the dev server compiles.
test("a forged hidden field survives hydration that finishes after the tamper starts", async ({ page }) => {
  let releaseScripts!: () => void;
  const released = new Promise<void>((resolve) => { releaseScripts = resolve; });
  await page.route(/\/_next\/.*\.js/u, async (route) => {
    await released;
    await route.continue();
  });
  await page.goto(`${portal}/login`, { waitUntil: "commit" });
  const field = page.locator('form[action="/api/login"] input[name="csrfToken"]');
  await expect(field).toHaveValue(/^v2\./u);

  const tampered = tamperFormField(field, "forged-before-hydration");
  // A helper that does not wait for hydration finishes here, before the scripts
  // are released; a correct one is still waiting when this window closes.
  await Promise.race([tampered, page.waitForTimeout(2_000)]);
  releaseScripts();
  await tampered;
  await expect.poll(() => field.evaluate((element) =>
    Object.keys(element).some((key) => key.startsWith("__reactProps$")))).toBe(true);

  await expect(field).toHaveValue("forged-before-hydration");
});
