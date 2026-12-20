import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const controlsSource = readFileSync(new URL("./security-controls.tsx", import.meta.url), "utf8");
const actionsSource = readFileSync(new URL("./actions.ts", import.meta.url), "utf8");

test("ADMIN security mutations rely on Server Action revalidation without a duplicate client refresh", () => {
  assert.match(actionsSource, /revalidatePath\("\/admin\/security"\)/u,
    "successful mutations must revalidate the dynamic security page in the Server Action");
  assert.doesNotMatch(controlsSource, /router\.refresh\(\)/u,
    "calling router.refresh after revalidatePath sends a second route refresh and can discard the queue update");
});
