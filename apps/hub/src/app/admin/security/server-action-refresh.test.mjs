import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const controlsSource = readFileSync(new URL("./security-controls.tsx", import.meta.url), "utf8");
const actionsSource = readFileSync(new URL("./actions.ts", import.meta.url), "utf8");

test("ADMIN security mutations revalidate on the server and refresh the client route after success", () => {
  assert.match(actionsSource, /revalidatePath\("\/admin\/security"\)/u,
    "successful mutations must revalidate the dynamic security page in the Server Action");
  assert.match(controlsSource, /const router = useRouter\(\)/u,
    "the client must refresh the mounted route after the Server Action completes");
  assert.equal((controlsSource.match(/router\.refresh\(\)/gu) ?? []).length, 2,
    "both successful task-action paths must request fresh server component data");
});

test("a completed recovery approval returns its server-validated request id to the queue state", () => {
  assert.match(actionsSource, /completedRecoveryRequestId\?: string/u,
    "the Server Action result must carry the approved request id");
  assert.match(actionsSource, /await approveAccountRecovery\(session\.user, session\.id, requestId\);\s*return requestId;/u,
    "the id must come from the request that the protected mutation actually approved");
  assert.equal((controlsSource.match(/const completedRecoveryRequestId = completed\.completedRecoveryRequestId/gu) ?? []).length, 2,
    "both successful Server Action paths must read the authoritative request id");
  assert.equal((controlsSource.match(/recordCompletedAdminRecoveryRequest\(current, completed, completedRecoveryRequestId\)/gu) ?? []).length, 2,
    "both successful Server Action paths must use the authoritative result instead of form state");
});
