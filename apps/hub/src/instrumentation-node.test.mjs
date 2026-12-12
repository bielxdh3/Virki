import assert from "node:assert/strict";
import { test } from "node:test";

test("instrumentation dispatches the backfill through a Node-only entry", async (t) => {
  let nodeEntryCalls = 0;
  let directBackfillCalls = 0;
  t.mock.module("@virki/auth/security", {
    namedExports: {
      backfillLegacyLoginCeremonySelectors: async () => {
        directBackfillCalls += 1;
      }
    }
  });
  t.mock.module("./instrumentation-node", {
    namedExports: {
      register: async () => {
        nodeEntryCalls += 1;
      }
    }
  });

  const previousRuntime = process.env.NEXT_RUNTIME;
  try {
    const { register } = await import("./instrumentation.ts");
    process.env.NEXT_RUNTIME = "edge";
    await register();
    assert.equal(nodeEntryCalls, 0);
    assert.equal(directBackfillCalls, 0);

    process.env.NEXT_RUNTIME = "nodejs";
    await register();
    assert.equal(nodeEntryCalls, 1);
    assert.equal(directBackfillCalls, 0);
  } finally {
    if (previousRuntime === undefined) delete process.env.NEXT_RUNTIME;
    else process.env.NEXT_RUNTIME = previousRuntime;
  }
});

test("Node instrumentation entry runs the legacy selector backfill", async (t) => {
  let calls = 0;
  t.mock.module("@virki/auth/security", {
    namedExports: {
      backfillLegacyLoginCeremonySelectors: async () => {
        calls += 1;
      }
    }
  });

  const { register } = await import("./instrumentation-node.ts");
  await register();

  assert.equal(calls, 1);
});
