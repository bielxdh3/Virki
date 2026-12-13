import assert from "node:assert/strict";
import test from "node:test";
import { decryptOidcPayload, encryptOidcPayload, hashOidcIdentifier } from "@virki/auth/oidc-secrets";
import { createPairwiseIdentifier, reencryptPairwiseSubjectMappings, type PairwiseSubjectDatabase } from "./pairwise-subject";

const encryptionKey = "a1".repeat(32);
const env = { VIRKI_OIDC_ADAPTER_KEY: encryptionKey };

function createMemoryDatabase(options: { beforeFirstLookups?: () => Promise<void> } = {}) {
  const connections = new Map([
    ["client-a", { id: "connection-a", enabled: true }],
    ["client-b", { id: "connection-b", enabled: true }],
    ["disabled-client", { id: "connection-disabled", enabled: false }]
  ]);
  const records = new Map<string, { id: string; subjectHash: string; subjectCiphertext: string }>();
  const recordKey = (userId: string, connectionId: string) => `${userId}:${connectionId}`;
  let lookupCount = 0;

  const database: PairwiseSubjectDatabase = {
    projectConnection: {
      findUnique: async ({ where }) => connections.get(where.clientId) ?? null
    },
    oidcPairwiseSubject: {
      findUnique: async ({ where }) => {
        lookupCount += 1;
        if (options.beforeFirstLookups && lookupCount <= 2) await options.beforeFirstLookups();
        const key = recordKey(where.userId_connectionId.userId, where.userId_connectionId.connectionId);
        return records.get(key) ?? null;
      },
      create: async ({ data }) => {
        const key = recordKey(data.userId, data.connectionId);
        if ([...records.values()].some((record) => record.subjectHash === data.subjectHash) || records.has(key)) {
          throw Object.assign(new Error("unique constraint"), { code: "P2002" });
        }
        const record = { id: `mapping-${records.size + 1}`, subjectHash: data.subjectHash, subjectCiphertext: data.subjectCiphertext };
        records.set(key, record);
        return record;
      },
      findMany: async ({ where, take }) => [...records.values()]
        .filter((record) => !where || record.id > where.id.gt)
        .sort((left, right) => left.id.localeCompare(right.id))
        .slice(0, take),
      updateMany: async ({ where, data }) => {
        const key = [...records.entries()].find(([, record]) => record.id === where.id)?.[0];
        if (!key) return { count: 0 };
        const record = records.get(key)!;
        if (record.subjectHash !== where.subjectHash || record.subjectCiphertext !== where.subjectCiphertext) return { count: 0 };
        records.set(key, { ...record, subjectCiphertext: data.subjectCiphertext });
        return { count: 1 };
      }
    }
  };

  return { database, records };
}

test("pairwise subject is encrypted, stable per project, and isolated across projects", async () => {
  const { database, records } = createMemoryDatabase();
  const previousKey = process.env.VIRKI_OIDC_ADAPTER_KEY;
  process.env.VIRKI_OIDC_ADAPTER_KEY = encryptionKey;
  let generated = 0;
  try {
    const resolve = createPairwiseIdentifier(database, { createSubject: () => `opaque-subject-${++generated}` });
    const first = await resolve(undefined, "user-internal-id", { clientId: "client-a" });
    const sameProject = await resolve(undefined, "user-internal-id", { clientId: "client-a" });
    const otherProject = await resolve(undefined, "user-internal-id", { clientId: "client-b" });

    assert.equal(first, sameProject);
    assert.notEqual(first, otherProject);
    assert.notEqual(first, "user-internal-id");
    assert.equal(generated, 2);
    assert.equal(records.size, 2);
    for (const record of records.values()) {
      const subject = decryptOidcPayload(record.subjectCiphertext, env);
      assert.equal(record.subjectCiphertext.includes(subject), false);
      assert.equal(record.subjectHash, hashOidcIdentifier(subject));
    }
  } finally {
    if (previousKey === undefined) delete process.env.VIRKI_OIDC_ADAPTER_KEY;
    else process.env.VIRKI_OIDC_ADAPTER_KEY = previousKey;
  }
});

test("pairwise subject creation races return the single persisted mapping", async () => {
  let arrivals = 0;
  let release: (() => void) | undefined;
  const bothLookedUp = new Promise<void>((resolve) => { release = resolve; });
  const { database, records } = createMemoryDatabase({
    beforeFirstLookups: async () => {
      arrivals += 1;
      if (arrivals === 2) release?.();
      await bothLookedUp;
    }
  });
  const previousKey = process.env.VIRKI_OIDC_ADAPTER_KEY;
  process.env.VIRKI_OIDC_ADAPTER_KEY = encryptionKey;
  let generated = 0;
  try {
    const resolve = createPairwiseIdentifier(database, { createSubject: () => `racing-subject-${++generated}` });
    const [first, second] = await Promise.all([
      resolve(undefined, "user-internal-id", { clientId: "client-a" }),
      resolve(undefined, "user-internal-id", { clientId: "client-a" })
    ]);
    assert.equal(first, second);
    assert.equal(records.size, 1);
  } finally {
    if (previousKey === undefined) delete process.env.VIRKI_OIDC_ADAPTER_KEY;
    else process.env.VIRKI_OIDC_ADAPTER_KEY = previousKey;
  }
});

test("pairwise subject mappings can be re-encrypted without changing their subjects", async () => {
  const { database, records } = createMemoryDatabase();
  const previousKey = process.env.VIRKI_OIDC_ADAPTER_KEY;
  const previousPreviousKey = process.env.VIRKI_OIDC_ADAPTER_KEY_PREVIOUS;
  const oldKey = "b2".repeat(32);
  const currentKey = "c3".repeat(32);
  process.env.VIRKI_OIDC_ADAPTER_KEY = oldKey;
  delete process.env.VIRKI_OIDC_ADAPTER_KEY_PREVIOUS;
  try {
    const resolve = createPairwiseIdentifier(database);
    const subject = await resolve(undefined, "user-internal-id", { clientId: "client-a" });
    const oldCiphertext = [...records.values()][0]!.subjectCiphertext;

    process.env.VIRKI_OIDC_ADAPTER_KEY = currentKey;
    process.env.VIRKI_OIDC_ADAPTER_KEY_PREVIOUS = oldKey;
    assert.equal(await reencryptPairwiseSubjectMappings(database), 1);
    const currentCiphertext = [...records.values()][0]!.subjectCiphertext;
    assert.notEqual(currentCiphertext, oldCiphertext);
    assert.equal(decryptOidcPayload(currentCiphertext, { VIRKI_OIDC_ADAPTER_KEY: currentKey }), subject);

    delete process.env.VIRKI_OIDC_ADAPTER_KEY_PREVIOUS;
    assert.equal(await resolve(undefined, "user-internal-id", { clientId: "client-a" }), subject);
  } finally {
    if (previousKey === undefined) delete process.env.VIRKI_OIDC_ADAPTER_KEY;
    else process.env.VIRKI_OIDC_ADAPTER_KEY = previousKey;
    if (previousPreviousKey === undefined) delete process.env.VIRKI_OIDC_ADAPTER_KEY_PREVIOUS;
    else process.env.VIRKI_OIDC_ADAPTER_KEY_PREVIOUS = previousPreviousKey;
  }
});

test("pairwise subject resolution fails closed for disabled clients and corrupt mappings", async () => {
  const { database, records } = createMemoryDatabase();
  const previousKey = process.env.VIRKI_OIDC_ADAPTER_KEY;
  process.env.VIRKI_OIDC_ADAPTER_KEY = encryptionKey;
  try {
    const resolve = createPairwiseIdentifier(database, { createSubject: () => "opaque-corrupt-subject" });
    await assert.rejects(resolve(undefined, "user-internal-id", { clientId: "unregistered-client" }));
    await assert.rejects(resolve(undefined, "user-internal-id", { clientId: "disabled-client" }));
    assert.equal(records.size, 0);

    records.set("user-internal-id:connection-a", {
      id: "mapping-corrupt",
      subjectHash: hashOidcIdentifier("expected-subject"),
      subjectCiphertext: encryptOidcPayload("different-subject", env)
    });
    await assert.rejects(resolve(undefined, "user-internal-id", { clientId: "client-a" }));
  } finally {
    if (previousKey === undefined) delete process.env.VIRKI_OIDC_ADAPTER_KEY;
    else process.env.VIRKI_OIDC_ADAPTER_KEY = previousKey;
  }
});
