import { randomBytes } from "node:crypto";
import { decryptOidcPayload, encryptOidcPayload, hashOidcIdentifier } from "@virki/auth/oidc-secrets";

type PairwiseSubjectRecord = {
  subjectHash: string;
  subjectCiphertext: string;
};

type PairwiseSubjectRecordWithId = PairwiseSubjectRecord & { id: string };

export const PAIRWISE_SUBJECT_ACCESS_TOKEN_VERSION = "virkiPairwiseSubjectVersion";

export type PairwiseSubjectDatabase = {
  projectConnection: {
    findUnique(args: {
      where: { clientId: string };
      select: { id: true; enabled: true };
    }): Promise<{ id: string; enabled: boolean } | null>;
  };
  oidcPairwiseSubject: {
    findUnique(args: {
      where: { userId_connectionId: { userId: string; connectionId: string } };
      select: { subjectHash: true; subjectCiphertext: true };
    }): Promise<PairwiseSubjectRecord | null>;
    create(args: {
      data: { userId: string; connectionId: string; subjectHash: string; subjectCiphertext: string };
      select: { subjectHash: true; subjectCiphertext: true };
    }): Promise<PairwiseSubjectRecord>;
    findMany(args: {
      where?: { id: { gt: string } };
      orderBy: { id: "asc" };
      take: number;
      select: { id: true; subjectHash: true; subjectCiphertext: true };
    }): Promise<PairwiseSubjectRecordWithId[]>;
    updateMany(args: {
      where: { id: string; subjectHash: string; subjectCiphertext: string };
      data: { subjectCiphertext: string };
    }): Promise<{ count: number }>;
  };
};

type PairwiseSubjectOptions = {
  createSubject?: () => string;
  encrypt?: (value: string) => string;
  decrypt?: (value: string) => string;
  hash?: (value: string) => string;
};

const SUBJECT_SELECT = { subjectHash: true, subjectCiphertext: true } as const;
const SUBJECT_REENCRYPTION_PAGE_SIZE = 100;
const unavailable = () => new Error("OIDC project subject is unavailable.");

function decryptAndVerifySubject(
  record: PairwiseSubjectRecord,
  decrypt: (value: string) => string,
  hash: (value: string) => string
): string {
  try {
    const subject = decrypt(record.subjectCiphertext);
    if (!subject || hash(subject) !== record.subjectHash) throw unavailable();
    return subject;
  } catch {
    throw unavailable();
  }
}

export function createPairwiseIdentifier(
  database: PairwiseSubjectDatabase,
  options: PairwiseSubjectOptions = {}
): (_context: unknown, accountId: string, client: { clientId: string }) => Promise<string> {
  const createSubject = options.createSubject ?? (() => randomBytes(32).toString("base64url"));
  const encrypt = options.encrypt ?? encryptOidcPayload;
  const decrypt = options.decrypt ?? decryptOidcPayload;
  const hash = options.hash ?? hashOidcIdentifier;

  const readSubject = (record: PairwiseSubjectRecord) => decryptAndVerifySubject(record, decrypt, hash);

  return async (context, accountId, client) => {
    try {
      if (!accountId || !client?.clientId) throw unavailable();
      const connection = await database.projectConnection.findUnique({
        where: { clientId: client.clientId },
        select: { id: true, enabled: true }
      });
      if (!connection?.enabled) throw unavailable();
      if (isLegacyUserInfoAccessToken(context, accountId, client.clientId)) return accountId;

      const where = { userId_connectionId: { userId: accountId, connectionId: connection.id } };
      const existing = await database.oidcPairwiseSubject.findUnique({ where, select: SUBJECT_SELECT });
      if (existing) return readSubject(existing);

      const subject = createSubject();
      if (!subject) throw unavailable();
      try {
        const created = await database.oidcPairwiseSubject.create({
          data: {
            userId: accountId,
            connectionId: connection.id,
            subjectHash: hash(subject),
            subjectCiphertext: encrypt(subject)
          },
          select: SUBJECT_SELECT
        });
        return readSubject(created);
      } catch (error) {
        if (!isUniqueConstraintViolation(error)) throw unavailable();
        const winner = await database.oidcPairwiseSubject.findUnique({ where, select: SUBJECT_SELECT });
        if (!winner) throw unavailable();
        return readSubject(winner);
      }
    } catch {
      throw unavailable();
    }
  };
}

export async function reencryptPairwiseSubjectMappings(database: PairwiseSubjectDatabase): Promise<number> {
  const currentKey = process.env.VIRKI_OIDC_ADAPTER_KEY;
  const hash = hashOidcIdentifier;
  let cursor: string | undefined;
  let reencrypted = 0;

  while (true) {
    const page = await database.oidcPairwiseSubject.findMany({
      where: cursor ? { id: { gt: cursor } } : undefined,
      orderBy: { id: "asc" },
      take: SUBJECT_REENCRYPTION_PAGE_SIZE,
      select: { id: true, subjectHash: true, subjectCiphertext: true }
    });
    if (page.length === 0) break;

    for (const record of page) {
      try {
        const currentSubject = decryptOidcPayload(record.subjectCiphertext, { VIRKI_OIDC_ADAPTER_KEY: currentKey });
        if (hash(currentSubject) !== record.subjectHash) throw unavailable();
        continue;
      } catch {
        const subject = decryptAndVerifySubject(record, decryptOidcPayload, hash);
        const updated = await database.oidcPairwiseSubject.updateMany({
          where: { id: record.id, subjectHash: record.subjectHash, subjectCiphertext: record.subjectCiphertext },
          data: { subjectCiphertext: encryptOidcPayload(subject) }
        });
        if (updated.count !== 1) throw unavailable();
        reencrypted += 1;
      }
    }

    cursor = page[page.length - 1]!.id;
    if (page.length < SUBJECT_REENCRYPTION_PAGE_SIZE) break;
  }

  return reencrypted;
}

function isLegacyUserInfoAccessToken(context: unknown, accountId: string, clientId: string): boolean {
  const oidc = asRecord(asRecord(context)?.oidc);
  const accessToken = asRecord(oidc?.accessToken);
  if (oidc?.route !== "userinfo" || !accessToken || accessToken.accountId !== accountId || accessToken.clientId !== clientId) {
    return false;
  }
  return !Object.hasOwn(asRecord(accessToken.extra) ?? {}, PAIRWISE_SUBJECT_ACCESS_TOKEN_VERSION);
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
  return value as Record<string, unknown>;
}

function isUniqueConstraintViolation(error: unknown): boolean {
  return Boolean(error && typeof error === "object" && "code" in error && error.code === "P2002");
}
