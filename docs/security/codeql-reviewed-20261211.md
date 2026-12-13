# CodeQL exact finding review — 2026-12-11

## Scope and hosted evidence

This review covers one finding from [CodeQL run 48679052250](https://github.com/bielxdh3/Virki/actions/runs/48679052250), which analyzed PR #191 head `dc635f4bb36002b6b3da0ad7adfea1891ea424f6` through merge commit `3177909383548aa5471d1f93ba38aa1f82e4733d`. The exact SARIF identity is:

`js/insufficient-password-hash|packages/auth/src/audit.ts|accfcd59542c2fc5:1|35`

The finding points to `hashAuditIdentifier` at `packages/auth/src/audit.ts:240`. The SARIF flow begins at `requireAccountMutation` in `apps/hub/src/app/account/security/actions.ts:283` and reaches audit actor-reference creation. The run's fail-closed policy accepted 47 of 49 results; this exact finding was one of two unreviewed results.

## Source review and disposition

`requireAccountMutation` returns the server-validated session. `createAuditLogData` passes `input.actorUserId` to `hashAuditIdentifier` when it builds `actorRef`; the argument is the authenticated `session.user.id`, not a password. The schema declares `User.id` as an opaque Prisma CUID (`@default(cuid())`). `hashAuditIdentifier` uses SHA-256 only to create a stable audit reference. It does not store or verify a credential, and a caller cannot supply the value being hashed through this action.

Password credential storage continues through the dedicated Argon2id password-hashing path. The CodeQL trace is therefore a data-flow false positive for password storage. This disposition applies only to the exact rule, source path, line fingerprint and column fingerprint above, with a maximum count of one; changed or additional findings remain unreviewed. This is a scoped source review, not an independent audit or deployment approval.

## Validation and limits

- `scripts/codeql-sarif-policy.test.mjs` now checks that this exact finding is accepted once and that altered rule, path, fingerprint, column, or duplicate count remains rejected.
- The same hosted run also reported `js/file-system-race` in `scripts/backup-encryption.mjs`. That finding was handled in source by removing the separate `lstat` before the no-follow key-file open and using nonblocking open plus descriptor validation; it is not allowlisted here.
- A new hosted CodeQL run on the corrected final PR head remains required. This review does not attest to that later scan or to production behavior.
