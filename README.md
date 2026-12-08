<p align="center">
  <img src="apps/public-site/public/virki-mark.svg" alt="Virki" width="96" height="96" />
</p>

# Virki

![Public repository](https://img.shields.io/badge/repository-public-64748B)
![OIDC](https://img.shields.io/badge/identity-OIDC-7C3AED)
![Node.js](https://img.shields.io/badge/runtime-Node.js%2022-339933)
![PostgreSQL](https://img.shields.io/badge/database-PostgreSQL-4169E1)

Virki provides identity, authentication and SSO, security, project entry access, and audit for external projects. It authenticates users and controls entry; each project owns its own experience and permissions.

- **Invitation-based onboarding**: new USER accounts receive a one-time link and choose their own password.
- **Strong sign-in**: password plus email code or TOTP, passkeys for USER accounts, and revocable remembered browsers.
- **Account recovery**: self-service recovery with email proof, recovery codes, and ADMIN review where required.
- **SSO for external projects**: OIDC authorization code + PKCE, with entry granted per user and per project.
- **Audit**: structured, sanitized audit trail with an ADMIN investigation view.

## Surfaces

- `biel.dev.br` — minimal public page and portal entry.
- `portal.biel.dev.br` — authenticated USER portal with OIDC endpoints. Its **Projetos** landing page lists the enabled projects the user has been granted, and **Minha conta** manages the account email, TOTP and recovery codes, passkeys, and remembered devices. The USER portal is not the ADMIN Hub.
- `hub.biel.dev.br` — ADMIN control plane with Virki authentication, mandatory MFA, and scoped elevation. Legacy `access` mode additionally requires Cloudflare Access; `native` mode uses Virki alone.

The ADMIN navigation is Contas, Acessos, Segurança, Auditoria, and Conexões. Stored roles are ADMIN and USER. Project access is granted explicitly to users; Virki has no project roles.

## Architecture at a glance

```text
                Logical host and access flows
                  (transport not shown)

  USER
   |
   +-- biel.dev.br ------------> Public site
   |                                |
   |                              Entrar
   |                                |
   +-- portal.biel.dev.br <---------+
   |      |
   |      +-- Virki USER login/session (NO Cloudflare Access)
   |      |       |
   |      |       v
   |      |    Projetos (enabled + granted)
   |      |       +-- authorized --> External project / OIDC
   |      |
   |      +-- Account security
   |      +-- private OIDC path proxy --> OIDC issuer
   |
   +-- hub.biel.dev.br --> ADMIN perimeter --> ADMIN Hub
                           access: Access JWT    + Virki ADMIN session
                           native: Virki only    + MFA / elevation

  Portal and ADMIN Hub are different access surfaces,
  even though both are served by the apps/hub service.

   Portal + ADMIN Hub + OIDC issuer + private workers
                             |
                             v
                       PostgreSQL / Prisma
                 users · sessions · grants · audit
                     protected OIDC artifacts

  External projects use OIDC authorization code + PKCE.
  Project sessions and app-internal permissions stay in each project.
```

The diagram intentionally shows **logical host routes and access checks, not transport infrastructure**. The production public site and Hub application bind to loopback; the OIDC issuer and database have no host-published ports. **The USER portal does not pass through Cloudflare Access**; its account pages require a Virki USER session. Cloudflare Access applies only to the ADMIN hostname in `access` mode. In `native` mode, Cloudflare Tunnel provides HTTPS transport while Virki enforces ADMIN authentication and authorization. The issuer is reachable through the portal's private OIDC proxy, not a directly exposed port.

Details: [architecture](docs/architecture.md), [security](docs/security.md), and [deployment](docs/deployment.md).

## Local development

Requirements: Node.js 22.13 or later within Node 22, npm 10.9.3 or later within npm 10, Docker Compose, and PostgreSQL.

1. Install with `npm ci`.
2. Copy `.env.example` to `.env` and set private local values. Use a separate development database.
3. Start the development stack:

   ```bash
   docker compose -f infra/docker-compose.yml up --build
   ```

   Development service ports bind to loopback. The OIDC issuer is reachable only inside the Compose network.

`npm run dev` starts the public site, hub, and issuer directly when a development database and environment are already available.

## OIDC integration

Register each external project through **Hub → Conexões** with its canonical HTTPS origin and exact redirect URI list. Grant users entry through **Hub → Acessos**. See [OIDC integration](docs/sso-integration.md) for the supported protocol and client requirements, or the [Node.js/TypeScript SDK](docs/sso-node-sdk.md) for relying projects.

## Production operations

Production is a gated **native Linux / SSH** workflow, not a development-server command. Operations require independently verified host identity, an accepted exact source SHA and CI/CodeQL evidence, remote-only protected configuration, and backup/migration safeguards. **Do not deploy just because code has merged or this README describes the architecture.**

| Command | Purpose |
|---|---|
| `npm run preflight:prod` | Verify accepted source and operator prerequisites before contacting production. |
| `npm run backup:prod` | Run the guarded backup/restore validation. |
| `npm run deploy:prod` | Deploy only after all exact-source and host/migration gates pass. |
| `npm run health:prod` | Verify service health and access boundaries after an accepted release. |

The complete command reference, remote configuration, recovery, maintenance, first-install and data-safety requirements are in [Operations](docs/operations.md) and [Deployment](docs/deployment.md).

## Validation

```bash
npm run secrets:scan
npm run lint
npm run typecheck
npm run prisma:validate
npm run test:unit
npm run test:public-site
npm run test:migration
npm run test:backup:restore
npm run test:production:runtime
npm run test:production-revision
npm run build
```

`test:backup:restore` is an opt-in local Windows Docker Desktop Linux test.
Set `VIRKI_BACKUP_VALIDATION_LOCAL_DOCKER=1` before running; see
[the disposable PostgreSQL validation guide](docs/offline-pg-disposable-recovery.md)
for environment restrictions and cleanup behavior.

CI also checks production dependencies, the Docker image boundary, Compose configuration, and exact revision labels. Successful main pushes build and smoke-test runtime and migration images for both supported Linux architectures and publish them to private GHCR. See [docs/architecture.md](docs/architecture.md), [docs/security.md](docs/security.md), and [docs/operations.md](docs/operations.md).
