<p align="center">
  <img src="apps/public-site/public/virki-mark.svg" alt="Virki" width="96" height="96" />
</p>

# Virki

![Public repository](https://img.shields.io/badge/repository-public-64748B)
![OIDC](https://img.shields.io/badge/identity-OIDC-7C3AED)
![Node.js](https://img.shields.io/badge/runtime-Node.js%2022-339933)
![PostgreSQL](https://img.shields.io/badge/database-PostgreSQL-4169E1)

Virki is a centralized identity, authentication, and access gateway for external projects. It manages accounts, single sign-on (SSO), security, project entry grants, and audit. Connected projects manage their own sessions and internal permissions.

## Features

- **Identity** — invitation-based onboarding, account management, and recovery.
- **Authentication** — passwords, email verification codes, TOTP, USER passkeys, revocable trusted browsers, and optional Google sign-in for self-hosted installations ([setup](docs/sso-integration.md#google-federated-login-for-user-accounts)).
- **Administration** — account management, project grants, security controls, mandatory ADMIN MFA, and scoped privilege elevation.
- **Single sign-on** — OpenID Connect Authorization Code flow with PKCE S256 and explicit project access grants.
- **Audit** — structured, sanitized security events and administrative investigation.

## Surfaces

| Host | Purpose |
| --- | --- |
| `biel.dev.br` | Public site and portal entry |
| `portal.biel.dev.br` | USER portal, account security, and OIDC endpoints |
| `hub.biel.dev.br` | ADMIN control plane |

## Architecture

```text
  Visitor --> biel.dev.br --> Public site
                                  |
                                  v
  USER -----> portal.biel.dev.br --+
                   |
                   v
               Hub service --> USER authentication
                   |                |
                   |                +--> Account security
                   |                +--> Project grants
                   |
                   +--> OIDC issuer <--> External projects

  ADMIN ----> hub.biel.dev.br --> Hub service
                                      |
                                      v
                               ADMIN authentication
                               MFA / scoped elevation
                                      |
                                      v
                               Administration

  Hub + OIDC issuer + private workers
                   |
                   v
            PostgreSQL / Prisma
```

The Hub serves the USER and ADMIN surfaces. The OIDC issuer runs on a private network and is exposed through the portal's OIDC routes. The database stores identities, sessions, grants, protected OIDC data, and audit records.

## Local development

Requirements: Node.js 22 (22.13+), npm 10 (10.9.3+), Docker Compose, and PostgreSQL.

```bash
npm ci
cp .env.example .env
```

Configure the local environment and development database, then start the stack:

```bash
docker compose -f infra/docker-compose.yml up --build
```

With the environment and database already configured, use `npm run dev` to run the application services directly.

## Project integration

Register a project in **Hub → Conexões** with its canonical HTTPS origin and exact redirect URIs. Grant USER access in **Hub → Acessos**.

See the [OIDC integration guide](docs/sso-integration.md) and the [Node.js/TypeScript SDK](docs/sso-node-sdk.md).

## Production

Virki runs on native Linux with Docker Compose and Cloudflare Tunnel. CI builds and smoke-tests runtime and migration images for both supported Linux architectures and publishes them to private GHCR.

| Command | Purpose |
| --- | --- |
| `npm run preflight:prod` | Verify deployment prerequisites |
| `npm run backup:prod` | Create an encrypted backup and validate its authenticated restore / Criar um backup criptografado e validar sua restauração autenticada |
| `npm run deploy:prod` | Run the guarded deployment workflow |
| `npm run health:prod -- <approved SHA>` | Verify service health at an approved revision |

## Documentation

- [Architecture](docs/architecture.md)
- [Encrypted backups and restore / Backups criptografados e restauração](docs/backup-encryption.md)
- [Security](docs/security.md)
- [OIDC integration](docs/sso-integration.md)
- [Deployment](docs/deployment.md)
- [Operations](docs/operations.md)
