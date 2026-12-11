# Encrypted database backups

## English

Production database dumps use the repository's Node.js backup tool with AES-256-GCM authenticated encryption. `npm run backup:prod` keeps its existing entrypoint: it streams `pg_dump` into an encrypted artifact under the production `backups/` directory, then authenticates and restores that artifact into an isolated disposable PostgreSQL database before it records the verification marker. Deploy and first-install recovery use the same path. Plaintext is streamed directly to `pg_restore`; it is not staged as a file.

The key is separate from the backup directory. Before using backup operations, provision a 32-byte random key at `$HOME/.config/virki/backup-encryption.key` on the native production host. The `~/.config/virki` directory must be owned by the SSH operator with mode `0700`; the key must be owned by that operator with mode `0600`. Keep the key in separately controlled custody. The repository refuses a missing, linked, incorrectly sized, incorrectly permissioned, or otherwise unsafe key, and it requires Node.js 22.13 or newer in the Node 22 line.

Create the key once, without replacing an existing key:

```bash
install -d -m 700 "$HOME/.config/virki"
(umask 077; set -C; head -c 32 /dev/urandom > "$HOME/.config/virki/backup-encryption.key")
test "$(wc -c < "$HOME/.config/virki/backup-encryption.key")" -eq 32
chmod 700 "$HOME/.config/virki"
```

The helper's `verify` command checks an encrypted artifact's authentication tag. Its `decrypt` command performs the same complete authentication pass before emitting plaintext to stdout, so it can be piped directly into the existing `pg_restore` tooling without a plaintext staging file. For an isolated manual rehearsal:

```bash
set -o pipefail
node "$PRODUCTION_ROOT/current/scripts/backup-encryption.mjs" decrypt \
  "$HOME/.config/virki/backup-encryption.key" "$BACKUP_PATH" |
  pg_restore --exit-on-error --no-owner --no-privileges -d "$DISPOSABLE_DATABASE"
```

Use a disposable restore target for recovery rehearsal and preserve the normal production authorization gates for any production restore.

This change does not rewrite or delete older plaintext backup artifacts, and it does not configure off-site copies, retention, or point-in-time recovery. Handle any existing plaintext backups under the owner's approved process. Loss of the key makes newly encrypted artifacts unrecoverable.

## Português

Os dumps do banco de produção usam a ferramenta de backup do repositório em Node.js com criptografia autenticada AES-256-GCM. `npm run backup:prod` mantém o mesmo ponto de entrada: transmite o resultado de `pg_dump` para um artefato cifrado no diretório `backups/` de produção e, em seguida, autentica e restaura esse artefato em um PostgreSQL descartável e isolado antes de registrar a validação. Deploy e recuperação da primeira instalação usam o mesmo fluxo. O texto claro é transmitido diretamente para `pg_restore`, sem ser gravado em um arquivo temporário.

A chave fica separada do diretório de backups. Antes de usar as operações de backup, provisione uma chave aleatória de 32 bytes em `$HOME/.config/virki/backup-encryption.key` no host Linux nativo de produção. O diretório `~/.config/virki` deve pertencer ao operador SSH e ter modo `0700`; a chave deve pertencer ao mesmo operador e ter modo `0600`. Mantenha a chave sob custódia separada e controlada. O repositório recusa uma chave ausente, link simbólico, com tamanho ou permissões incorretos, ou insegura por outro motivo, e exige Node.js 22.13 ou superior na linha Node 22.

Crie a chave uma única vez, sem substituir uma chave existente:

```bash
install -d -m 700 "$HOME/.config/virki"
(umask 077; set -C; head -c 32 /dev/urandom > "$HOME/.config/virki/backup-encryption.key")
test "$(wc -c < "$HOME/.config/virki/backup-encryption.key")" -eq 32
chmod 700 "$HOME/.config/virki"
```

O comando `verify` da ferramenta valida a etiqueta de autenticação do artefato cifrado. O comando `decrypt` faz a validação completa antes de enviar texto claro para a saída padrão; assim, ele pode alimentar diretamente as ferramentas existentes de `pg_restore`, sem arquivo temporário em texto claro. Para um ensaio manual isolado:

```bash
set -o pipefail
node "$PRODUCTION_ROOT/current/scripts/backup-encryption.mjs" decrypt \
  "$HOME/.config/virki/backup-encryption.key" "$BACKUP_PATH" |
  pg_restore --exit-on-error --no-owner --no-privileges -d "$DISPOSABLE_DATABASE"
```

Use um destino descartável nos ensaios de restauração e mantenha os gates normais de autorização de produção para qualquer restauração de produção.

Esta alteração não reescreve nem apaga artefatos de backup em texto claro já existentes e não configura cópias externas, retenção ou recuperação pontual. Trate os backups antigos em texto claro pelo processo aprovado pelo proprietário. Se a chave for perdida, os novos artefatos cifrados não poderão ser recuperados.
