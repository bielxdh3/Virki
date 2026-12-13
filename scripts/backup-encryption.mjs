import { constants as fsConstants, createReadStream } from "node:fs";
import { open, lstat } from "node:fs/promises";
import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import path from "node:path";
import { Transform, Writable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { fileURLToPath } from "node:url";

const MAGIC = Buffer.from("VIRKIBAK", "ascii");
const VERSION = 1;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const HEADER_BYTES = MAGIC.length + 1 + IV_BYTES;
const KEY_BYTES = 32;
const NOFOLLOW = fsConstants.O_NOFOLLOW ?? 0;
const NONBLOCK = fsConstants.O_NONBLOCK ?? 0;

function assertKey(key) {
  if (!Buffer.isBuffer(key) || key.length !== KEY_BYTES) throw new Error("Invalid backup encryption key.");
}

function encryptedReadStream(backupPath) {
  return createReadStream(backupPath, { flags: fsConstants.O_RDONLY | NOFOLLOW });
}

export async function readBackupKey(keyPath) {
  let handle;
  try {
    if (!path.isAbsolute(keyPath)) throw new Error();
    // Validate the opened file descriptor itself; a separate lstat would leave
    // a path-swap window before open. O_NONBLOCK prevents a raced FIFO from
    // hanging the process while fstat rejects every non-regular file.
    handle = await open(keyPath, fsConstants.O_RDONLY | NOFOLLOW | NONBLOCK);
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size !== KEY_BYTES || (stat.mode & 0o7777) !== 0o600) throw new Error();
    if (typeof process.getuid === "function" && stat.uid !== process.getuid()) throw new Error();
    const key = Buffer.alloc(KEY_BYTES);
    const { bytesRead } = await handle.read(key, 0, KEY_BYTES, 0);
    if (bytesRead !== KEY_BYTES) {
      key.fill(0);
      throw new Error();
    }
    return key;
  } catch {
    throw new Error("Backup encryption key is missing or unsafe.");
  } finally {
    await handle?.close();
  }
}

function createEncryptTransform(key) {
  assertKey(key);
  const iv = randomBytes(IV_BYTES);
  const cipher = createCipheriv("aes-256-gcm", key, iv, { authTagLength: TAG_BYTES });
  let started = false;
  let plaintextBytes = 0;
  return new Transform({
    transform(chunk, _encoding, callback) {
      try {
        if (!started) {
          this.push(Buffer.concat([MAGIC, Buffer.from([VERSION]), iv]));
          started = true;
        }
        plaintextBytes += chunk.length;
        const encrypted = cipher.update(chunk);
        if (encrypted.length > 0) this.push(encrypted);
        callback();
      } catch (error) {
        callback(error);
      }
    },
    flush(callback) {
      try {
        if (plaintextBytes === 0) throw new Error("Cannot encrypt an empty backup.");
        if (!started) this.push(Buffer.concat([MAGIC, Buffer.from([VERSION]), iv]));
        const final = cipher.final();
        if (final.length > 0) this.push(final);
        this.push(cipher.getAuthTag());
        callback();
      } catch (error) {
        callback(error);
      }
    },
  });
}

function createDecryptTransform(key) {
  assertKey(key);
  let header = Buffer.alloc(0);
  let tail = Buffer.alloc(0);
  let decipher;
  let ciphertextBytes = 0;
  return new Transform({
    transform(chunk, _encoding, callback) {
      try {
        let remaining = chunk;
        if (!decipher) {
          const headerBytes = Math.min(HEADER_BYTES - header.length, remaining.length);
          header = Buffer.concat([header, remaining.subarray(0, headerBytes)]);
          remaining = remaining.subarray(headerBytes);
          if (header.length === HEADER_BYTES) {
            if (!header.subarray(0, MAGIC.length).equals(MAGIC) || header[MAGIC.length] !== VERSION) {
              throw new Error("Unsupported encrypted backup format.");
            }
            const iv = header.subarray(MAGIC.length + 1);
            decipher = createDecipheriv("aes-256-gcm", key, iv, { authTagLength: TAG_BYTES });
          }
        }
        if (decipher && remaining.length > 0) {
          const joined = Buffer.concat([tail, remaining]);
          if (joined.length > TAG_BYTES) {
            const ciphertext = joined.subarray(0, joined.length - TAG_BYTES);
            tail = joined.subarray(joined.length - TAG_BYTES);
            ciphertextBytes += ciphertext.length;
            const plaintext = decipher.update(ciphertext);
            if (plaintext.length > 0) this.push(plaintext);
          } else {
            tail = joined;
          }
        }
        callback();
      } catch (error) {
        callback(error);
      }
    },
    flush(callback) {
      try {
        if (!decipher || tail.length !== TAG_BYTES || ciphertextBytes === 0) {
          throw new Error("Encrypted backup is incomplete.");
        }
        decipher.setAuthTag(tail);
        const final = decipher.final();
        if (final.length > 0) this.push(final);
        callback();
      } catch {
        callback(new Error("Encrypted backup authentication failed."));
      }
    },
  });
}

export async function encryptBackupStream(input, output, key) {
  await pipeline(input, createEncryptTransform(key), output);
}

export async function verifyEncryptedBackup(backupPath, key) {
  const fileStat = await lstat(backupPath);
  if (!fileStat.isFile() || fileStat.isSymbolicLink()) throw new Error("Encrypted backup is missing or unsafe.");
  const sink = new Writable({ write(_chunk, _encoding, callback) { callback(); } });
  await pipeline(encryptedReadStream(backupPath), createDecryptTransform(key), sink);
}

export async function decryptEncryptedBackup(backupPath, key, output) {
  // Authenticate the whole artifact before pg_restore can observe any bytes.
  await verifyEncryptedBackup(backupPath, key);
  await pipeline(encryptedReadStream(backupPath), createDecryptTransform(key), output);
}

async function main(args) {
  const [action, keyPath, backupPath, ...extra] = args;
  if (!keyPath || extra.length > 0 || !["check-key", "encrypt", "verify", "decrypt"].includes(action)) {
    throw new Error("Invalid backup encryption command.");
  }
  const key = await readBackupKey(keyPath);
  try {
    if (action === "check-key") {
      if (backupPath) throw new Error("Invalid backup encryption command.");
    } else if (action === "encrypt") {
      if (backupPath) throw new Error("Invalid backup encryption command.");
      await encryptBackupStream(process.stdin, process.stdout, key);
    } else {
      if (!backupPath || backupPath === "-") throw new Error("Invalid backup encryption command.");
      if (action === "verify") await verifyEncryptedBackup(backupPath, key);
      else await decryptEncryptedBackup(backupPath, key, process.stdout);
    }
  } finally {
    key.fill(0);
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).catch(() => {
    process.stderr.write("Backup encryption operation failed. / Falha na operação de criptografia do backup.\n");
    process.exitCode = 1;
  });
}
