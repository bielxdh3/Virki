import assert from "node:assert/strict";
import { createWriteStream } from "node:fs";
import { chmod, mkdtemp, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { randomBytes } from "node:crypto";
import { spawnSync } from "node:child_process";
import os from "node:os";
import path from "node:path";
import { PassThrough, Readable } from "node:stream";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { decryptEncryptedBackup, encryptBackupStream, readBackupKey, verifyEncryptedBackup } from "./backup-encryption.mjs";

async function encryptedFixture() {
  const directory = await mkdtemp(path.join(os.tmpdir(), "virki-backup-encryption-"));
  const keyPath = path.join(directory, "backup.key");
  const backupPath = path.join(directory, "backup.dump.enc");
  const key = randomBytes(32);
  await writeFile(keyPath, key, { mode: 0o600 });
  await chmod(keyPath, 0o600);
  const contents = Buffer.concat([
    Buffer.from("synthetic Virki backup only\0", "utf8"),
    randomBytes(128 * 1024),
  ]);
  await encryptBackupStream(Readable.from([contents.subarray(0, 37), contents.subarray(37)]), createWriteStream(backupPath, { mode: 0o600 }), key);
  return { directory, keyPath, backupPath, key, contents };
}

async function collectDecrypted(pathname, key) {
  const output = new PassThrough();
  const chunks = [];
  output.on("data", (chunk) => chunks.push(chunk));
  await decryptEncryptedBackup(pathname, key, output);
  return Buffer.concat(chunks);
}

test("encrypts and restores synthetic backup bytes through authenticated streaming", async () => {
  const fixture = await encryptedFixture();
  try {
    const encrypted = await readFile(fixture.backupPath);
    assert.equal(encrypted.subarray(0, 8).toString("ascii"), "VIRKIBAK");
    assert.equal(encrypted.includes(fixture.contents), false);
    assert.deepEqual(await readBackupKey(fixture.keyPath), fixture.key);
    await verifyEncryptedBackup(fixture.backupPath, fixture.key);
    assert.deepEqual(await collectDecrypted(fixture.backupPath, fixture.key), fixture.contents);
  } finally {
    await rm(fixture.directory, { recursive: true, force: true });
  }
});

test("rejects a wrong key before writing any restored bytes", async () => {
  const fixture = await encryptedFixture();
  try {
    const output = new PassThrough();
    const chunks = [];
    output.on("data", (chunk) => chunks.push(chunk));
    await assert.rejects(decryptEncryptedBackup(fixture.backupPath, randomBytes(32), output), /authentication|backup|decrypt/iu);
    assert.equal(Buffer.concat(chunks).length, 0);
  } finally {
    await rm(fixture.directory, { recursive: true, force: true });
  }
});

test("rejects modified backup bytes before writing any restored bytes", async () => {
  const fixture = await encryptedFixture();
  try {
    const encrypted = await readFile(fixture.backupPath);
    encrypted[encrypted.length - 20] ^= 0x01;
    await writeFile(fixture.backupPath, encrypted, { mode: 0o600 });
    const output = new PassThrough();
    const chunks = [];
    output.on("data", (chunk) => chunks.push(chunk));
    await assert.rejects(decryptEncryptedBackup(fixture.backupPath, fixture.key, output), /authentication|backup|decrypt/iu);
    assert.equal(Buffer.concat(chunks).length, 0);
  } finally {
    await rm(fixture.directory, { recursive: true, force: true });
  }
});

test("fails closed for missing, mis-sized, and unsafe key files", async () => {
  const directory = await mkdtemp(path.join(os.tmpdir(), "virki-backup-key-"));
  const wrongLengthPath = path.join(directory, "short.key");
  const unsafePath = path.join(directory, "unsafe.key");
  const specialModePath = path.join(directory, "special-mode.key");
  const linkedPath = path.join(directory, "linked.key");
  try {
    await writeFile(wrongLengthPath, Buffer.alloc(31), { mode: 0o600 });
    await writeFile(unsafePath, randomBytes(32), { mode: 0o644 });
    await writeFile(specialModePath, randomBytes(32), { mode: 0o600 });
    await symlink(wrongLengthPath, linkedPath);
    await chmod(unsafePath, 0o644);
    await chmod(specialModePath, 0o4600);
    await assert.rejects(readBackupKey(path.join(directory, "missing.key")));
    await assert.rejects(readBackupKey(wrongLengthPath));
    await assert.rejects(readBackupKey(unsafePath));
    await assert.rejects(readBackupKey(specialModePath));
    await assert.rejects(readBackupKey(linkedPath));
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("CLI authenticates encrypted backup bytes before writing them to stdout", async () => {
  const directory = await mkdtemp(path.join(os.tmpdir(), "virki-backup-cli-"));
  const keyPath = path.join(directory, "backup.key");
  const backupPath = path.join(directory, "backup.dump.enc");
  const key = randomBytes(32);
  const contents = Buffer.from("synthetic CLI backup fixture", "utf8");
  const script = fileURLToPath(new URL("./backup-encryption.mjs", import.meta.url));
  try {
    await writeFile(keyPath, key, { mode: 0o600 });
    await chmod(keyPath, 0o600);
    const encrypted = spawnSync(process.execPath, [script, "encrypt", keyPath], { input: contents, maxBuffer: 1024 * 1024 });
    assert.equal(encrypted.status, 0, encrypted.stderr.toString("utf8"));
    await writeFile(backupPath, encrypted.stdout, { mode: 0o600 });
    const verified = spawnSync(process.execPath, [script, "verify", keyPath, backupPath], { maxBuffer: 1024 * 1024 });
    assert.equal(verified.status, 0, verified.stderr.toString("utf8"));
    const restored = spawnSync(process.execPath, [script, "decrypt", keyPath, backupPath], { maxBuffer: 1024 * 1024 });
    assert.equal(restored.status, 0, restored.stderr.toString("utf8"));
    assert.deepEqual(restored.stdout, contents);
    const tampered = Buffer.from(encrypted.stdout);
    tampered[tampered.length - 1] ^= 0x80;
    await writeFile(backupPath, tampered, { mode: 0o600 });
    const rejected = spawnSync(process.execPath, [script, "decrypt", keyPath, backupPath], { maxBuffer: 1024 * 1024 });
    assert.notEqual(rejected.status, 0);
    assert.equal(rejected.stdout.length, 0);
    assert.match(rejected.stderr.toString("utf8"), /Backup encryption operation failed\. \/ Falha na operação de criptografia do backup\./u);
  } finally {
    key.fill(0);
    await rm(directory, { recursive: true, force: true });
  }
});
