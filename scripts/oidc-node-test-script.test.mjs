import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

const repositoryRoot = fileURLToPath(new URL("../", import.meta.url));
const packageJson = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));

test("OIDC Node test command references only existing files", () => {
  const command = packageJson.scripts["test:oidc-node"];
  const files = [...command.matchAll(/(?:^|\s)((?:scripts|packages|apps|examples)\/[\w./-]+\.(?:mjs|ts))/gu)]
    .map((match) => match[1]);
  assert.ok(files.length > 0, "The OIDC Node test command must include test files");
  for (const file of files) assert.ok(existsSync(resolve(repositoryRoot, file)), `${file} must exist`);
});
