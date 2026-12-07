import assert from "node:assert/strict";
import test from "node:test";
import { createProductionImageAssertionEvidence } from "./lib/production-image-assertion.mjs";

const revision = "0123456789abcdef0123456789abcdef01234567";
const imageId = `sha256:${"a".repeat(64)}`;
const valid = {
  imageTag: `virki-production-ci:${revision}`,
  imageId,
  imageRevision: revision,
  imagePlatform: "linux/amd64",
  expectedRevision: revision,
  expectedArch: "amd64",
};

test("production image assertion evidence binds the exact tag, image id, revision label and platform", () => {
  assert.deepEqual(createProductionImageAssertionEvidence(valid), {
    imageTag: `virki-production-ci:${revision}`,
    imageId,
    revision,
    platform: "linux/amd64",
  });
});

test("production image assertion refuses missing or mismatched image identity", () => {
  for (const patch of [
    { imageTag: "virki-production-ci:latest" },
    { imageId: "" },
    { imageId: "sha256:not-a-digest" },
    { imageRevision: "f".repeat(40) },
    { imagePlatform: "linux/arm64" },
    { expectedArch: "windows" },
    { expectedRevision: "bad" },
  ]) {
    assert.throws(() => createProductionImageAssertionEvidence({ ...valid, ...patch }), /image identity/u);
  }
});
