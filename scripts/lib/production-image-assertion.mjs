const sha = /^[a-f0-9]{40}$/u;
const imageIdPattern = /^sha256:[a-f0-9]{64}$/u;
const architectures = new Set(["amd64", "arm64"]);

export function createProductionImageAssertionEvidence({
  imageTag,
  imageId,
  imageRevision,
  imagePlatform,
  expectedRevision,
  expectedArch,
}) {
  if (!sha.test(expectedRevision ?? "") || !architectures.has(expectedArch) ||
      imageTag !== `virki-production-ci:${expectedRevision}` ||
      !imageIdPattern.test(imageId ?? "") || imageRevision !== expectedRevision ||
      imagePlatform !== `linux/${expectedArch}`) {
    throw new Error("Production image identity is missing or inconsistent.");
  }

  return { imageTag, imageId, revision: imageRevision, platform: imagePlatform };
}
