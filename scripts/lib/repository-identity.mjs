// This file is the single immutable source for Virki's GitHub/GHCR identity.
// Keep it side-effect free: trusted offline verification imports these values.
export const CANONICAL_OWNER = "bielxdh3";
export const REPOSITORY_NAME = "Virki";
export const CANONICAL_REPOSITORY = CANONICAL_OWNER + "/" + REPOSITORY_NAME;
export const CANONICAL_REMOTE = "https://github.com/" + CANONICAL_REPOSITORY + ".git";
export const CANONICAL_SOURCE = "https://github.com/" + CANONICAL_REPOSITORY;
export const GHCR_REGISTRY = "ghcr.io";
export const RUNTIME_PACKAGE = "virki-runtime";
export const MIGRATOR_PACKAGE = "virki-migrator";
export const EVIDENCE_PACKAGE = "virki-evidence";
export const RUNTIME_IMAGE = GHCR_REGISTRY + "/" + CANONICAL_OWNER + "/" + RUNTIME_PACKAGE;
export const MIGRATOR_IMAGE = GHCR_REGISTRY + "/" + CANONICAL_OWNER + "/" + MIGRATOR_PACKAGE;
export const EVIDENCE_IMAGE = GHCR_REGISTRY + "/" + CANONICAL_OWNER + "/" + EVIDENCE_PACKAGE;

export function isCanonicalRepository(repository) {
  return repository === CANONICAL_REPOSITORY;
}

export function repositoryIdentityWorkflowOutputs(repository = "") {
  return Object.freeze({
    is_canonical_repository: String(isCanonicalRepository(repository)),
    canonical_repository: CANONICAL_REPOSITORY,
    repository_owner: CANONICAL_OWNER,
    repository_name: REPOSITORY_NAME,
    repository_source: CANONICAL_SOURCE,
    repository_remote: CANONICAL_REMOTE,
    container_registry: GHCR_REGISTRY,
    runtime_package: RUNTIME_PACKAGE,
    migrator_package: MIGRATOR_PACKAGE,
    evidence_package: EVIDENCE_PACKAGE,
    runtime_image: RUNTIME_IMAGE,
    migrator_image: MIGRATOR_IMAGE,
    evidence_image: EVIDENCE_IMAGE,
    ci_workflow: CANONICAL_REPOSITORY + "/.github/workflows/ci.yml",
  });
}
