import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import {
  evaluateProductionDependencies,
  interpretProductionNpmResult,
  npmProductionArguments
} from "./production-dependency-audit.mjs";

const zeroCounts = { info: 0, low: 0, moderate: 0, high: 0, critical: 0, total: 0 };
const cleanAudit = {
  auditReportVersion: 2,
  metadata: { vulnerabilities: zeroCounts },
  vulnerabilities: {}
};
const healthyTree = {
  name: "virki",
  version: "0.1.0",
  dependencies: {
    "@prisma/client": { version: "6.19.3" },
    "next": { version: "16.3.8", dependencies: { "react": { version: "19.2.0" } } }
  }
};
const clone = (value) => JSON.parse(JSON.stringify(value));
const npmResult = (status, body, stderr = "") => ({
  status, stdout: typeof body === "string" ? body : JSON.stringify(body), stderr
});
const goodAudit = () => interpretProductionNpmResult("audit", npmResult(0, cleanAudit));
const goodTree = () => interpretProductionNpmResult("ls", npmResult(0, healthyTree));
const evaluate = (overrides = {}) => evaluateProductionDependencies({
  audit: goodAudit(), tree: goodTree(), requiredClient: true,
  physicalForbidden: [], prismaBinaryFound: false, ...overrides
});

test("Docker production dependency stages contain every declared workspace manifest before npm ci", () => {
  const dockerfile = readFileSync(new URL("../infra/Dockerfile.prod", import.meta.url), "utf8");
  const root = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  const workspaces = root.workspaces.flatMap((pattern) => {
    const directory = pattern.replace(/\/\*$/u, "");
    const lock = JSON.parse(readFileSync(new URL("../package-lock.json", import.meta.url), "utf8"));
    return Object.keys(lock.packages).filter((name) => name.startsWith(`${directory}/`) && name.split("/").length === 2);
  });
  for (const stage of ["build", "production-dependencies"]) {
    const start = dockerfile.indexOf(` AS ${stage}`);
    assert.ok(start >= 0, `Docker stage ${stage} exists`);
    const installs = dockerfile.slice(start).split(/RUN npm ci\b/u)[0];
    for (const workspace of workspaces) {
      assert.ok(installs.includes(`COPY ${workspace}/package*.json ./${workspace}/`),
        `${stage} omits ${workspace} before npm ci`);
    }
  }
  assert.ok(dockerfile.includes(
    "COPY --from=production-dependencies /app/packages/oidc-node/package.json ./packages/oidc-node/package.json"
  ), "final production image must retain the new workspace manifest");
});

test("production image includes hoisted workspace runtime dependencies from the lockfile", () => {
  const lock = JSON.parse(readFileSync(new URL("../package-lock.json", import.meta.url), "utf8"));
  const dockerfile = readFileSync(new URL("../infra/Dockerfile.prod", import.meta.url), "utf8");
  const copyLines = new Set(dockerfile.split(/\r?\n/u).map((line) => line.trim()));
  const nodemailer = lock.packages?.["node_modules/nodemailer"];
  const nestedRuntimePaths = Object.entries(lock.packages ?? {})
    .filter(([name, metadata]) =>
      /^(?:packages|apps)\/[^/]+\/node_modules\//u.test(name) &&
      metadata.dev !== true && metadata.optional !== true && metadata.devOptional !== true)
    .map(([name]) => name.slice(0, name.indexOf("/node_modules/") + "/node_modules".length));

  assert.ok(nodemailer && nodemailer.dev !== true && nodemailer.optional !== true,
    "the lockfile must retain Nodemailer as a production runtime dependency");
  assert.ok(copyLines.has("COPY --from=production-dependencies /app/node_modules ./node_modules"),
    "the final image must copy the root runtime tree where npm hoists Nodemailer");
  const prismaClientAtRoot = Boolean(lock.packages?.["node_modules/@prisma/client"]);
  const prismaClientAtDatabase = Boolean(lock.packages?.["packages/database/node_modules/@prisma/client"]);
  assert.notEqual(prismaClientAtRoot, prismaClientAtDatabase,
    "exactly one Prisma Client install layout must be present in the lockfile");
  const generatedClientSource = prismaClientAtRoot
    ? "node_modules/.prisma"
    : "packages/database/node_modules/.prisma";
  assert.ok(dockerfile.includes(
    `cp -a ${generatedClientSource} /runtime-artifacts/node_modules/.prisma;`
  ), "the build stage must carry the actual generated Prisma client into the root runtime resolution path");
  if (!nestedRuntimePaths.includes("packages/auth/node_modules")) {
    assert.ok(!copyLines.has("COPY --from=production-dependencies /app/packages/auth/node_modules ./packages/auth/node_modules"),
      "the final image must not copy a workspace-local node_modules directory absent from the lockfile");
  }
  for (const nestedPath of new Set(nestedRuntimePaths)) {
    assert.ok(copyLines.has(`COPY --from=production-dependencies /app/${nestedPath} ./${nestedPath}`),
      `${nestedPath} would be missing from the final production image`);
  }
  assert.ok(copyLines.has('RUN node -e \'require.resolve("nodemailer", { paths: ["/app/packages/auth/src"] })\''),
    "the final image must prove SMTP module resolution from the worker source path");
});

test("production lockfile uses Nodemailer with the data URL attachment fix", () => {
  const lock = JSON.parse(readFileSync(new URL("../package-lock.json", import.meta.url), "utf8"));
  const version = lock.packages?.["node_modules/nodemailer"]?.version;
  assert.equal(typeof version, "string", "the production Nodemailer version must be locked");
  const [major, minor, patch] = version.split(".").map(Number);
  assert.ok(major > 10 || (major === 10 && (minor > 6 || (minor === 6 && patch >= 3))),
    `Nodemailer ${version} predates the data URL attachment fix in 10.6.3`);
});

test("committed dependency lock respects global exact-version overrides", () => {
  const manifest = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  const lock = JSON.parse(readFileSync(new URL("../package-lock.json", import.meta.url), "utf8"));
  for (const [name, exactVersion] of Object.entries(manifest.overrides ?? {})) {
    if (typeof exactVersion !== "string") continue;
    const installed = Object.entries(lock.packages ?? {})
      .filter(([packagePath]) => packagePath === `node_modules/${name}` ||
        packagePath.endsWith(`/node_modules/${name}`));
    assert.ok(installed.length > 0, `${name}: the overridden package must exist in the lockfile`);
    for (const [packagePath, metadata] of installed) {
      assert.equal(metadata.version, exactVersion,
        `${name} at ${packagePath}: a stale lockfile will fail npm ls in the production audit`);
    }
  }
});

test("production policy accepts only clean reported results and a present Prisma client", () => {
  const result = evaluate();
  assert.equal(result.status, "passed");
  assert.equal(result.requiredClient, true);
  assert.deepEqual(result.errors, []);
});

test("npm audit distinguishes network/registry errors from vulnerability findings without leaking stderr", () => {
  const marker = "SENSITIVE_TEST_MARKER";
  const execution = interpretProductionNpmResult("audit", npmResult(1, {
    error: { code: "FETCH_ERROR", summary: "fetch SENSITIVE_TEST_MARKER", detail: marker }
  }, marker));
  assert.equal(execution.status, "unavailable");
  assert.equal(execution.reason, "registry-or-network-error");
  const result = evaluate({ audit: execution });
  assert.equal(result.status, "failed");
  assert.match(result.errors.join(" "), /unavailable/i);
  assert.doesNotMatch(result.errors.join(" "), /vulnerabilit/i);
  assert.equal(JSON.stringify(result).includes(marker), false);
  const otherError = interpretProductionNpmResult("audit", npmResult(1, {
    error: { code: "EUSAGE", summary: marker }
  }));
  assert.equal(otherError.reason, "audit-command-error");
});

test("npm audit exit 1 with real findings is reported as vulnerabilities", () => {
  const vulnerable = clone(cleanAudit);
  vulnerable.vulnerabilities.private_test_package = { name: "private_test_package", severity: "high" };
  vulnerable.metadata.vulnerabilities.high = 1;
  vulnerable.metadata.vulnerabilities.total = 1;
  const audit = interpretProductionNpmResult("audit", npmResult(1, vulnerable));
  assert.equal(audit.status, "reported");
  const result = evaluate({ audit });
  assert.equal(result.status, "failed");
  assert.match(result.errors.join(" "), /vulnerabilit/i);
  assert.equal(result.vulnerabilities.high, 1);
  assert.equal(JSON.stringify(result).includes("private_test_package"), false);
});

test("npm audit clean exit 1 or process timeout never permits PASS", () => {
  const cleanError = interpretProductionNpmResult("audit", npmResult(1, cleanAudit));
  assert.equal(cleanError.status, "unavailable");
  assert.equal(evaluate({ audit: cleanError }).status, "failed");
  const timedOut = interpretProductionNpmResult("audit", {
    error: Object.assign(new Error("SENSITIVE_TEST_MARKER"), { code: "ETIMEDOUT" }),
    status: null, stdout: "", stderr: "SENSITIVE_TEST_MARKER"
  });
  assert.equal(timedOut.reason, "process-timeout");
  assert.equal(JSON.stringify(evaluate({ audit: timedOut })).includes("SENSITIVE_TEST_MARKER"), false);
});

test("npm audit clean status 0 accompanied by stderr fails closed without echoing diagnostics", () => {
  const execution = interpretProductionNpmResult("audit", npmResult(0, cleanAudit,
    "SENSITIVE_TEST_MARKER audit endpoint unreachable"));
  assert.equal(execution.status, "unavailable");
  assert.equal(execution.reason, "command-stderr");
  const evaluated = evaluate({ audit: execution });
  assert.equal(evaluated.status, "failed");
  assert.equal(JSON.stringify(evaluated).includes("SENSITIVE_TEST_MARKER"), false);
  assert.doesNotMatch(evaluated.errors.join(" "), /reported one or more vulnerabilities/u);
});

test("npm ls exit 1 with plausible JSON and stderr still fails closed", () => {
  const tree = interpretProductionNpmResult("ls", npmResult(1, healthyTree, "private registry URL"));
  assert.equal(tree.status, "unavailable");
  const result = evaluate({ tree });
  assert.equal(result.status, "failed");
  assert.match(result.errors.join(" "), /npm ls unavailable/i);
  assert.equal(JSON.stringify(result).includes("private registry URL"), false);
  const brokenTree = interpretProductionNpmResult("ls", npmResult(1, {
    ...healthyTree, error: { code: "ELSPROBLEMS", message: "private registry URL" }
  }));
  assert.equal(brokenTree.reason, "invalid-dependency-tree");
  const stderrOnly = interpretProductionNpmResult("ls", npmResult(0, healthyTree, "private registry URL"));
  assert.equal(stderrOnly.status, "unavailable");
  assert.equal(evaluate({ tree: stderrOnly }).status, "failed");
});

test("npm ls rejects malformed, incomplete, and error-bearing JSON trees", () => {
  const cases = [
    [], null, { name: "virki" },
    { ...healthyTree, dependencies: [] },
    { ...healthyTree, dependencies: { react: null } },
    { ...healthyTree, problems: ["missing: private"] },
    { ...healthyTree, dependencies: { react: { invalid: true } } },
    { ...healthyTree, dependencies: { react: { dependencies: [] } } },
    { ...healthyTree, error: { message: "SENSITIVE_TEST_MARKER" } }
  ];
  for (const value of cases) {
    const tree = interpretProductionNpmResult("ls", npmResult(0, value));
    assert.equal(tree.status, "unavailable", JSON.stringify(value));
    assert.equal(evaluate({ tree }).status, "failed");
  }
});

test("audit parser rejects fake version, malformed counts, and inconsistent entries", () => {
  const cases = [
    { ...cleanAudit, auditReportVersion: 1 },
    { ...cleanAudit, vulnerabilities: [] },
    { ...cleanAudit, metadata: { vulnerabilities: { total: 0 } } },
    { ...cleanAudit, metadata: { vulnerabilities: { ...zeroCounts, high: -1 } } },
    { ...cleanAudit, metadata: { vulnerabilities: { ...zeroCounts, low: 1 } } },
    { ...cleanAudit, vulnerabilities: { hidden: { severity: "high" } } },
    { ...cleanAudit, error: { code: "EUNKNOWN" } }
  ];
  for (const value of cases) {
    const audit = interpretProductionNpmResult("audit", npmResult(0, value));
    assert.equal(audit.status, "unavailable", JSON.stringify(value));
    assert.equal(evaluate({ audit }).status, "failed");
  }
});

test("missing Prisma client or physical/tooling tree reachability fail independently", () => {
  assert.match(evaluate({ requiredClient: false }).errors.join(" "), /missing/i);
  const missingFromTree = clone(healthyTree);
  delete missingFromTree.dependencies["@prisma/client"];
  const incomplete = evaluate({ tree: interpretProductionNpmResult("ls", npmResult(0, missingFromTree)) });
  assert.match(incomplete.errors.join(" "), /@prisma\/client is missing/i);
  assert.equal(evaluate({ physicalForbidden: ["@prisma/config"] }).status, "failed");
  assert.equal(evaluate({ prismaBinaryFound: true }).status, "failed");
  const tree = clone(healthyTree);
  tree.dependencies.prisma = { version: "6.19.3" };
  const result = evaluate({ tree: interpretProductionNpmResult("ls", npmResult(0, tree)) });
  assert.equal(result.status, "failed");
  assert.deepEqual(result.forbiddenPackages, ["prisma"]);
});

test("npm ls omitted peer placeholders do not masquerade as installed Prisma CLI", () => {
  const tree = clone(healthyTree);
  tree.dependencies["@prisma/client"].dependencies = {
    prisma: {}, typescript: {}
  };
  const execution = interpretProductionNpmResult("ls", npmResult(0, tree));
  assert.equal(execution.status, "reported");
  assert.equal(evaluate({ tree: execution }).status, "passed");
  const installed = clone(tree);
  installed.dependencies["@prisma/client"].dependencies.prisma = { version: "6.19.3" };
  const result = evaluate({ tree: interpretProductionNpmResult("ls", npmResult(0, installed)) });
  assert.equal(result.status, "failed");
  assert.deepEqual(result.forbiddenPackages, ["prisma"]);
});

test("both npm commands are bounded and real audit is required in the CLI", () => {
  const { audit, ls } = npmProductionArguments();
  assert.deepEqual(audit.slice(0, 2), ["audit", "--omit=dev"]);
  assert.ok(audit.includes("--fetch-retries=0"));
  assert.ok(audit.includes("--fetch-timeout=25000"));
  assert.ok(ls.includes("--all"));
  const source = readFileSync(new URL("./production-dependency-audit.mjs", import.meta.url), "utf8");
  assert.match(source, /timeout:\s*PRODUCTION_NPM_TIMEOUT_MS/u);
  assert.match(source, /const PRODUCTION_NPM_TIMEOUT_MS = 45_000/u);
});

test("locks koa outside GHSA-hmmp-q352-cg4j (Host header validation bypass)", () => {
  const lock = JSON.parse(readFileSync(new URL("../package-lock.json", import.meta.url), "utf8"));
  const [major, minor, patch] = lock.packages["node_modules/koa"].version.split(".").map(Number);
  assert.ok(major > 3 || (major === 3 && (minor > 3 || (minor === 3 && patch >= 1))), "koa must be >= 3.3.1");
});
