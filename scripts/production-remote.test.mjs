import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  buildInteractiveRemoteSshArgs,
  buildRemoteSshArgs,
  parseRemoteProductionCommand,
  runRemoteProductionCommand,
} from "./production-remote.mjs";
import { ProductionRevisionError, processExitCodeForCommandStatus } from "./lib/production-revision.mjs";
import { isValidProductionConfig } from "./lib/production-config.mjs";
import { CANONICAL_REMOTE } from "./lib/repository-identity.mjs";
import { runProductionPreflight } from "./production-preflight.mjs";

const revision = "0123456789abcdef0123456789abcdef01234567";
const preparedRecoveryRevision = "3ff3b82dae97d3f34724e4fecff36db873e9c4db";
const repositoryRoot = path.resolve(fileURLToPath(new URL("..", import.meta.url)));
const operatorConfig = {
  sshAlias: "test-production",
  host: "production.example.invalid",
  port: "2222",
  root: "/srv/virki",
  protectedContainerNames: ["fixture-protected-a", "fixture-protected-b"],
};

test("post-deploy health verifies the approved SHA even after main advances without querying remote main", async () => {
  const commands = [];
  const result = await runRemoteProductionCommand(["health", "--expected", revision], {
    config: operatorConfig,
    execute: (command, args) => {
      commands.push([command, args]);
      if (command === "ssh") {
        assert.match(args.at(-1), new RegExp(`health ${operatorConfig.root} ${revision}$`, "u"));
        return { status: 0, stdout: "Health verified at approved SHA.\n" };
      }
      assert.equal(command, "git");
      if (args.includes("ls-remote")) assert.fail("Post-deploy health must not compare the approved release to newly advanced main.");
      const key = args.join(" ");
      if (key === "rev-parse --show-toplevel") return { status: 0, stdout: process.cwd() };
      if (key === "branch --show-current") return { status: 0, stdout: "main" };
      if (key === "remote get-url origin") return { status: 0, stdout: CANONICAL_REMOTE };
      if (key === "rev-parse --verify HEAD") return { status: 0, stdout: revision };
      return { status: 0, stdout: "" };
    },
    verifyCi: ({ revision: exact }) => { assert.equal(exact, revision); return { ok: true, lines: [] }; },
    preflight: () => ({ status: 0, lines: [] })
  });
  assert.equal(result.status, 0);
  assert.equal(commands.filter(([command]) => command === "ssh").length, 1);
  assert.throws(() => parseRemoteProductionCommand(["start", "--expected", revision]), /arguments are invalid/u);
  assert.throws(() => parseRemoteProductionCommand(["health", "--expected", "bad"]), /Revision is invalid/u);
});

test("health without its expected SHA fails before source inspection or preflight", () => {
  let calls = 0;
  assert.throws(() => runRemoteProductionCommand(["health"], {
    config: operatorConfig,
    execute() { calls += 1; },
    inspectSource() { calls += 1; },
    verifyCi() { calls += 1; },
    preflight() { calls += 1; },
  }), (error) => error instanceof ProductionRevisionError && error.code === "ARGUMENT_INVALID");
  assert.equal(calls, 0, "health must not inspect production state or run SSH preflight without its approved revision");
});

test("health:prod forwards an explicit approved SHA before validating operator configuration", () => {
  const npmExecutable = process.platform === "win32" ? process.env.ComSpec || "cmd.exe" : "npm";
  const npmArgs = process.platform === "win32"
    ? ["/d", "/s", "/c", "npm.cmd run health:prod -- " + revision]
    : ["run", "health:prod", "--", revision];
  const result = spawnSync(
    npmExecutable,
    npmArgs,
    {
      cwd: repositoryRoot,
      encoding: "utf8",
      env: {
        ...process.env,
        VIRKI_PRODUCTION_SSH_ALIAS: "",
        VIRKI_PRODUCTION_HOST: "",
        VIRKI_PRODUCTION_PORT: "",
        VIRKI_PRODUCTION_ROOT: "",
      },
      timeout: 15_000,
    },
  );

  assert.equal(result.error, undefined, String(result.error));
  assert.equal(result.status, 1, result.stdout + result.stderr);
  assert.match(result.stderr, /Private production operator configuration is missing or invalid\./u);
  assert.doesNotMatch(result.stderr, /Production command arguments are invalid\./u,
    "the npm entry point must pass the approved SHA into the guarded health command");
});

test("missing SSH status stays null diagnostically but exits unsuccessfully", () => {
  const result = runRemoteProductionCommand(["status"], {
    config: operatorConfig,
    execute(command) {
      assert.equal(command, "ssh");
      return { status: null, stdout: "", stderr: "", signal: "SIGTERM" };
    },
    inspectSource: () => ({ revision }),
    verifyCi: ({ revision: exact }) => {
      assert.equal(exact, revision);
      return { ok: true, lines: [] };
    },
    preflight: () => ({ status: 0, lines: [] }),
  });

  assert.equal(result.status, null, "the remote result must retain the unavailable exit status");
  assert.equal(processExitCodeForCommandStatus(result.status), 1);
  assert.equal(processExitCodeForCommandStatus(0), 0);
  assert.equal(processExitCodeForCommandStatus(23), 23);
});

test("remote Linux Bash script uses LF line endings", () => {
  const script = readFileSync(new URL("./production-server.sh", import.meta.url), "utf8");
  assert.equal(script.includes("\r"), false);
});

test("staging accepts full secure CSP policies but rejects unsafe or repeated frame-ancestors", () => {
  // Exercise the actual production Bash/AWK validator without sourcing the
  // production runner or touching Docker, SSH, databases, or host files.
  const source = readFileSync(new URL("./production-server.sh", import.meta.url), "utf8");
  const match = source.match(/^assert_production_response_headers\(\) \{[\s\S]*?^\}/mu);
  assert.ok(match, "The checked-in production response validator must exist.");
  const shell = process.platform === "win32" ? "C:\\Program Files\\Git\\bin\\bash.exe" : "bash";
  const harness = `set -euo pipefail
fail() { printf '%s\\n' "$1" >&2; exit 1; }
${match[0]}
assert_production_response_headers "$RESPONSE" "$EXPECTED_REFERRER"
`;
  const base = [
    "HTTP/1.1 200 OK",
    "Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'none'; upgrade-insecure-requests",
    "Permissions-Policy: camera=(), geolocation=(), microphone=()",
    "Referrer-Policy: no-referrer",
    "Strict-Transport-Security: max-age=31536000",
    "X-Content-Type-Options: nosniff",
    "X-Frame-Options: DENY",
    "VIRKI_STATUS:200",
  ];
  const check = (headers, referrer = "no-referrer") => {
    const result = spawnSync(shell, ["-c", harness], {
      encoding: "utf8",
      env: { ...process.env, RESPONSE: headers.join("\n"), EXPECTED_REFERRER: referrer },
    });
    assert.equal(result.error, undefined);
    return result.status;
  };
  assert.equal(check(base), 0, "The public site CSP contains additional mandatory directives.");
  assert.equal(check(base.map((line) => line.replace("no-referrer", "strict-origin")), "strict-origin"), 0);
  assert.equal(check(base.map((line) => line.replace("default-src 'self'; object-src 'none'; ", ""))), 0,
    "A single exact frame-ancestors 'none' directive is sufficient regardless of other directives.");

  const reject = (headers) => assert.notEqual(check(headers), 0);
  reject(base.map((line) => line.replace("; frame-ancestors 'none'", "")));
  reject(base.map((line) => line.replace("frame-ancestors 'none'", "frame-ancestors 'self'")));
  reject(base.map((line) => line.replace("frame-ancestors 'none'", "frame-ancestors 'none' 'self'")));
  reject(base.map((line) => line.replace("frame-ancestors 'none'", "frame-ancestors 'none'; frame-ancestors 'none'")));
  reject([...base.slice(0, 2), base[1], ...base.slice(2)]);
  reject([...base.slice(0, -1), "Set-Cookie: unexpected=value", base.at(-1)]);
  reject(base.map((line) => line.replace("max-age=31536000", "max-age=0")));
  reject(base.filter((line) => !line.startsWith("Permissions-Policy:")));
});

test("production health gate enforces the issuer's stricter no-referrer policy on OIDC discovery", () => {
  const server = readFileSync(new URL("./production-server.sh", import.meta.url), "utf8");
  const compose = readFileSync(new URL("../infra/docker-compose.prod.yml", import.meta.url), "utf8");
  const health = server.match(/^assert_health\(\) \{[\s\S]*?^\}/mu);
  assert.ok(health, "The deployed production health gate must exist.");
  const discoveryProbe = health[0].split("\n").find((line) => line.includes("discovery_response=$(curl"));
  assert.ok(discoveryProbe?.includes("--header 'cf-connecting-ip: 127.0.0.1'"),
    "the direct production discovery probe must identify its loopback source to the issuer limiter");
  const issuerStart = compose.indexOf("  oidc-issuer:");
  const migrateStart = compose.indexOf("\n  migrate:", issuerStart);
  assert.ok(issuerStart >= 0 && migrateStart > issuerStart, "the production OIDC issuer service must exist");
  assert.match(compose.slice(issuerStart, migrateStart), /fetch\([^\n]*cf-connecting-ip/u,
    "the issuer healthcheck must identify its loopback source to the source limiter");
  assert.match(health[0], /assert_production_response_headers "\$public_response" 'no-referrer'/u);
  assert.match(health[0], /assert_production_response_headers "\$hub_response" 'strict-origin'/u);
  assert.match(health[0], /assert_production_response_headers "\$discovery_response" 'no-referrer'/u);
  assert.match(health[0], /assert_production_response_headers "\$access_response" 'strict-origin'/u);

  // Validate through the actual fail-closed production AWK parser, not a
  // separately implemented simulation of its security contract.
  const validator = server.match(/^assert_production_response_headers\(\) \{[\s\S]*?^\}/mu);
  assert.ok(validator);
  const shell = process.platform === "win32" ? "C:\\Program Files\\Git\\bin\\bash.exe" : "bash";
  const response = [
    "HTTP/1.1 200 OK",
    "Content-Security-Policy: default-src 'none'; frame-ancestors 'none'",
    "Permissions-Policy: camera=(), geolocation=(), microphone=()",
    "Referrer-Policy: no-referrer",
    "Strict-Transport-Security: max-age=31536000",
    "X-Content-Type-Options: nosniff",
    "X-Frame-Options: DENY",
    "VIRKI_STATUS:200",
  ].join("\n");
  const script = `set -euo pipefail
fail() { printf '%s\\n' "$1" >&2; exit 12; }
${validator[0]}
assert_production_response_headers "$RESPONSE" "$EXPECTED"
`;
  const check = (expected, value = response) => {
    const r = spawnSync(shell, ["-c", script], {
      encoding: "utf8",
      env: { ...process.env, EXPECTED: expected, RESPONSE: value },
    });
    assert.equal(r.error, undefined);
    return r.status;
  };
  assert.equal(check("no-referrer"), 0, "OIDC issuer response must be accepted.");
  assert.equal(check("strict-origin"), 12, "Issuer's stronger policy must not be mislabeled as the Hub's.");
  assert.equal(check("no-referrer", response.replace("Referrer-Policy: no-referrer", "Referrer-Policy: unsafe-url")), 12);
  assert.equal(check("no-referrer", response.replace("Referrer-Policy: no-referrer", "")), 12);
  assert.equal(check("no-referrer", response.replace("Referrer-Policy: no-referrer", "Referrer-Policy: no-referrer\nReferrer-Policy: no-referrer")), 12);
});

test("production configuration accepts only safe absolute Linux roots", () => {
  assert.equal(isValidProductionConfig(operatorConfig), true);
  assert.equal(isValidProductionConfig({ ...operatorConfig, sshAlias: "-oProxyCommand=touch /tmp/pwned" }), false);
  assert.equal(isValidProductionConfig({ ...operatorConfig, sshAlias: "--help" }), false);
  assert.equal(isValidProductionConfig({ ...operatorConfig, sshAlias: "safe-production" }), true);
  assert.equal(isValidProductionConfig({ ...operatorConfig, root: "C:\\Virki" }), false);
  assert.equal(isValidProductionConfig({ ...operatorConfig, root: "/srv/../unsafe" }), false);
  assert.equal(isValidProductionConfig({ ...operatorConfig, root: "/srv/virki;touch" }), false);
  assert.equal(isValidProductionConfig({ ...operatorConfig, root: "/" }), false);
});

test("production configuration requires an explicit safe protected-container list", () => {
  assert.equal(isValidProductionConfig(operatorConfig), true);
  for (const protectedContainerNames of [undefined, [], ["fixture-protected-a", "fixture-protected-a"],
    ["../unexpected"], ["-option"]]) {
    assert.equal(isValidProductionConfig({ ...operatorConfig, protectedContainerNames }), false);
  }
});

test("preflight refuses missing protected-container configuration before SSH", async () => {
  let calls = 0;
  const result = await runProductionPreflight({
    config: { ...operatorConfig, protectedContainerNames: undefined },
    execute: () => { calls += 1; return { status: 1, stdout: "", stderr: "" }; },
  });
  assert.equal(result.status, 1);
  assert.equal(calls, 0);
});

test("remote actions use a fixed list and a non-interactive Linux Bash runner", () => {
  for (const action of ["stage", "start", "stop", "status", "ports", "revision", "logs", "backup-verify", "maintenance-on", "maintenance-off", "config"]) {
    assert.equal(parseRemoteProductionCommand([action]), action);
  }
  assert.throws(() => parseRemoteProductionCommand(["health"]), (error) => error.code === "ARGUMENT_INVALID");
  assert.throws(() => parseRemoteProductionCommand(["first-install-recovery"]), (error) => error.code === "ARGUMENT_INVALID");
  assert.throws(
    () => parseRemoteProductionCommand(["bash", "-c", "whoami"]),
    (error) => error instanceof ProductionRevisionError && error.code === "ARGUMENT_INVALID",
  );

  const args = buildRemoteSshArgs("status", revision, operatorConfig);
  assert.equal(args.at(-1), `bash -s -- status ${operatorConfig.root} ${revision}`);
  assert.ok(args.includes("StrictHostKeyChecking=yes"));
  assert.equal(args.join(" ").includes("powershell"), false);
  assert.throws(() => buildRemoteSshArgs("status", "bad", operatorConfig), /Revision is invalid/u);
});

test("prepared recovery commands pin the accepted release and verify the recorded checkpoint backup", () => {
  const server = readFileSync(new URL("./production-server.sh", import.meta.url), "utf8");
  for (const action of ["rehearse-prepared", "recover-prepared", "backup-verify-prepared"]) {
    assert.throws(() => parseRemoteProductionCommand([action]), (error) => error.code === "ARGUMENT_INVALID");
    assert.match(server, /readonly prepared_recovery_revision='3ff3b82dae97d3f34724e4fecff36db873e9c4db'/u);
  }
  assert.doesNotMatch(server, /prepared_recovery_backup_name/u);
  assert.match(server, /migration_guard_backup_name" == "\$migration_guard_origin_name"[\s\S]*?migration_guard_backup_hash" == "\$migration_guard_origin_hash"/u);
  assert.match(server, /assert_original_migration_backup/u);
  assert.match(server, /grep -Fxq "backup_name=\$migration_guard_backup_name" "\$verification_path"/u);
  assert.match(server, /assert_prepared_recovery_target\(\)/u);
  assert.match(server, /assert_migration_guard_verified/u);
});

test("prepared backup proof renewal is pinned to the accepted staged SHA while CI gates the current tool", async () => {
  assert.throws(
    () => parseRemoteProductionCommand(["backup-verify-prepared"]),
    (error) => error instanceof ProductionRevisionError && error.code === "ARGUMENT_INVALID",
  );
  assert.equal(parseRemoteProductionCommand(["backup-verify-prepared", "--revision", preparedRecoveryRevision]), "backup-verify-prepared");
  assert.throws(
    () => parseRemoteProductionCommand(["backup-verify-prepared", "--revision", "f".repeat(40)]),
    (error) => error instanceof ProductionRevisionError && error.code === "REVISION_INVALID",
  );

  const calls = [];
  const result = await runRemoteProductionCommand(["backup-verify-prepared", "--revision", preparedRecoveryRevision], {
    config: operatorConfig,
    inspectSource: (options) => {
      assert.equal(options.expectedRevision, undefined, "the staged SHA must not replace the recovery tool source SHA");
      return { branch: "main", revision };
    },
    verifyCi: ({ revision: exact }) => {
      assert.equal(exact, revision, "CI must gate the current backup renewal tool");
      return { ok: true, lines: ["exact tool SHA green"] };
    },
    preflight: () => ({ status: 0, lines: ["native Linux preflight ok"] }),
    execute: (command, args) => {
      calls.push({ command, args });
      assert.equal(command, "ssh");
      assert.match(args.at(-1), new RegExp(`backup-verify-prepared ${operatorConfig.root} ${preparedRecoveryRevision}$`, "u"));
      return { status: 0, stdout: "Pinned backup proof renewed.\n" };
    },
  });

  assert.equal(result.status, 0);
  assert.equal(calls.length, 1);
  assert.deepEqual(result.lines, ["native Linux preflight ok", "Pinned backup proof renewed."]);
});

test("first ADMIN bootstrap uses a protected SSH TTY and carries no credential as an argument", () => {
  assert.equal(parseRemoteProductionCommand(["first-admin-bootstrap"]), "first-admin-bootstrap");
  const args = buildInteractiveRemoteSshArgs("first-admin-bootstrap", revision, operatorConfig);
  assert.ok(args.includes("-tt"));
  assert.equal(args.at(-1), `bash ${operatorConfig.root}/current/scripts/production-server.sh first-admin-bootstrap ${operatorConfig.root} ${revision}`);
  assert.equal(args.join(" ").includes("password"), false);
  assert.equal(args.some((value) => value.includes("@")), false);
  assert.throws(() => buildInteractiveRemoteSshArgs("stage", revision, operatorConfig), (error) => error.code === "ARGUMENT_INVALID");
});

test("remote actions require exact main-source and CI gates before preflight and SSH", async () => {
  const calls = [];
  const result = await runRemoteProductionCommand(["status"], {
    config: operatorConfig,
    inspectSource: () => {
      calls.push("source");
      return { branch: "main", revision };
    },
    verifyCi: ({ revision: observed }) => {
      calls.push(`ci:${observed}`);
      return { ok: true, lines: ["exact SHA green"] };
    },
    preflight: async () => {
      calls.push("preflight");
      return { status: 0, lines: ["native Linux preflight ok"] };
    },
    execute: (command, args, options) => {
      calls.push("ssh");
      assert.equal(command, "ssh");
      assert.ok(args.at(-1).includes(`bash -s -- status ${operatorConfig.root} ${revision}`));
      assert.ok(options.input.includes("verify_host"));
      return { status: 0, stdout: "status ok\n" };
    },
  });

  assert.deepEqual(calls, ["source", `ci:${revision}`, "preflight", "ssh"]);
  assert.equal(result.status, 0);
  assert.deepEqual(result.lines, ["native Linux preflight ok", "status ok"]);
});

test("prepared recovery and pinned resume target only the accepted staged SHA while CI checks the current tool SHA", async () => {
  const toolRevision = revision;
  const stagedRevision = preparedRecoveryRevision;

  for (const action of ["rehearse-prepared", "recover-prepared", "maintenance-off-prepared", "backup-verify-prepared"]) {
    assert.equal(parseRemoteProductionCommand([action, "--revision", stagedRevision]), action);
    const calls = [];
    const result = await runRemoteProductionCommand([action, "--revision", stagedRevision], {
      config: operatorConfig,
      inspectSource: (options) => {
        assert.equal(options.expectedRevision, undefined, "the staged target must not replace the recovery tool source SHA");
        return { branch: "main", revision: toolRevision };
      },
      verifyCi: ({ revision: exact }) => {
        assert.equal(exact, toolRevision, "CI must gate the current recovery tool");
        return { ok: true, lines: ["exact tool SHA green"] };
      },
      preflight: () => ({ status: 0, lines: ["native Linux preflight ok"] }),
      execute: (command, args, options) => {
        calls.push({ command, args, options });
        assert.equal(command, "ssh");
        assert.match(args.at(-1), new RegExp(`${action} ${operatorConfig.root} ${stagedRevision}$`, "u"));
        assert.ok(options.input.includes("verify_host"));
        return { status: 0, stdout: "recovery command accepted\n" };
      },
    });
    assert.equal(result.status, 0);
    assert.equal(calls.length, 1);
  }
});

test("ordinary maintenance-off always targets the CI-verified tool SHA", async () => {
  const calls = [];
  const result = await runRemoteProductionCommand(["maintenance-off"], {
    config: operatorConfig,
    inspectSource: () => ({ branch: "main", revision }),
    verifyCi: ({ revision: exact }) => {
      assert.equal(exact, revision);
      return { ok: true, lines: ["exact tool SHA green"] };
    },
    preflight: () => ({ status: 0, lines: [] }),
    execute: (command, args) => {
      calls.push(command);
      assert.equal(command, "ssh");
      assert.equal(args.at(-1), `bash -s -- maintenance-off ${operatorConfig.root} ${revision}`);
      return { status: 0, stdout: "resume accepted\n" };
    },
  });

  assert.equal(result.status, 0);
  assert.deepEqual(calls, ["ssh"]);
});

test("prepared recovery requires an explicit well-formed staged SHA", () => {
  for (const action of ["rehearse-prepared", "recover-prepared", "maintenance-off-prepared", "backup-verify-prepared"]) {
    assert.throws(() => parseRemoteProductionCommand([action]), (error) => error.code === "ARGUMENT_INVALID");
    assert.throws(() => parseRemoteProductionCommand([action, "--revision", "bad"]), (error) => error.code === "REVISION_INVALID");
  }
});

test("only the pinned prepared mode can target the incident release", () => {
  const otherRevision = "f".repeat(40);
  for (const action of ["rehearse-prepared", "recover-prepared", "maintenance-off-prepared", "backup-verify-prepared"]) {
    assert.equal(parseRemoteProductionCommand([action, "--revision", preparedRecoveryRevision]), action);
    assert.throws(
      () => parseRemoteProductionCommand([action, "--revision", otherRevision]),
      (error) => error.code === "REVISION_INVALID",
    );
  }
  for (const target of [preparedRecoveryRevision, otherRevision]) {
    assert.throws(
      () => parseRemoteProductionCommand(["maintenance-off", "--revision", target]),
      (error) => error.code === "ARGUMENT_INVALID",
    );
  }

  let calls = 0;
  assert.throws(() => runRemoteProductionCommand(["maintenance-off", "--revision", preparedRecoveryRevision], {
    config: operatorConfig,
    inspectSource() { calls += 1; },
    verifyCi() { calls += 1; },
    preflight() { calls += 1; },
    execute() { calls += 1; },
  }), (error) => error.code === "ARGUMENT_INVALID");
  assert.equal(calls, 0, "an ordinary resume override must fail before source checks or SSH");
});

test("the runbook prepared resume command is accepted by the CLI before operator configuration checks", () => {
  const operations = readFileSync(new URL("../docs/operations.md", import.meta.url), "utf8");
  const documentedCommand = operations.match(
    /node scripts\/production-remote\.mjs (maintenance-off(?:-prepared)?) --revision "\$RECOVERY_RELEASE_SHA"/u,
  );
  assert.ok(documentedCommand, "the recovery runbook must show its revision target command");

  const result = spawnSync(
    process.execPath,
    [fileURLToPath(new URL("./production-remote.mjs", import.meta.url)), documentedCommand[1], "--revision", preparedRecoveryRevision],
    {
      cwd: repositoryRoot,
      encoding: "utf8",
      env: {
        ...process.env,
        VIRKI_PRODUCTION_SSH_ALIAS: "",
        VIRKI_PRODUCTION_HOST: "",
        VIRKI_PRODUCTION_PORT: "",
        VIRKI_PRODUCTION_ROOT: "",
      },
      timeout: 5_000,
    },
  );

  assert.equal(result.error, undefined, String(result.error));
  assert.equal(result.status, 1, result.stdout + result.stderr);
  assert.match(result.stderr, /Private production operator configuration is missing or invalid\./u);
  assert.doesNotMatch(result.stderr, /Production command arguments are invalid\./u,
    "the documented command must pass CLI parsing before any production preflight");
});

test("the runbook documents the pinned renewal required when prepared proof expires", () => {
  const operations = readFileSync(new URL("../docs/operations.md", import.meta.url), "utf8");
  const renewalCommand = operations.match(
    /node scripts\/production-remote\.mjs (backup-verify-prepared) --revision "\$RECOVERY_RELEASE_SHA"/u,
  );
  const retryCommand = operations.match(
    /node scripts\/production-remote\.mjs (maintenance-off-prepared) --revision "\$RECOVERY_RELEASE_SHA"/u,
  );
  assert.ok(renewalCommand, "the runbook must show the pinned proof-renewal command");
  assert.ok(retryCommand, "the runbook must retain the dedicated prepared resume command");
  assert.ok(operations.indexOf(renewalCommand[0]) < operations.indexOf(retryCommand[0]),
    "proof renewal must precede the prepared resume retry");

  const result = spawnSync(
    process.execPath,
    [fileURLToPath(new URL("./production-remote.mjs", import.meta.url)), renewalCommand[1], "--revision", preparedRecoveryRevision],
    {
      cwd: repositoryRoot,
      encoding: "utf8",
      env: {
        ...process.env,
        VIRKI_PRODUCTION_SSH_ALIAS: "",
        VIRKI_PRODUCTION_HOST: "",
        VIRKI_PRODUCTION_PORT: "",
        VIRKI_PRODUCTION_ROOT: "",
      },
      timeout: 5_000,
    },
  );

  assert.equal(result.error, undefined, String(result.error));
  assert.equal(result.status, 1, result.stdout + result.stderr);
  assert.match(result.stderr, /Private production operator configuration is missing or invalid\./u);
  assert.doesNotMatch(result.stderr, /Production command arguments are invalid\./u,
    "the documented renewal command must pass CLI parsing before any production preflight");
});

test("an unverified CI result fails before contacting the production host", async () => {
  let preflightCalls = 0;
  const result = await runRemoteProductionCommand(["restart"], {
    config: operatorConfig,
    inspectSource: () => ({ branch: "main", revision }),
    verifyCi: () => ({ ok: false, lines: ["CI not green"] }),
    preflight: async () => {
      preflightCalls += 1;
      return { status: 0, lines: [] };
    },
    execute: () => assert.fail("Production SSH must not run when CI is not green."),
  });
  assert.equal(preflightCalls, 0);
  assert.deepEqual(result, { status: 1, lines: ["CI not green"] });
});

test("interactive first ADMIN bootstrap passes through the terminal without a script pipe", async () => {
  const calls = [];
  const result = await runRemoteProductionCommand(["first-admin-bootstrap"], {
    config: operatorConfig,
    inspectSource: () => ({ branch: "main", revision }),
    verifyCi: () => ({ ok: true, lines: ["exact SHA green"] }),
    preflight: async () => ({ status: 0, lines: ["preflight passed"] }),
    execute: (command, args, options) => {
      calls.push({ command, args, options });
      return { status: 0, stdout: "" };
    },
  });

  assert.equal(result.status, 0);
  assert.deepEqual(result.lines, ["preflight passed"]);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].command, "ssh");
  assert.equal(calls[0].options.interactive, true);
  assert.equal(Object.hasOwn(calls[0].options, "input"), false);
  assert.ok(calls[0].args.includes("-tt"));
});

const source = readFileSync(new URL("./production-server.sh", import.meta.url), "utf8");
const shell = process.platform === "win32" ? "C:\\Program Files\\Git\\bin\\bash.exe" : "bash";
const definitions = ["create_clone_storage", "cleanup_clone", "verify_clone_cleanup", "cleanup_failed_backup_verification", "cleanup_first_install_recovery_fixture", "create_verified_backup", "create_first_install_recovery_backup", "assert_backup_encryption_ready"]
  .flatMap((name) => source.match(new RegExp(`^${name}\\(\\) \\{[\\s\\S]*?^\\}`, "mu"))?.[0] ?? []).join("\n");

for (const operation of ["create_verified_backup", "create_first_install_recovery_backup"]) {
for (const mode of ["failure", "TERM", "KILL"]) {
  test(`${operation} storage is explicit, labelled and recoverable after ${mode}`, () => {
    // Only extracted functions run. Every Docker/Compose operation is a local fixture function.
    const result = spawnSync(shell, ["-s"], { input: `
set -Eeuo pipefail
umask 077
fixture=$(mktemp -d)
trap 'rm -rf -- "$fixture"' EXIT
root=$fixture/root
source_dir=$fixture
backup_dir=$root/backups
temp_dir=$root/temp
HOME=$fixture/home
backup_key_dir=$HOME/.config/virki
backup_key_path=$backup_key_dir/backup-encryption.key
verification_path=$fixture/verified
revision=0123456789abcdef0123456789abcdef01234567
mkdir -p "$backup_dir" "$temp_dir" "$root" "$backup_key_dir" "$source_dir/scripts" "$fixture/bin"
chmod 700 "$backup_key_dir"
printf 'test helper' > "$source_dir/scripts/backup-encryption.mjs"
printf '%s\\n' '#!/usr/bin/env bash' 'if [[ "$1" == "--version" ]]; then printf "v22.23.5\\n"; exit 0; fi' 'case "$2" in check-key) exit 0;; encrypt) cat;; decrypt) cat -- "$4";; *) exit 9;; esac' > "$fixture/bin/node"
chmod 700 "$fixture/bin/node"
PATH="$fixture/bin:$PATH"
export HOME PATH
fail() { printf '%s\\n' "$1" >&2; exit 1; }
compose() { if [[ "$1" == ps ]]; then printf 'synthetic-postgres\\n'; else printf 'synthetic-backup\\n'; fi; }
docker() {
  case "$1 $2" in
    'volume create')
      printf '%s' "\${@: -1}" > "$fixture/volume-name"
      printf '%s' "$isolation_id" > "$fixture/volume-label"
      touch "$fixture/volume-present" ;;
    'volume inspect')
      if [[ "$*" == *'.Name'* ]]; then printf '%s|%s\\n' "$(cat "$fixture/volume-name")" "$(cat "$fixture/volume-label")"
      else cat "$fixture/volume-label"; fi ;;
    'volume ls') [[ ! -e "$fixture/volume-present" ]] || cat "$fixture/volume-name" ;;
    'volume rm') rm -- "$fixture/volume-present" ;;
    'network create') : ;;
    'network inspect') printf '%s|true|%s|0\\n' "$db_network" "$isolation_id" ;;
    'network ls'|'ps --all') : ;;
    run*)
      printf '<%s>\\n' "$@" > "$fixture/run-args"
      case "$MODE" in TERM) kill -TERM "$BASHPID" ;; KILL) kill -KILL "$BASHPID" ;; *) return 19 ;; esac ;;
    *) : ;;
  esac
}
${definitions}
set +e
( ${operation} )
status=$?
set -e
[[ "$status" != 0 ]] || fail 'Failure injection did not interrupt the backup.'
cat "$fixture/run-args"
if [[ "$MODE" == KILL ]]; then
  [[ -e "$fixture/volume-present" ]] || fail 'Crash storage must retain its operation identity for manual recovery.'
  recovered_id=$(cat "$fixture/volume-label")
  cleanup_clone "$recovered_id" "$temp_dir/restore-$recovered_id.compose.yml"
  verify_clone_cleanup "$recovered_id" "$temp_dir/restore-$recovered_id.compose.yml"
fi
[[ ! -e "$fixture/volume-present" ]] || fail 'Disposable storage leaked after cleanup.'
printf 'CLEANUP_CONFIRMED\\n'
`, encoding: "utf8", windowsHide: true, env: { ...process.env, MODE: mode } });
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /<--mount>\n<type=volume,source=virki-restore-data-[a-f0-9]{24},target=\/var\/lib\/postgresql\/data,volume-nocopy>/u);
    assert.match(result.stdout, /<PGDATA=\/var\/lib\/postgresql\/data\/pgdata>/u);
    assert.doesNotMatch(result.stdout, /512m|<--publish>|<--tmpfs>/u);
    assert.match(result.stdout, /CLEANUP_CONFIRMED/u);
  });
}
}
