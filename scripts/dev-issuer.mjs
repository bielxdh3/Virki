import { spawn } from "node:child_process";

const issuerDatabaseUrl = process.env.ISSUER_DATABASE_URL;
if (!issuerDatabaseUrl?.trim()) {
  console.error("ISSUER_DATABASE_URL must be set for direct development of the OIDC issuer.");
  process.exitCode = 1;
} else if (!process.env.npm_execpath) {
  console.error("npm_execpath must be set to start the direct development OIDC issuer.");
  process.exitCode = 1;
} else {
  const child = spawn(process.env.npm_node_execpath || process.execPath, [
    process.env.npm_execpath,
    "run",
    "start",
    "--workspace",
    "@virki/issuer"
  ], {
    cwd: process.cwd(),
    env: { ...process.env, DATABASE_URL: issuerDatabaseUrl },
    stdio: "inherit",
    windowsHide: true
  });

  for (const signal of ["SIGINT", "SIGTERM"]) {
    process.once(signal, () => child.kill(signal));
  }

  child.once("error", () => {
    console.error("Failed to start the direct development OIDC issuer.");
    process.exitCode = 1;
  });
  child.once("exit", (code, signal) => {
    process.exitCode = code ?? (signal === "SIGINT" ? 130 : 1);
  });
}
