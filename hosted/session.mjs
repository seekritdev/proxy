// Run on the trusted launcher. The generated files are the only inputs a workload needs.
import { X509Certificate } from "node:crypto";
import { mkdir, readFile, rmdir, unlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { getCACertificates } from "node:tls";

const [command, directory, ...extra] = process.argv.slice(2);
const origin = new URL(process.env.SEEKRIT_HOSTED_ORIGIN || "https://egress.seekrit.dev");
const passwordPattern = /^skp_[A-Za-z0-9_-]{43}$/;

async function revoke(password) {
  const response = await fetch(new URL("/v1/session", origin), {
    method: "DELETE",
    headers: { Authorization: `Bearer ${password}` },
    redirect: "error",
    signal: AbortSignal.timeout(15000),
  });
  if (response.status !== 204 && response.status !== 401) {
    throw new Error(`could not revoke session (HTTP ${response.status})`);
  }
}

async function create() {
  const { SEEKRIT_TOKEN: token, SEEKRIT_ORG_ID: orgId, SEEKRIT_AGENT_ID: agentId,
    SEEKRIT_SIGNER_THUMBPRINT: signerThumbprint } = process.env;
  if (!token || !orgId || !agentId || !signerThumbprint) {
    throw new Error("set SEEKRIT_TOKEN, SEEKRIT_ORG_ID, SEEKRIT_AGENT_ID and SEEKRIT_SIGNER_THUMBPRINT");
  }
  await mkdir(directory, { mode: 0o700 });
  let password;
  try {
    const response = await fetch(new URL("/v1/sessions", origin), {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ orgId, agentId, signerThumbprint }),
      redirect: "error",
      signal: AbortSignal.timeout(30000),
    });
    if (response.status !== 201) throw new Error(`session registration failed (HTTP ${response.status})`);
    const session = await response.json();
    if (!passwordPattern.test(session.proxyPassword)) throw new Error("invalid session password");
    password = session.proxyPassword;
    const ca = new X509Certificate(session.caCertificate);
    if (!ca.ca) throw new Error("invalid session CA");
    const proxy = new URL(origin);
    proxy.username = "agent";
    proxy.password = password;
    // Some TLS stacks replace their trust bundle. Include the launcher's default public roots
    // so they can still authenticate the outer proxy and other normally trusted endpoints.
    await writeFile(join(directory, "ca.pem"), [ca.toString(), ...getCACertificates("default")].join("\n"), {
      mode: 0o600, flag: "wx",
    });
    await writeFile(join(directory, "proxy.env"), `HTTPS_PROXY=${proxy.href}\nhttps_proxy=${proxy.href}\n`, {
      mode: 0o600, flag: "wx",
    });
    console.log(`Created proxy.env and ca.pem. Session expires ${new Date(session.expiresAt * 1000).toISOString()}.`);
  } catch (error) {
    if (password) await revoke(password).catch(() => {});
    await Promise.allSettled(["ca.pem", "proxy.env"].map((name) => unlink(join(directory, name))));
    await rmdir(directory);
    throw error;
  }
}

async function main() {
  if (!directory || extra.length || !["create", "revoke"].includes(command)) {
    throw new Error("usage: node hosted/session.mjs <create|revoke> <session-directory>");
  }
  if (origin.protocol !== "https:" || origin.username || origin.password || origin.search || origin.hash || origin.pathname !== "/") {
    throw new Error("SEEKRIT_HOSTED_ORIGIN must be a bare HTTPS origin");
  }
  if (command === "create") return create();
  const config = await readFile(join(directory, "proxy.env"), "utf8");
  const proxy = new URL(/^HTTPS_PROXY=(.+)$/m.exec(config)?.[1] ?? "");
  if (proxy.origin !== origin.origin || proxy.username !== "agent" || !passwordPattern.test(proxy.password)) {
    throw new Error("session directory does not belong to the configured hosted origin");
  }
  await revoke(proxy.password);
  console.log("Proxy session revoked or already expired.");
}

main().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
