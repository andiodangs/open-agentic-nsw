// Open Agentic Web runtime (MVP profile 0.3): loads agent-manifest.json,
// validates the network, runs guardian -> scanner -> explainer in-browser.
// Deterministic by default; optional BYOK explainer (key never leaves browser
// except to the visitor-selected router).
import { scanFiles } from "./scanner.js";
const FIXES = {
  "ci-write-all": "Restore least-privilege permissions (contents: read) and grant write only to the job that needs it.",
  "ci-pr-target-head-checkout": "Never check out PR head code under pull_request_target; use pull_request or check out the base ref.",
  "ci-action-floating": "Pin the action to a full commit SHA.",
  "ci-continue-on-error": "Remove continue-on-error so the check can fail the build again.",
  "test-skipped": "Un-skip the test or replace it with an equivalent test; say why in the PR if deliberate.",
  "test-deleted": "Restore the test file or its replacement.",
  "lockfile-deleted": "Restore the lockfile so builds stay reproducible.",
  "secret-added": "Revoke the secret, remove it from history, load it from the environment.",
  "tls-verification-disabled": "Re-enable certificate verification; fix the CA chain instead.",
  "docker-root-user": "Run as a non-root USER.",
  "docker-unpinned-base": "Pin the base image to a version tag or digest.",
  "docker-curl-pipe-shell": "Download, verify a checksum, then execute — never pipe remote code to a shell.",
  "coverage-lowered": "Restore the coverage gate, or approve the drop explicitly in the PR.",
  "egress-widened": "List exact egress hosts; never a wildcard.",
};
export function validateNetwork(net) {
  if (!net || !Array.isArray(net.tools) || !net.tools.length) throw new Error("network has no agents");
  const names = net.tools.map(t => t.name);
  if (new Set(names).size !== names.length) throw new Error("duplicate agent names");
  const front = net.metadata?.front_man;
  if (!names.includes(front)) throw new Error("invalid front agent: " + front);
  for (const t of net.tools) for (const dep of t.tools || [])
    if (!names.includes(dep) && !/^https?:\/\//.test(dep)) throw new Error(`agent ${t.name} references missing agent ${dep}`);
  return { front, agents: names };
}
export async function loadNetwork(base = "./agents/") {
  const manifest = await (await fetch(base + "agent-manifest.json")).json();
  const entry = manifest.networks.find(n => n.name === "no-silent-weakening");
  if (!entry) throw new Error("network not in manifest");
  const net = await (await fetch(new URL(entry.hocon, new URL(base, location.href)))).json();
  validateNetwork(net);
  return { manifest, net };
}
export function runGuardian(files, { byok = null } = {}) {
  const started = Date.now();
  const findings = scanFiles(files).map(f => ({ ...f, fix: FIXES[f.rule] || "Restore the protection or approve the weakening explicitly." }));
  return {
    verdict: findings.length ? "WEAKENED" : "NO WEAKENING FOUND",
    findings,
    agents_run: ["guardian", "scanner", "explainer"],
    explainer_mode: byok ? "byok" : "deterministic",
    limits: "Line-based heuristics over the rules checked; not a substitute for review or SAST.",
    elapsed_ms: Date.now() - started,
  };
}
export async function explainWithByok(findings, { router, model, key }) {
  if (!key) throw new Error("BYOK key required for model explanation");
  const res = await fetch(router.replace(/\/$/, "") + "/chat/completions", {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: "Bearer " + key },
    body: JSON.stringify({ model, messages: [{ role: "user", content: "Explain these security weakenings plainly with minimal fixes:\n" + JSON.stringify(findings) }] }),
  });
  if (!res.ok) throw new Error("router error " + res.status);
  return (await res.json()).choices[0].message.content;
}
