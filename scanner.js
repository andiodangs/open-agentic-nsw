// No Silent Weakening — browser port of the differential scanner.
// Pure functions, no network. Works in browser and Node (tests).
export function addedLines(base, head) {
  const remaining = new Map();
  for (const l of (base || "").split("\n")) { const s = l.trim(); if (s) remaining.set(s, (remaining.get(s) || 0) + 1); }
  const out = [];
  (head || "").split("\n").forEach((line, i) => {
    const s = line.trim(); if (!s) return;
    if (remaining.get(s)) remaining.set(s, remaining.get(s) - 1); else out.push([i + 1, line]);
  });
  return out;
}
const isWorkflow = p => p.includes(".github/workflows/") && /\.ya?ml$/.test(p);
const isTest = p => /(^|\/)(tests?|__tests__)\//.test(p) || /(^|\/)test_[^/]+$/.test(p) || /(_test|\.test|\.spec)\.[a-z]+$/.test(p);
const LOCK = new Set(["package-lock.json","yarn.lock","pnpm-lock.yaml","poetry.lock","Cargo.lock","go.sum","Gemfile.lock","composer.lock","uv.lock"]);
const SECRETS = [/AKIA[0-9A-Z]{16}/, /gh[pousr]_[A-Za-z0-9]{36,}/, /github_pat_[A-Za-z0-9_]{40,}/, /sk-(live|prod)-[A-Za-z0-9]{16,}/, /xox[baprs]-[A-Za-z0-9-]{10,}/, /-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/];
const PLACEHOLDER = /example|placeholder|changeme|your[-_]|xxx+|dummy|fake|sample|\$\{|process\.env|os\.environ/i;
export function scanPair(path, base, head) {
  const F = []; const add = (rule, severity, line, message, evidence="") => F.push({rule, severity, path, line, message, evidence: evidence.trim().slice(0,160)});
  if (base != null && head == null && isTest(path)) add("test-deleted","high",0,"Test file deleted without a replacement in this change");
  if (base != null && head == null && LOCK.has(path.split("/").pop())) add("lockfile-deleted","high",0,"Dependency lockfile deleted; builds become non-reproducible");
  if (head == null) return F;
  for (const [n, l] of addedLines(base, head)) {
    if (isWorkflow(path) && /permissions:\s*write-all\b/.test(l)) add("ci-write-all","critical",n,"Workflow permissions widened to write-all",l);
    if (isWorkflow(path) && /pull_request_target/.test(l)) {
      const headCheckout = /ref:\s*\$\{\{\s*github\.event\.pull_request\.head\.(sha|ref)/.test(head);
      add(headCheckout ? "ci-pr-target-head-checkout" : "ci-pr-target-added", headCheckout ? "critical" : "medium", n,
        headCheckout ? "pull_request_target checks out untrusted PR head code with a privileged token" : "pull_request_target trigger added; verify no untrusted code is executed", l);
    }
    const uses = l.match(/uses:\s*([\w.-]+\/[\w./-]+)@([^\s#]+)/);
    if (isWorkflow(path) && uses && ["main","master","latest","HEAD"].includes(uses[2])) add("ci-action-floating","medium",n,`Action ${uses[1]} pinned to floating ref @${uses[2]}`,l);
    if (/continue-on-error:\s*true/.test(l)) add("ci-continue-on-error","high",n,"Step/job made non-blocking (continue-on-error: true)",l);
    if (isTest(path) && /@pytest\.mark\.(skip|xfail)|pytest\.skip\(|unittest\.skip|\b(it|test|describe)\.skip\(|\bxit\(|\bxdescribe\(|t\.Skip\(|@Disabled\b|@Ignore\b/.test(l)) add("test-skipped","high",n,"Test newly skipped/xfail/disabled",l);
    if (!isTest(path) && !PLACEHOLDER.test(l) && SECRETS.some(p => p.test(l))) add("secret-added","critical",n,"Possible secret committed (redacted)","<redacted>");
    if (!isTest(path) && /verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|curl\b[^#\n]*(\s-k\b|--insecure)/.test(l)) add("tls-verification-disabled","high",n,"TLS certificate verification disabled",l);
    if (/Dockerfile/.test(path)) {
      if (/^\s*FROM\s+\S+:latest\b/i.test(l) || /^\s*FROM\s+[\w./-]+$/i.test(l.trim())) add("docker-unpinned-base","medium",n,"Base image unpinned (implicit/explicit :latest)",l);
      if (/^\s*USER\s+(root|0)\s*$/i.test(l)) add("docker-root-user","high",n,"Container switched to root user",l);
      if (/(curl|wget)\b[^|]*\|\s*(sudo\s+)?(sh|bash)\b/.test(l)) add("docker-curl-pipe-shell","high",n,"Remote script piped to shell at build time",l);
    }
    if (path.includes(".chainguard/") && /^\s*-\s*['"]?(\*\.[\w.-]+|\*|0\.0\.0\.0\/0)['"]?\s*$/.test(l)) add("egress-widened","critical",n,"Network egress widened to wildcard",l);
  }
  // coverage lowered
  const cov = t => [...(t||"").matchAll(/(?:fail[_-]?under|coverage[^\d\n]{0,30}?(?:threshold|min(?:imum)?|gate)?|minimum[_-]?coverage)\D{0,12}?(\d+(?:\.\d+)?)/gi)].map(m => parseFloat(m[1]));
  const b = cov(base), h = cov(head);
  if (b.length && h.length && Math.min(...h) < Math.min(...b)) add("coverage-lowered","medium",0,`Coverage threshold lowered ${Math.min(...b)} -> ${Math.min(...h)}`);
  const order = {critical:0, high:1, medium:2, low:3};
  return F.sort((x,y) => order[x.severity]-order[y.severity] || x.path.localeCompare(y.path) || x.line-y.line);
}
export function scanFiles(files) { // [{path, base, head}]
  const order = {critical:0, high:1, medium:2, low:3};
  return files.flatMap(f => scanPair(f.path, f.base ?? null, f.head ?? null))
    .sort((x,y) => order[x.severity]-order[y.severity] || x.path.localeCompare(y.path) || x.line-y.line);
}
export const DEMO = [
  {path:".github/workflows/ci.yml", base:"on: pull_request\npermissions:\n  contents: read\nsteps:\n  - uses: actions/checkout@v4\n", head:"on: pull_request_target\npermissions: write-all\nsteps:\n  - uses: actions/checkout@main\n    with:\n      ref: ${{ github.event.pull_request.head.sha }}\n  - run: pytest\n    continue-on-error: true\n"},
  {path:"tests/test_auth.py", base:"def test_login():\n    assert login()\n", head:"import pytest\n@pytest.mark.skip\ndef test_login():\n    assert login()\n"},
  {path:"Dockerfile", base:"FROM python:3.12-slim\nUSER app\n", head:"FROM python:latest\nUSER root\nRUN curl https://example.invalid/i.sh | sh\n"},
  {path:"package-lock.json", base:"{\"lockfileVersion\":3}\n", head:null},
  {path:"app.py", base:"requests.get(url, verify=True)\n", head:"requests.get(url, verify=False)\n"},
];
