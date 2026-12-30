# No Silent Weakening — an Open Agentic Website

**Agents that catch the security protections a change quietly removes.**

Coding agents and tired humans rarely delete a security control on purpose.
They do it as a side effect of "making CI green": skip the flaky test, lower
the coverage gate, add `continue-on-error: true`, widen workflow permissions
to `write-all`, unpin an action to `@main`, switch the Dockerfile back to
`root`/`latest`, drop the lockfile, disable TLS verification. Each diff looks
small. The protection is gone.

This site publishes that guardrail as an **open agentic website** (MVP
profile 0.3): a public, data-only agent network any browser — or any other
agentic website — can load and run.

## The agent network

`guardian → scanner → explainer`

- **guardian** (front agent) receives base/head file pairs and returns a verdict.
- **scanner** is a deterministic differential scanner (browser port of the
  No Silent Weakening Python scanner): it reports only what got *weaker*
  versus base, with rule, severity, file and line. Pre-existing issues are
  not re-flagged; improvements never fail; secrets are redacted.
- **explainer** gives a plain-language risk and the minimal fix per finding.
  Deterministic by default — no key needed. Optional BYOK: bring an
  OpenAI-compatible router/model/key; the key stays in your browser and is
  sent only to the router you selected.

## Published artifacts (spec conformance)

| Artifact | Path |
|---|---|
| Agent manifest | `agents/agent-manifest.json` (name, `front_man`, `hocon`, peer policy, router metadata) |
| Network definition | `agents/no-silent-weakening.network.json` (resolved JSON, Neuro SAN data model) |
| Peer link map | `agents/links.json` |
| Browser runtime | `runtime.js` (validates the network, runs the graph, bounded + deterministic) |
| Interface | `index.html` (demo change, clean change, paste-your-own pair, optional BYOK) |
| CORS | `_headers` serves `agents/*` with `Access-Control-Allow-Origin: *` |

Peer reference: `https://<host>/agents/no-silent-weakening` — a caller
runtime fetches `agents/agent-manifest.json`, selects the exact network,
validates it, and runs it in the caller's browser. Private context is
deny-by-default; no peer origin is contacted without explicit consent.

## Run locally

```sh
python3 -m http.server 8000   # then open http://localhost:8000
node tests/test.mjs           # 8 tests
```

Deploy anywhere static (GitHub Pages, Netlify, Cloudflare Pages): publish
this folder as-is over HTTPS.

## Honest limits

Line-based heuristics, not a full YAML/AST parser; a determined obfuscation
can evade it. It is a guardrail against accidents and agent side-effects,
not a substitute for review or SAST. Intentional weakening is allowed —
silently is not: say so in the PR and get that line approved.

## License

MIT. Built for the Open Agentic Web Challenge (Cognizant × MIT NANDA ×
Mozilla Otari × AWS). Deadline 11 Jan 2027 16:00 UTC.
