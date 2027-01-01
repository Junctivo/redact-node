# AGENTS.md — repo conventions for @junctivo/redact

`@junctivo/redact` is the **structured-first request/response redaction engine** used by
the Junctivo certification platform at two enforcement points: the capture gateway (cert
path) and inside a provider's own process via the Junctivo SDK (prod path) — "same rule
format, two enforcement points." This repo is the public, Apache-2.0, Node/TypeScript
port of that engine. Its .NET sibling is
[`Junctivo/redact-dotnet`](https://github.com/Junctivo/redact-dotnet) (`Junctivo.Redact`); the
two are held to **byte-for-byte output parity** by the shared
[`Junctivo/sdk-protocol`](https://github.com/Junctivo/sdk-protocol) fixtures.

## The one rule that governs this repo

**An embarrassingly small dependency footprint.** The runtime dependency budget is
**two**: `js-yaml` (the ruleset source format is YAML; Node ships no YAML parser) and
`sax` (Node ships no streaming XML reader; .NET got one free from the BCL). Everything
else — HMAC-SHA-256, base32, the JSON streaming scanner, the detector regexes, gzip — is
Node built-in or hand-rolled with zero dependencies. No web framework, no logging library,
no I/O, no platform code. If a change would pull in a third dependency, stop and justify
it in the PR; the JSON path in particular is hand-rolled precisely to avoid a parser dep
and to preserve byte-exact output (raw number literals, key order).

## Design principles (from SPEC-cert-gateway-architecture §5)

- **Structured-first, regex-last.** Bodies are JSON or XML 95%+ of the time; treat them as
  structures, not strings. The JSON pass is a single hand-rolled streaming rewrite (no
  DOM, no `JSON.parse`/`stringify` — those reorder integer-like keys and lose number
  literals); the XML pass streams over `sax`. Rules compile at publish time into a
  path-trie walked NFA-style during the stream.
- **Regex is the fallback layer only.** RE2-style discipline (no backtracking); PAN
  candidates get Luhn-validated in code to kill false positives. Detectors live in
  `detectors.ts`.
- **Actions:** `drop`, `mask` (shape-preserving), `hash` (HMAC-SHA-256, per-tenant key,
  deterministic base32 token so equality assertions and cross-request joins survive),
  `tokenize_typed`.
- **A redactor never throws on bad input.** Malformed bodies return
  `RedactionStatus.MalformedInput`; the caller owns the safety policy (drop the body
  rather than persist unredacted bytes).

## Stack rules (non-negotiable)

- **TypeScript, strict.** `tsc` with `strict`, `noUnusedLocals/Parameters`,
  `noImplicitReturns` — warnings are errors. Never suppress without a comment and review
  sign-off. ES modules, `NodeNext`.
- **Two runtime dependencies, period** (`js-yaml`, `sax`). Dev dependencies (typescript,
  vitest, tsx, @types/*) don't count against that budget, but keep them lean too.
- **Performance is a feature, but output parity comes first.** Prefer a single pass and
  avoid per-value allocation on the hot path; but never trade byte-exact output for speed —
  the shared fixtures are the contract. Re-run `npm run bench` and update the README table
  (and the parity note vs redact-dotnet) when you touch the streaming path.

## Public API stability

This is a published package with external consumers (the Junctivo SDKs and third parties).
**Never change a public signature or a token/serialization format without a version bump.**
The compiled-ruleset serialization (`serializeCompiledRuleset`, `CURRENT_SCHEMA`) and the
token format (`jnr_v{ver}_{base32}`) are wire contracts — additive changes only,
schema-versioned. They are pinned cross-language by `sdk-protocol`.

## Repo layout

```
src/                    the engine (one package, @junctivo/redact)
  jsonBodyRedactor.ts   hand-rolled streaming JSON scanner (the parity-critical core)
  xmlBodyRedactor.ts    sax-based streaming XML redactor (document-element-is-root)
  ...
test/                   vitest — unit tests, the structural guarantee, fixture parity
bench/                  throughput harness (the Node twin of the .NET BenchmarkDotNet suite)
```

## Testing

- Framework **vitest**. Naming `MethodOrBehavior_Condition_ExpectedOutcome`; test files
  mirror the source module.
- **The structural guarantee is a test, always.** `test/redactionGuarantee.test.ts` proves
  a Luhn PAN, an email, and auth-shaped secrets fed to the engine never survive into its
  output. It has no I/O and no platform code. Keep it green; extend it when you add a
  detector or action.
- **`test/fixtures.test.ts` is the cross-language parity anchor.** It loads the
  `../sdk-protocol/fixtures` goldens directly and asserts byte-for-byte output — the same
  files `redact-dotnet` reproduces. Never fork or copy those fixtures; consume the sibling
  repo.
- No live external calls, ever (there are none to make — the engine is pure).

## Note on string escaping

Redacted string values are emitted with standard JSON escaping (via `JSON.stringify`),
not .NET's HTML-safe encoder. On the `sdk-protocol` fixtures (clean ASCII) the two are
byte-identical; the redaction guarantee (raw sensitive bytes absent) holds regardless of
escaping style. Do not "fix" this to chase .NET's `<`-style escaping of `<>&+'` — it
would diverge from the JSON standard for no security benefit.

## Build / run

```sh
npm install
npm run build      # tsc, strict
npm test           # vitest
npm run bench      # throughput harness
```
