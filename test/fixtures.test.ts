import { describe, it, expect } from "vitest";
import { readFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import {
  RedactionKeyring,
  tokenize,
  deserializeCompiledRuleset,
  resolveBodyRedactor,
  RedactionStatus,
  compileRuleset,
  DetectorKind,
  scan,
} from "../src/index.js";

/**
 * Cross-language parity against the shared `Junctivo/sdk-protocol` golden fixtures.
 * These are the SAME files `redact-dotnet` reproduces, so passing them proves
 * `@junctivo/redact` and `Junctivo.Redact` are provably one engine, byte-for-byte.
 * The sibling `sdk-protocol` repo is the source of truth; nothing here is copied.
 */

const here = dirname(fileURLToPath(import.meta.url));

// Prefer the sibling `sdk-protocol` repo (source of truth on a dev checkout);
// fall back to the synced copy under test/protocol-fixtures for standalone CI.
function fixturesRoot(): string {
  const sibling = join(here, "..", "..", "sdk-protocol", "fixtures");
  if (existsSync(join(sibling, "manifest.json"))) return sibling;
  return join(here, "protocol-fixtures");
}
const FIXTURES = fixturesRoot();

function load(rel: string): unknown {
  return JSON.parse(readFileSync(join(FIXTURES, rel), "utf8"));
}

interface TokenVector {
  name: string;
  key_hex: string;
  key_version: number;
  value: string;
  token: string;
}

interface BodyVector {
  name: string;
  kind: "body";
  compiled_ruleset: unknown;
  hmac_key_hex: string;
  hmac_key_version: number;
  content_format: string;
  body_in: string;
  body_out: string | null;
  malformed: boolean;
}

const manifest = load("manifest.json") as { redaction: string[]; malformed: string; edge_cases: string };

describe("sdk-protocol token vectors", () => {
  const vectors = load("tokens.json") as TokenVector[];
  for (const v of vectors) {
    it(`reproduces token ${v.name}`, () => {
      const keys = new RedactionKeyring(Buffer.from(v.key_hex, "hex"), v.key_version);
      expect(tokenize(Buffer.from(v.value, "utf8"), keys)).toBe(v.token);
    });
  }
});

describe("sdk-protocol binary malformed vectors", () => {
  const fixture = load(manifest.malformed) as {
    vectors: Array<{ name: string; content_format: string; body_base64: string }>;
  };
  const compiled = compileRuleset("body: []\n");
  if (!compiled.success) throw new Error("empty ruleset failed to compile");
  const keys = new RedactionKeyring(Buffer.alloc(32), 1);
  for (const v of fixture.vectors) {
    it(`rejects ${v.name}`, () => {
      const redactor = resolveBodyRedactor(v.content_format)!;
      const result = redactor.redact(Buffer.from(v.body_base64, "base64"), compiled.ruleset!, keys);
      expect(result.status).toBe(RedactionStatus.MalformedInput);
      expect(result.output).toBeNull();
    });
  }
});

describe("sdk-protocol generated edge cases", () => {
  const edge = load(manifest.edge_cases) as {
    max_depth: number;
    namespace_collision: { body: string; must_preserve: string };
    adversarial_email: { unit: string; repeat: number; suffix: string; max_milliseconds: number };
  };
  const compiled = compileRuleset("body: []\n");
  if (!compiled.success) throw new Error("empty ruleset failed to compile");
  const keys = new RedactionKeyring(Buffer.alloc(32), 1);

  it.each(["json", "xml"])("accepts %s at max depth and rejects max+1", (format) => {
    const body = (depth: number): Buffer => Buffer.from(format === "json"
      ? "[".repeat(depth) + "0" + "]".repeat(depth)
      : "<n>".repeat(depth) + "x" + "</n>".repeat(depth));
    const redactor = resolveBodyRedactor(format)!;
    expect(redactor.redact(body(edge.max_depth), compiled.ruleset!, keys).status).toBe(RedactionStatus.Rewritten);
    expect(redactor.redact(body(edge.max_depth + 1), compiled.ruleset!, keys).status).toBe(RedactionStatus.MalformedInput);
  });

  it("does not confuse an attacker namespace with WS-Security", () => {
    const result = resolveBodyRedactor("xml")!.redact(
      Buffer.from(edge.namespace_collision.body), compiled.ruleset!, keys);
    expect(result.status).toBe(RedactionStatus.Rewritten);
    expect(result.output!.toString()).toContain(edge.namespace_collision.must_preserve);
  });

  it("keeps the canonical adversarial email case within its linear-time budget", () => {
    const input = edge.adversarial_email.unit.repeat(edge.adversarial_email.repeat) + edge.adversarial_email.suffix;
    const started = performance.now();
    expect(scan(input, new Set([DetectorKind.Email]), false, keys, { hits: 0 })).toBeNull();
    expect(performance.now() - started).toBeLessThan(edge.adversarial_email.max_milliseconds);
  });
});

describe("sdk-protocol redaction vectors", () => {
  for (const rel of manifest.redaction) {
    const v = load(rel) as BodyVector;
    if (v.kind !== "body") continue; // header vectors live in the SDK (sdk-node)

    it(`redacts ${v.name} byte-for-byte`, () => {
      const ruleset = deserializeCompiledRuleset(JSON.stringify(v.compiled_ruleset));
      const keys = new RedactionKeyring(Buffer.from(v.hmac_key_hex, "hex"), v.hmac_key_version);
      const redactor = resolveBodyRedactor(v.content_format);
      expect(redactor, `no redactor for ${v.content_format}`).not.toBeNull();

      const result = redactor!.redact(Buffer.from(v.body_in, "utf8"), ruleset, keys);

      if (v.malformed) {
        expect(result.status).toBe(RedactionStatus.MalformedInput);
        expect(result.output).toBeNull();
        expect(v.body_out).toBeNull();
      } else {
        expect(result.status).toBe(RedactionStatus.Rewritten);
        expect(result.output!.toString("utf8")).toBe(v.body_out);
      }
    });
  }
});
