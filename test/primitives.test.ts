import { describe, it, expect } from "vitest";
import { createHmac } from "node:crypto";
import {
  DetectorKind,
  base32Encode,
  RedactionKeyring,
  scan,
  tokenize,
  parsePath,
  compileRuleset,
  serializeCompiledRuleset,
  deserializeCompiledRuleset,
  CURRENT_SCHEMA,
} from "../src/index.js";

describe("base32", () => {
  it("Empty_ReturnsEmpty", () => {
    expect(base32Encode(new Uint8Array(0))).toBe("");
  });

  it("Encodes32ByteDigestTo52Chars_LowercaseNoPad", () => {
    const s = base32Encode(new Uint8Array(32).fill(0));
    expect(s).toHaveLength(52);
    expect(s).toMatch(/^[a-z2-7]+$/);
  });
});

describe("hmacTokenizer", () => {
  it("Matches_ManualHmacBase32", () => {
    const keys = new RedactionKeyring(Buffer.alloc(32), 3);
    const digest = createHmac("sha256", keys.hmacKey).update(Buffer.from("héllo", "utf8")).digest();
    expect(tokenize("héllo", keys)).toBe(`jnr_v3_${base32Encode(digest)}`);
  });

  it("StringAndBufferOverloadsAgree", () => {
    const keys = new RedactionKeyring(Buffer.alloc(32), 1);
    expect(tokenize("héllo", keys)).toBe(tokenize(Buffer.from("héllo", "utf8"), keys));
  });

  it("TokenLength_Is_Prefix_Plus52", () => {
    const keys = new RedactionKeyring(Buffer.alloc(32), 3);
    expect(tokenize("x", keys)).toHaveLength("jnr_v3_".length + 52);
  });

  it("Keyring_RejectsVersionBelowOne", () => {
    expect(() => new RedactionKeyring(Buffer.alloc(32), 0)).toThrow();
  });
});

describe("detectors", () => {
  it("SinglePanHit_RewritesAndCountsOnce", () => {
    const keys = new RedactionKeyring(Buffer.alloc(32), 1);
    const counter = { hits: 0 };
    expect(scan("charge 4111111111111111 today", new Set([DetectorKind.PanLuhn]), false, keys, counter)).toBe(
      "charge [redacted:pan_luhn] today",
    );
    expect(counter.hits).toBe(1);
  });

  it("OverlappingPanAndEmail_KeepsFirstCollectedHit", () => {
    const keys = new RedactionKeyring(Buffer.alloc(32), 1);
    const counter = { hits: 0 };
    const out = scan(
      "card 4111111111111111@example.com",
      new Set([DetectorKind.PanLuhn, DetectorKind.Email]),
      false,
      keys,
      counter,
    );
    expect(out).toBe("card [redacted:pan_luhn]@example.com");
    expect(counter.hits).toBe(1);
  });

  it("AdversarialEmailNonMatch_IsLinear", () => {
    const keys = new RedactionKeyring(Buffer.alloc(32), 1);
    const counter = { hits: 0 };
    const text = `${"a".repeat(100_000)}@${"a".repeat(100_000)}`;
    const started = performance.now();
    expect(scan(text, new Set([DetectorKind.Email]), false, keys, counter)).toBeNull();
    expect(performance.now() - started).toBeLessThan(250);
  });
});

describe("jsonPathParser", () => {
  it("ParsesChildDescendantAndWildcard", () => {
    const r = parsePath("$.a.b..c[*]");
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.segments).toEqual([
        { name: "a", descendant: false },
        { name: "b", descendant: false },
        { name: "c", descendant: true },
        { name: null, descendant: false },
      ]);
    }
  });

  it("ParsesQuotedSegment", () => {
    const r = parsePath("$['a b']");
    expect(r.ok && r.segments[0]!.name).toBe("a b");
  });

  it("RejectsNumericIndex_WithGuidance", () => {
    const r = parsePath("$.items[0]");
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.error).toContain("numeric array indexes are not supported");
  });

  it("RejectsBareDollar", () => {
    expect(parsePath("$").ok).toBe(false);
  });

  it("RejectsFilterExpression", () => {
    const r = parsePath("$[?(@.x)]");
    expect(!r.ok && r.error).toContain("filter expressions are not supported");
  });
});

describe("compiledRulesetSerializer", () => {
  const yaml = [
    "headers:",
    "  strip: [Cookie, Authorization]",
    "  hash: [X-Client-Id]",
    "body:",
    '  - { path: "$.payment.cardNumber", action: hash }',
    '  - { path: "$.guest.email", action: mask, keep: domain }',
    '  - { path: "$..password", action: drop }',
    "freetext:",
    "  scan_unknown: true",
    "  detectors: [pan_luhn, email]",
    "defaults:",
    "  unknown_pii_policy: detect_and_hash",
    "",
  ].join("\n");

  it("SerializeStampsSchema1_AndRoundTrips", () => {
    const compiled = compileRuleset(yaml);
    expect(compiled.success).toBe(true);
    const json = serializeCompiledRuleset(compiled.ruleset!);
    expect(JSON.parse(json).schema).toBe(CURRENT_SCHEMA);
    // Re-serializing the deserialized form is byte-stable.
    expect(serializeCompiledRuleset(deserializeCompiledRuleset(json))).toBe(json);
  });

  it("UnknownSchema_IsRejected", () => {
    expect(() => deserializeCompiledRuleset('{"schema":99,"trie":{}}')).toThrow(/schema 99/);
  });
});

describe("rulesetCompiler", () => {
  it("CollectsMultipleErrors", () => {
    const r = compileRuleset(
      'body:\n  - { path: "$.a", action: bogus }\n  - { path: "notapath", action: hash }\n',
    );
    expect(r.success).toBe(false);
    expect(r.errors.length).toBe(2);
  });

  it("Keep_OnlyAppliesToMask", () => {
    const r = compileRuleset('body:\n  - { path: "$.a", action: hash, keep: last4 }\n');
    expect(r.success).toBe(false);
    expect(r.errors[0]!.message).toContain("keep only applies");
  });

  it("Assertable_RequiresValuePreservingAction", () => {
    const r = compileRuleset('body:\n  - { path: "$.a", action: drop, assertable: true }\n');
    expect(r.success).toBe(false);
    expect(r.errors[0]!.message).toContain("value-preserving");
  });

  it("FreetextWithoutDetectors_IsRejected", () => {
    const r = compileRuleset("freetext:\n  scan_unknown: true\n");
    expect(r.success).toBe(false);
    expect(r.errors[0]!.message).toContain("no detectors");
  });

  it("DuplicatePath_IsRejected", () => {
    const r = compileRuleset('body:\n  - { path: "$.a", action: hash }\n  - { path: "$.a", action: drop }\n');
    expect(r.success).toBe(false);
    expect(r.errors[0]!.message).toContain("duplicate rule");
  });

  it("WrappedUnderRedactionKey_IsAccepted", () => {
    const r = compileRuleset('redaction:\n  body:\n    - { path: "$.a", action: hash }\n');
    expect(r.success).toBe(true);
  });

  it("BodyAsMappingNotSequence_IsRejected", () => {
    // `body:` is a single mapping, not a sequence — must be rejected, not silently
    // ignored (which would disable the intended redaction). Parity with redact-dotnet.
    const r = compileRuleset('body:\n  path: "$.card"\n  action: hash\n');
    expect(r.success).toBe(false);
    expect(r.errors[0]!.message).toContain("body must be a sequence");
  });

  it("BodyRuleNotAMapping_IsRejected", () => {
    const r = compileRuleset('body:\n  - "$.card"\n');
    expect(r.success).toBe(false);
    expect(r.errors[0]!.message).toContain("must be a mapping");
  });

  it("HeaderListAsScalar_IsRejected", () => {
    const r = compileRuleset("headers:\n  strip: Cookie\n");
    expect(r.success).toBe(false);
    expect(r.errors[0]!.message).toContain("must be a sequence of header names");
  });

  it("DetectorsAsScalar_IsRejected", () => {
    const r = compileRuleset("freetext:\n  scan_unknown: true\n  detectors: pan_luhn\n");
    expect(r.success).toBe(false);
    expect(r.errors.some((e) => e.message.includes("must be a sequence"))).toBe(true);
  });
});
