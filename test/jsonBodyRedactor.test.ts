import { describe, it, expect } from "vitest";
import {
  RedactionKeyring,
  compileRuleset,
  JsonBodyRedactor,
  RedactionStatus,
  type CompiledRuleset,
} from "../src/index.js";

const KEYS = new RedactionKeyring(Buffer.alloc(32), 1);

function compile(yaml: string): CompiledRuleset {
  const r = compileRuleset(yaml);
  expect(r.errors, JSON.stringify(r.errors)).toHaveLength(0);
  return r.ruleset!;
}

function redact(yaml: string, body: string): string {
  const result = JsonBodyRedactor.redact(Buffer.from(body, "utf8"), compile(yaml), KEYS);
  expect(result.status).toBe(RedactionStatus.Rewritten);
  return result.output!.toString("utf8");
}

describe("JsonBodyRedactor", () => {
  it("Hash_TargetedField_ProducesToken", () => {
    const out = redact('body:\n  - { path: "$.card", action: hash }\n', '{"card":"secret"}');
    expect(out).toMatch(/^\{"card":"jnr_v1_[a-z2-7]{52}"\}$/);
  });

  it("Mask_Full_ReplacesWithStars", () => {
    expect(redact('body:\n  - { path: "$.a", action: mask }\n', '{"a":"whatever"}')).toBe('{"a":"***"}');
  });

  it("Mask_Last4_KeepsLastFour", () => {
    expect(redact('body:\n  - { path: "$.a", action: mask, keep: last4 }\n', '{"a":"4111111111111111"}')).toBe(
      '{"a":"***1111"}',
    );
  });

  it("Drop_ObjectProperty_OmitsNameAndValueAndComma", () => {
    expect(redact('body:\n  - { path: "$..password", action: drop }\n', '{"user":{"password":"x"},"password":"y"}')).toBe(
      '{"user":{}}',
    );
  });

  it("Drop_ArrayElement_ElementVanishes", () => {
    expect(redact('body:\n  - { path: "$.items[*]", action: drop }\n', '{"items":[1,2,3]}')).toBe('{"items":[]}');
  });

  it("ScalarActionOnContainer_WritesContainerPlaceholder", () => {
    expect(redact('body:\n  - { path: "$.obj", action: hash }\n', '{"obj":{"nested":1}}')).toBe(
      '{"obj":"[redacted:container]"}',
    );
  });

  it("Whitespace_IsStripped_KeyOrderPreserved", () => {
    expect(redact("body: []\n", '{ "b" : 1 ,\n  "a" : [ 2 , 3 ] }')).toBe('{"b":1,"a":[2,3]}');
  });

  it("NumberLiteral_IsPreservedExactly", () => {
    // 1.50 must not become 1.5 — the engine preserves the raw literal.
    expect(redact("body: []\n", '{"n":1.50,"e":1e5}')).toBe('{"n":1.50,"e":1e5}');
  });

  it("Null_PassesThrough", () => {
    expect(redact('body:\n  - { path: "$.a", action: hash }\n', '{"a":null}')).toBe('{"a":null}');
  });

  it("NumericPan_InFreetext_IsTokenized_TypeBecomesString", () => {
    const out = redact(
      "freetext:\n  scan_unknown: true\n  detectors: [pan_luhn]\ndefaults:\n  unknown_pii_policy: detect_and_hash\n",
      '{"n":4111111111111111}',
    );
    expect(out).toMatch(/^\{"n":"jnr_v1_[a-z2-7]{52}"\}$/);
  });

  it("DetectAndDrop_UsesMarkers", () => {
    const out = redact(
      "freetext:\n  scan_unknown: true\n  detectors: [email]\ndefaults:\n  unknown_pii_policy: detect_and_drop\n",
      '{"note":"reach me at a@b.co please"}',
    );
    expect(out).toBe('{"note":"reach me at [redacted:email] please"}');
  });

  it("Malformed_UnterminatedString_IsDropped", () => {
    const result = JsonBodyRedactor.redact(Buffer.from('{"a":"unterminated', "utf8"), compile("body: []\n"), KEYS);
    expect(result.status).toBe(RedactionStatus.MalformedInput);
    expect(result.output).toBeNull();
  });

  it("Malformed_TrailingContent_IsDropped", () => {
    const result = JsonBodyRedactor.redact(Buffer.from('{"a":1} garbage', "utf8"), compile("body: []\n"), KEYS);
    expect(result.status).toBe(RedactionStatus.MalformedInput);
  });

  it("Malformed_Comments_AreRejected", () => {
    const result = JsonBodyRedactor.redact(Buffer.from('{"a":1 /* c */}', "utf8"), compile("body: []\n"), KEYS);
    expect(result.status).toBe(RedactionStatus.MalformedInput);
  });

  it.each(["", "   ", "\n\t "])("Malformed_EmptyOrWhitespace_IsDropped (%j)", (json) => {
    // No JSON value at all → malformed (parity with the .NET final-block reader).
    const result = JsonBodyRedactor.redact(Buffer.from(json, "utf8"), compile("body: []\n"), KEYS);
    expect(result.status).toBe(RedactionStatus.MalformedInput);
    expect(result.output).toBeNull();
  });

  it("Malformed_InvalidUtf8_IsDropped", () => {
    const result = JsonBodyRedactor.redact(Buffer.from([0x7b, 0x22, 0x61, 0x22, 0x3a, 0x22, 0xc3, 0x28, 0x22, 0x7d]), compile("body: []\n"), KEYS);
    expect(result.status).toBe(RedactionStatus.MalformedInput);
    expect(result.output).toBeNull();
  });

  it("EscapedStringValue_IsRoundTripped", () => {
    expect(redact("body: []\n", '{"a":"line\\nbreak \\"q\\""}')).toBe('{"a":"line\\nbreak \\"q\\""}');
  });
});
