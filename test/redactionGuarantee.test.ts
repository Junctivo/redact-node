import { describe, it, expect } from "vitest";
import {
  RedactionKeyring,
  compileRuleset,
  JsonBodyRedactor,
  RedactionStatus,
  type CompiledRuleset,
} from "../src/index.js";

/**
 * The structural guarantee — sensitive values fed to the engine never survive
 * into its output buffer. The standalone twin of the platform's gateway-side
 * raw-column-scan test: no DB, no platform code. Port of `RedactionGuaranteeTests.cs`.
 */

const PAN = "4111111111111111"; // Luhn-valid Visa test number
const BEARER_SECRET = "tsk-secret-sentinel-9d1f7c2ab4";
const KEYS = new RedactionKeyring(Buffer.alloc(32), 1);

function compile(yaml: string): CompiledRuleset {
  const result = compileRuleset(yaml);
  expect(result.errors, JSON.stringify(result.errors)).toHaveLength(0);
  return result.ruleset!;
}

function redact(rules: CompiledRuleset, body: string): string {
  const result = JsonBodyRedactor.redact(Buffer.from(body, "utf8"), rules, KEYS);
  expect(result.status).toBe(RedactionStatus.Rewritten);
  return result.output!.toString("utf8");
}

describe("RedactionGuarantee", () => {
  it("TargetedPan_HashedByRule_RawNeverInOutput", () => {
    const rules = compile("body:\n  - { path: \"$.payment.cardNumber\", action: hash }\n");
    const out = redact(rules, JSON.stringify({ payment: { cardNumber: PAN } }));
    expect(out).not.toContain(PAN);
    expect(out).toContain('"cardNumber":"jnr_v1_');
  });

  it("UndeclaredPanAndEmail_InFreetext_DetectedAndHashed_RawNeverInOutput", () => {
    const rules = compile(
      "freetext:\n  scan_unknown: true\n  detectors: [pan_luhn, email]\ndefaults:\n  unknown_pii_policy: detect_and_hash\n",
    );
    const out = redact(
      rules,
      JSON.stringify({ notes: `charge ${PAN} and email ada.lovelace@example.com now` }),
    );
    expect(out).not.toContain(PAN);
    expect(out).not.toContain("ada.lovelace@example.com");
    expect(out).toContain("jnr_v1_");
  });

  it("AuthShapedSecret_TargetedForDrop_RawNeverInOutput", () => {
    const rules = compile("body:\n  - { path: \"$.headers.authorization\", action: drop }\n");
    const out = redact(
      rules,
      JSON.stringify({ headers: { authorization: `Bearer ${BEARER_SECRET}` } }),
    );
    expect(out).not.toContain(BEARER_SECRET);
    expect(out).not.toContain("Bearer ");
  });

  it("HashIsDeterministic_SameValueSameToken_AcrossRequests", () => {
    const rules = compile("body:\n  - { path: \"$.card\", action: hash }\n");
    const body = JSON.stringify({ card: PAN });
    const first = redact(rules, body);
    const second = redact(rules, body);
    expect(first).toBe(second);
    expect(first).toContain("jnr_v1_");
  });
});
