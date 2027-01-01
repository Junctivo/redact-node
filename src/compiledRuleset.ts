import type { TrieNode } from "./trieNode.js";
import { DetectorKind, UnknownPiiPolicy } from "./model.js";

/**
 * Header strip/hash lists (§5.1), matched case-insensitively per HTTP semantics.
 * Names are stored lowercased so membership tests are a plain lowercase lookup.
 */
export interface CompiledHeaderRules {
  readonly strip: ReadonlySet<string>;
  readonly hash: ReadonlySet<string>;
}

export const emptyHeaderRules: CompiledHeaderRules = {
  strip: new Set<string>(),
  hash: new Set<string>(),
};

/** The `freetext` block: which detectors run, and whether undeclared strings are swept. */
export interface FreetextConfig {
  readonly scanUnknown: boolean;
  readonly detectors: ReadonlySet<DetectorKind>;
}

export const noneFreetext: FreetextConfig = {
  scanUnknown: false,
  detectors: new Set<DetectorKind>(),
};

/**
 * A redaction ruleset compiled at publish time (SPEC-cert-gateway-architecture
 * §5.1–5.2), the in-memory form of `redaction_rulesets.compiled`. Immutable and
 * shared across requests. Port of `CompiledRuleset.cs`.
 */
export interface CompiledRuleset {
  readonly headers: CompiledHeaderRules;
  readonly bodyRoot: TrieNode;
  readonly freetext: FreetextConfig;
  readonly unknownPiiPolicy: UnknownPiiPolicy;
}

/**
 * True when the ruleset expresses any body-content intent (path rules, freetext
 * fields, or an unknown-string sweep). Consumers use this to decide that a body
 * in a format without a redactor (text/binary) must not be persisted.
 */
export function hasBodyRules(ruleset: CompiledRuleset): boolean {
  return (
    ruleset.bodyRoot.hasEdges ||
    (ruleset.freetext.scanUnknown && ruleset.unknownPiiPolicy !== UnknownPiiPolicy.Off)
  );
}
