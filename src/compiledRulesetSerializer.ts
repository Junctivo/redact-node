import { TrieNode } from "./trieNode.js";
import { RedactionAction, MaskShape, UnknownPiiPolicy, DetectorKind } from "./model.js";
import type { CompiledRuleset } from "./compiledRuleset.js";

/**
 * (De)serializes a `CompiledRuleset` to the `redaction_rulesets.compiled` jsonb
 * form served by the config endpoint. Output is byte-stable (children sorted
 * ordinally, defaults omitted) so re-compiling identical YAML produces identical
 * JSON. The document carries a `schema` field; a reader that meets a schema it
 * does not know must reject the ruleset — it never guesses at rules it cannot
 * fully honor. Port of `CompiledRulesetSerializer.cs`. Field names are camelCase.
 */
export const CURRENT_SCHEMA = 1;

// ----------------------------------------------------------------- serialize

export function serialize(ruleset: CompiledRuleset): string {
  return JSON.stringify(toDoc(ruleset));
}

function toDoc(ruleset: CompiledRuleset): Record<string, unknown> {
  const doc: Record<string, unknown> = { schema: CURRENT_SCHEMA };

  if (ruleset.headers.strip.size > 0 || ruleset.headers.hash.size > 0) {
    const headers: Record<string, unknown> = {};
    const strip = sortedOrNull(ruleset.headers.strip);
    const hash = sortedOrNull(ruleset.headers.hash);
    if (strip) headers["strip"] = strip;
    if (hash) headers["hash"] = hash;
    doc["headers"] = headers;
  }

  doc["trie"] = toNodeDoc(ruleset.bodyRoot);

  if (ruleset.freetext.scanUnknown || ruleset.freetext.detectors.size > 0) {
    const freetext: Record<string, unknown> = {};
    if (ruleset.freetext.scanUnknown) freetext["scanUnknown"] = true;
    if (ruleset.freetext.detectors.size > 0) {
      freetext["detectors"] = [...ruleset.freetext.detectors]
        .map(detectorName)
        .sort(ordinal);
    }
    doc["freetext"] = freetext;
  }

  doc["defaults"] = { unknownPiiPolicy: policyName(ruleset.unknownPiiPolicy) };
  return doc;
}

function toNodeDoc(node: TrieNode): Record<string, unknown> {
  const doc: Record<string, unknown> = {};

  if (node.children.size > 0) {
    const children: Record<string, unknown> = {};
    for (const key of [...node.children.keys()].sort(ordinal)) {
      children[key] = toNodeDoc(node.children.get(key)!);
    }
    doc["children"] = children;
  }
  if (node.anyIndex) doc["anyIndex"] = toNodeDoc(node.anyIndex);
  if (node.descendant) doc["descendant"] = toNodeDoc(node.descendant);
  if (node.action !== RedactionAction.None) doc["action"] = actionName(node.action);
  if (node.action === RedactionAction.Mask && node.mask !== MaskShape.Full) {
    doc["mask"] = maskName(node.mask);
  }
  if (node.isFreetext) doc["freetext"] = true;
  if (node.assertable) doc["assertable"] = true;

  return doc;
}

// --------------------------------------------------------------- deserialize

/** Throws on malformed input or an unknown schema version. */
export function deserialize(compiledJson: string): CompiledRuleset {
  if (compiledJson == null || compiledJson.trim().length === 0) {
    throw new Error("compiled ruleset document is empty.");
  }

  const doc = JSON.parse(compiledJson) as Record<string, unknown> | null;
  if (doc == null || typeof doc !== "object") {
    throw new Error("compiled ruleset document is null.");
  }

  const schema = doc["schema"];
  if (schema !== CURRENT_SCHEMA) {
    throw new Error(
      `compiled ruleset schema ${String(schema)} is not supported (reader supports ${CURRENT_SCHEMA}); ` +
        "refusing to apply rules that may not be fully honored.",
    );
  }

  const headers = doc["headers"] as Record<string, unknown> | undefined;
  const freetext = doc["freetext"] as Record<string, unknown> | undefined;
  const defaults = doc["defaults"] as Record<string, unknown> | undefined;

  return {
    headers: {
      strip: toHeaderSet(headers?.["strip"]),
      hash: toHeaderSet(headers?.["hash"]),
    },
    bodyRoot: fromNodeDoc(doc["trie"] as Record<string, unknown> | null | undefined, false),
    freetext: {
      scanUnknown: (freetext?.["scanUnknown"] as boolean | undefined) ?? false,
      detectors: Array.isArray(freetext?.["detectors"])
        ? new Set((freetext!["detectors"] as string[]).map(parseDetector))
        : new Set<DetectorKind>(),
    },
    unknownPiiPolicy: parsePolicy(defaults?.["unknownPiiPolicy"] as string | undefined),
  };
}

function fromNodeDoc(
  doc: Record<string, unknown> | null | undefined,
  isDescendant: boolean,
): TrieNode {
  const node = new TrieNode();
  node.isDescendant = isDescendant;
  if (doc == null) {
    return node;
  }

  const children = doc["children"] as Record<string, unknown> | undefined;
  if (children && typeof children === "object") {
    for (const [key, value] of Object.entries(children)) {
      node.children.set(key, fromNodeDoc(value as Record<string, unknown>, false));
    }
  }
  node.anyIndex = doc["anyIndex"]
    ? fromNodeDoc(doc["anyIndex"] as Record<string, unknown>, false)
    : null;
  node.descendant = doc["descendant"]
    ? fromNodeDoc(doc["descendant"] as Record<string, unknown>, true)
    : null;
  node.action = doc["action"] == null ? RedactionAction.None : parseAction(doc["action"] as string);
  node.mask = doc["mask"] == null ? MaskShape.Full : parseMask(doc["mask"] as string);
  node.isFreetext = (doc["freetext"] as boolean | undefined) ?? false;
  node.assertable = (doc["assertable"] as boolean | undefined) ?? false;
  return node;
}

// ------------------------------------------------------------------ mappings

function sortedOrNull(set: ReadonlySet<string>): string[] | null {
  if (set.size === 0) return null;
  return [...set].map((name) => name.toLowerCase()).sort(ordinal);
}

function toHeaderSet(names: unknown): ReadonlySet<string> {
  if (!Array.isArray(names)) return new Set<string>();
  // Stored lowercased for case-insensitive membership.
  return new Set((names as string[]).map((n) => n.toLowerCase()));
}

function actionName(action: RedactionAction): string {
  switch (action) {
    case RedactionAction.Drop:
      return "drop";
    case RedactionAction.Mask:
      return "mask";
    case RedactionAction.Hash:
      return "hash";
    case RedactionAction.TokenizeTyped:
      return "tokenize_typed";
    default:
      throw new Error(`unexpected action ${action}.`);
  }
}

function parseAction(name: string): RedactionAction {
  switch (name) {
    case "drop":
      return RedactionAction.Drop;
    case "mask":
      return RedactionAction.Mask;
    case "hash":
      return RedactionAction.Hash;
    case "tokenize_typed":
      return RedactionAction.TokenizeTyped;
    default:
      throw new Error(`unknown compiled action "${name}".`);
  }
}

function maskName(mask: MaskShape): string {
  switch (mask) {
    case MaskShape.Last4:
      return "last4";
    case MaskShape.Domain:
      return "domain";
    default:
      throw new Error(`unexpected mask ${mask}.`);
  }
}

function parseMask(name: string): MaskShape {
  switch (name) {
    case "last4":
      return MaskShape.Last4;
    case "domain":
      return MaskShape.Domain;
    default:
      throw new Error(`unknown compiled mask shape "${name}".`);
  }
}

function detectorName(detector: DetectorKind): string {
  switch (detector) {
    case DetectorKind.PanLuhn:
      return "pan_luhn";
    case DetectorKind.Email:
      return "email";
    default:
      throw new Error(`unexpected detector ${detector}.`);
  }
}

function parseDetector(name: string): DetectorKind {
  switch (name) {
    case "pan_luhn":
      return DetectorKind.PanLuhn;
    case "email":
      return DetectorKind.Email;
    default:
      throw new Error(`unknown compiled detector "${name}".`);
  }
}

function policyName(policy: UnknownPiiPolicy): string {
  switch (policy) {
    case UnknownPiiPolicy.Off:
      return "off";
    case UnknownPiiPolicy.DetectAndHash:
      return "detect_and_hash";
    case UnknownPiiPolicy.DetectAndDrop:
      return "detect_and_drop";
    default:
      throw new Error(`unexpected policy ${policy}.`);
  }
}

function parsePolicy(name: string | undefined): UnknownPiiPolicy {
  switch (name) {
    case undefined:
    case "detect_and_hash":
      return UnknownPiiPolicy.DetectAndHash;
    case "off":
      return UnknownPiiPolicy.Off;
    case "detect_and_drop":
      return UnknownPiiPolicy.DetectAndDrop;
    default:
      throw new Error(`unknown compiled unknown-PII policy "${name}".`);
  }
}

/** Ordinal (code-unit) comparison, matching .NET's StringComparer.Ordinal. */
function ordinal(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}
