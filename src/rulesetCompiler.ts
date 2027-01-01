import yaml from "js-yaml";
import { TrieNode } from "./trieNode.js";
import { RedactionAction, MaskShape, UnknownPiiPolicy, DetectorKind } from "./model.js";
import { parsePath, type PathSegment } from "./jsonPathParser.js";
import type { CompiledRuleset } from "./compiledRuleset.js";
import type {
  RedactionRulesYaml,
  RedactionDocumentYaml,
  BodyRuleYaml,
} from "./ruleYaml.js";

/**
 * YAML → `CompiledRuleset` (SPEC-cert-gateway-architecture §5.1/§5.2: "rules
 * compile at config-publish time"). Errors are collected across the whole
 * document, not fail-fast, and each names what IS supported — a rejected publish
 * must tell the author how to fix every problem in one round trip. Port of
 * `RedactionRulesetCompiler.cs`.
 */

export interface RulesetCompileError {
  readonly location: string;
  readonly message: string;
}

export interface RulesetCompileResult {
  readonly ruleset: CompiledRuleset | null;
  readonly errors: RulesetCompileError[];
  readonly success: boolean;
}

const KNOWN_ACTIONS = ["drop", "mask", "hash", "tokenize_typed"];
const KNOWN_KEEPS = ["last4", "domain"];
const KNOWN_DETECTORS = ["pan_luhn", "email"];
const KNOWN_POLICIES = ["off", "detect_and_hash", "detect_and_drop"];

export function compileRuleset(sourceYaml: string): RulesetCompileResult {
  const errors: RulesetCompileError[] = [];

  const doc = parseYaml(sourceYaml, errors);
  if (doc === null) {
    return { ruleset: null, errors, success: false };
  }

  const strip = compileHeaderList(doc.headers?.strip, "headers.strip", errors);
  const hash = compileHeaderList(doc.headers?.hash, "headers.hash", errors);

  const root = new TrieNode();
  compileBodyRules(doc.body, root, errors);
  compileFreetextFields(doc.freetext?.fields, root, errors);

  const detectors = compileDetectors(doc.freetext?.detectors, errors);
  const scanUnknown = doc.freetext?.scan_unknown ?? false;
  if ((scanUnknown || (doc.freetext?.fields?.length ?? 0) > 0) && detectors.size === 0) {
    errors.push({
      location: "freetext.detectors",
      message:
        "freetext scanning is configured (fields and/or scan_unknown) but no detectors are " +
        `listed — nothing would be detected. Available detectors: ${KNOWN_DETECTORS.join(", ")}.`,
    });
  }

  const policy = compilePolicy(doc.defaults?.unknown_pii_policy, errors);

  if (errors.length > 0) {
    return { ruleset: null, errors, success: false };
  }

  return {
    ruleset: {
      headers: { strip, hash },
      bodyRoot: root,
      freetext: { scanUnknown, detectors },
      unknownPiiPolicy: policy,
    },
    errors,
    success: true,
  };
}

function parseYaml(sourceYaml: string, errors: RulesetCompileError[]): RedactionRulesYaml | null {
  if (sourceYaml == null || sourceYaml.trim().length === 0) {
    errors.push({ location: "$", message: "the ruleset document is empty." });
    return null;
  }

  let parsed: unknown;
  try {
    parsed = yaml.load(sourceYaml);
  } catch (e) {
    const mark = (e as { mark?: { line?: number } }).mark;
    const line = mark?.line != null ? mark.line + 1 : "?";
    errors.push({ location: `line ${line}`, message: (e as Error).message });
    return null;
  }

  if (parsed == null || typeof parsed !== "object") {
    errors.push({ location: "$", message: "the ruleset document is empty." });
    return null;
  }

  // The spec's example nests the rules under a `redaction:` root key; a bare
  // document (headers/body/freetext at top level) is accepted too.
  const obj = parsed as RedactionDocumentYaml & RedactionRulesYaml;
  if (obj.redaction != null && typeof obj.redaction === "object") {
    return obj.redaction;
  }
  return obj;
}

function compileHeaderList(
  names: unknown,
  location: string,
  errors: RulesetCompileError[],
): Set<string> {
  const set = new Set<string>();
  if (names == null) {
    return set;
  }
  if (!Array.isArray(names)) {
    errors.push({ location, message: `${location} must be a sequence of header names.` });
    return set;
  }
  // Lowercased for case-insensitive membership; dedup checked case-insensitively.
  for (let i = 0; i < names.length; i++) {
    const name: unknown = names[i];
    if (typeof name !== "string" || name.trim().length === 0) {
      errors.push({ location: `${location}[${i}]`, message: "header name is empty." });
      continue;
    }
    const key = name.trim().toLowerCase();
    if (set.has(key)) {
      errors.push({
        location: `${location}[${i}]`,
        message: `"${name}" appears more than once in ${location}.`,
      });
      continue;
    }
    set.add(key);
  }
  return set;
}

function compileBodyRules(
  rules: unknown,
  root: TrieNode,
  errors: RulesetCompileError[],
): void {
  if (rules == null) {
    return;
  }
  if (!Array.isArray(rules)) {
    // A mapping (or scalar) under `body:` is not a sequence of rules — reject it
    // rather than silently produce no rules (which would disable redaction).
    errors.push({ location: "body", message: "body must be a sequence of rules." });
    return;
  }

  for (let i = 0; i < rules.length; i++) {
    const location = `body[${i}]`;
    const raw: unknown = rules[i];
    if (raw == null || typeof raw !== "object" || Array.isArray(raw)) {
      errors.push({ location, message: "each body rule must be a mapping with a path and an action." });
      continue;
    }
    const rule = raw as BodyRuleYaml;

    if (rule.path == null || rule.path.trim().length === 0) {
      errors.push({ location: `${location}.path`, message: "path is required." });
      continue;
    }

    const parsed = parsePath(rule.path);
    if (!parsed.ok) {
      errors.push({ location: `${location}.path`, message: parsed.error });
      continue;
    }

    let action: RedactionAction;
    switch (rule.action) {
      case "drop":
        action = RedactionAction.Drop;
        break;
      case "mask":
        action = RedactionAction.Mask;
        break;
      case "hash":
        action = RedactionAction.Hash;
        break;
      case "tokenize_typed":
        action = RedactionAction.TokenizeTyped;
        break;
      case null:
      case undefined:
      case "":
        errors.push({
          location: `${location}.action`,
          message: `action is required. Supported actions: ${KNOWN_ACTIONS.join(", ")}.`,
        });
        continue;
      default:
        errors.push({
          location: `${location}.action`,
          message:
            `"${rule.action}" is not a redaction action. ` +
            `Supported actions: ${KNOWN_ACTIONS.join(", ")}.`,
        });
        continue;
    }

    let mask = MaskShape.Full;
    if (rule.keep != null) {
      if (action !== RedactionAction.Mask) {
        errors.push({ location: `${location}.keep`, message: "keep only applies to action: mask." });
        continue;
      }
      switch (rule.keep) {
        case "last4":
          mask = MaskShape.Last4;
          break;
        case "domain":
          mask = MaskShape.Domain;
          break;
        default:
          errors.push({
            location: `${location}.keep`,
            message: `"${rule.keep}" is not a mask shape. Supported: ${KNOWN_KEEPS.join(", ")}.`,
          });
          continue;
      }
    }

    const assertable = rule.assertable ?? false;
    if (assertable && action !== RedactionAction.Hash && action !== RedactionAction.TokenizeTyped) {
      errors.push({
        location: `${location}.assertable`,
        message:
          "assertable requires a value-preserving action (hash, tokenize_typed) — a dropped " +
          "or masked value cannot back an equality assertion.",
      });
      continue;
    }

    const terminal = walk(root, parsed.segments);
    if (terminal.action !== RedactionAction.None) {
      errors.push({
        location: `${location}.path`,
        message:
          "duplicate rule: another body rule already targets this exact path. " +
          "Merge the two rules — last-one-wins would be silent.",
      });
      continue;
    }
    terminal.action = action;
    terminal.mask = mask;
    terminal.assertable = assertable;
  }
}

function compileFreetextFields(
  fields: unknown,
  root: TrieNode,
  errors: RulesetCompileError[],
): void {
  if (fields == null) {
    return;
  }
  if (!Array.isArray(fields)) {
    errors.push({ location: "freetext.fields", message: "freetext.fields must be a sequence of paths." });
    return;
  }
  for (let i = 0; i < fields.length; i++) {
    const location = `freetext.fields[${i}]`;
    const field: unknown = fields[i];
    if (typeof field !== "string" || field.trim().length === 0) {
      errors.push({ location, message: "path is required." });
      continue;
    }
    const parsed = parsePath(field);
    if (!parsed.ok) {
      errors.push({ location, message: parsed.error });
      continue;
    }
    const terminal = walk(root, parsed.segments);
    if (terminal.isFreetext) {
      errors.push({ location, message: "duplicate freetext field: this exact path is already declared." });
      continue;
    }
    terminal.isFreetext = true;
  }
}

function compileDetectors(
  names: unknown,
  errors: RulesetCompileError[],
): Set<DetectorKind> {
  const set = new Set<DetectorKind>();
  if (names == null) {
    return set;
  }
  if (!Array.isArray(names)) {
    errors.push({ location: "freetext.detectors", message: "freetext.detectors must be a sequence of detector names." });
    return set;
  }
  for (let i = 0; i < names.length; i++) {
    switch (names[i]) {
      case "pan_luhn":
        set.add(DetectorKind.PanLuhn);
        break;
      case "email":
        set.add(DetectorKind.Email);
        break;
      default:
        errors.push({
          location: `freetext.detectors[${i}]`,
          message:
            `"${names[i]}" is not an available detector. ` +
            `Available detectors: ${KNOWN_DETECTORS.join(", ")}.`,
        });
        break;
    }
  }
  return set;
}

function compilePolicy(
  value: string | undefined,
  errors: RulesetCompileError[],
): UnknownPiiPolicy {
  switch (value) {
    case undefined:
    case null as unknown as undefined:
      return UnknownPiiPolicy.DetectAndHash; // §5.1 default
    case "off":
      return UnknownPiiPolicy.Off;
    case "detect_and_hash":
      return UnknownPiiPolicy.DetectAndHash;
    case "detect_and_drop":
      return UnknownPiiPolicy.DetectAndDrop;
    default:
      errors.push({
        location: "defaults.unknown_pii_policy",
        message: `"${value}" is not an unknown-PII policy. Supported: ${KNOWN_POLICIES.join(", ")}.`,
      });
      return UnknownPiiPolicy.DetectAndHash;
  }
}

/** Walks/creates the trie path for a rule's segments, returning the terminal node. */
function walk(root: TrieNode, segments: PathSegment[]): TrieNode {
  let node = root;
  for (const segment of segments) {
    if (segment.descendant) {
      if (node.descendant === null) {
        const child = new TrieNode();
        child.isDescendant = true;
        node.descendant = child;
      }
      node = node.descendant;
    }

    if (segment.name === null) {
      if (node.anyIndex === null) {
        node.anyIndex = new TrieNode();
      }
      node = node.anyIndex;
    } else {
      let child = node.children.get(segment.name);
      if (child === undefined) {
        child = new TrieNode();
        node.children.set(segment.name, child);
      }
      node = child;
    }
  }
  return node;
}
