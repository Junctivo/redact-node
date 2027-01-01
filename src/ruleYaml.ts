/**
 * YAML-facing shapes for the §5.1 rule model. Deserialization targets only —
 * dumb, nullable; the compiler validates and never lets them past compile. Key
 * names are the on-disk snake_case (`scan_unknown`, `unknown_pii_policy`,
 * `tokenize_typed`). Port of `RedactionRuleYaml.cs`.
 */

export interface RedactionDocumentYaml {
  redaction?: RedactionRulesYaml;
}

export interface RedactionRulesYaml {
  headers?: HeaderRulesYaml;
  body?: BodyRuleYaml[];
  freetext?: FreetextYaml;
  defaults?: DefaultsYaml;
}

export interface HeaderRulesYaml {
  strip?: string[];
  hash?: string[];
}

export interface BodyRuleYaml {
  path?: string;
  action?: string;
  keep?: string;
  assertable?: boolean;
}

export interface FreetextYaml {
  fields?: string[];
  scan_unknown?: boolean;
  detectors?: string[];
}

export interface DefaultsYaml {
  unknown_pii_policy?: string;
}
