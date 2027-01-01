/**
 * `@junctivo/redact` — the structured-first (JSON/XML) request/response redaction
 * engine behind the Junctivo certification platform. Public API surface. Node port
 * of `Junctivo/redact-dotnet` (`Junctivo.Redact`); byte-compatible token/serialization
 * wire contracts, validated against `Junctivo/sdk-protocol`.
 */

export { base32Encode } from "./base32.js";
export { RedactionKeyring } from "./keyring.js";
export { tokenize } from "./hmacTokenizer.js";
export {
  RedactionAction,
  MaskShape,
  UnknownPiiPolicy,
  DetectorKind,
  applyMask,
} from "./model.js";
export { TrieNode } from "./trieNode.js";
export {
  type CompiledRuleset,
  type CompiledHeaderRules,
  type FreetextConfig,
  emptyHeaderRules,
  noneFreetext,
  hasBodyRules,
} from "./compiledRuleset.js";
export {
  CURRENT_SCHEMA,
  serialize as serializeCompiledRuleset,
  deserialize as deserializeCompiledRuleset,
} from "./compiledRulesetSerializer.js";
export {
  parsePath,
  SUPPORTED_SUBSET,
  type PathSegment,
  type ParseResult,
} from "./jsonPathParser.js";
export {
  compileRuleset,
  type RulesetCompileResult,
  type RulesetCompileError,
} from "./rulesetCompiler.js";
export { scan } from "./detectors.js";
export {
  RedactionStatus,
  resolveBodyRedactor,
  type IBodyRedactor,
  type RedactionResult,
} from "./bodyRedactor.js";
export { JsonBodyRedactor } from "./jsonBodyRedactor.js";
export { XmlBodyRedactor } from "./xmlBodyRedactor.js";
