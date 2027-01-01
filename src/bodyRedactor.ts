import type { CompiledRuleset } from "./compiledRuleset.js";
import type { RedactionKeyring } from "./keyring.js";

/**
 * Format-neutral body redaction (SPEC-cert-gateway-architecture §5.2). One
 * implementation per `capture_events.content_format` value (json, xml).
 * Implementations are pure CPU over in-memory buffers, stateless, and shared
 * across requests. A redactor never throws for bad input: malformed bodies come
 * back as `MalformedInput` and the caller owns the safety policy (drop the body
 * rather than persist unredacted bytes). Port of `IBodyRedactor.cs`.
 */
export interface IBodyRedactor {
  /** The `content_format` value this redactor handles ("json"). */
  readonly format: string;
  redact(input: Buffer, rules: CompiledRuleset, keys: RedactionKeyring): RedactionResult;
}

export enum RedactionStatus {
  /** `output` holds the complete redacted body. */
  Rewritten = 0,
  /** Input was not valid; `output` is null and the caller must drop the body. */
  MalformedInput = 1,
}

/** Outcome plus counts for metrics/audit (values hit by path rules; detector replacements). */
export interface RedactionResult {
  readonly status: RedactionStatus;
  readonly output: Buffer | null;
  readonly valuesRedacted: number;
  readonly detectorHits: number;
}

export const malformed: RedactionResult = {
  status: RedactionStatus.MalformedInput,
  output: null,
  valuesRedacted: 0,
  detectorHits: 0,
};

// The registry is populated by the redactor modules to avoid an import cycle.
const registry = new Map<string, IBodyRedactor>();

export function registerBodyRedactor(redactor: IBodyRedactor): void {
  registry.set(redactor.format, redactor);
}

/**
 * Content-format → redactor. Null for formats without an implementation
 * (text/binary have no structured redactor by design) — the caller decides what
 * an unhandled format means; the SDK's answer is "do not persist the body".
 */
export function resolveBodyRedactor(contentFormat: string | null | undefined): IBodyRedactor | null {
  if (contentFormat == null) return null;
  return registry.get(contentFormat) ?? null;
}
