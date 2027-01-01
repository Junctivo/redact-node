/**
 * Redaction domain model — enums and shared mask shapes. Port of
 * `RedactionModel.cs`. Numeric order of `RedactionAction` is the destructiveness
 * ranking: when several rules match one value, the highest wins
 * (Drop > Hash > TokenizeTyped > Mask).
 */

export enum RedactionAction {
  None = 0,
  Mask = 1,
  TokenizeTyped = 2,
  Hash = 3,
  Drop = 4,
}

/** Shape-preserving mask variants (§5.2 "mask"). */
export enum MaskShape {
  /** Value replaced by `***` (no length leak). */
  Full = 0,
  /** Keep the last four characters: `***1234`. */
  Last4 = 1,
  /** Email shape: `j***@d***.com` (first char of local and domain + TLD). */
  Domain = 2,
}

/** The `defaults.unknown_pii_policy` knob (§5.1) for detector hits in undeclared strings. */
export enum UnknownPiiPolicy {
  Off = 0,
  DetectAndHash = 1,
  DetectAndDrop = 2,
}

/** Regex detector layer (§5.2). S1.3 ships pan_luhn and email. */
export enum DetectorKind {
  PanLuhn = 0,
  Email = 1,
}

/** The §5.2 mask shapes, shared by the JSON and XML redactors. */
export function applyMask(value: string, shape: MaskShape): string {
  switch (shape) {
    case MaskShape.Last4:
      return value.length > 4 ? `***${value.slice(-4)}` : "***";

    case MaskShape.Domain: {
      // j***@d***.com — first char of local and domain + the TLD.
      const at = value.indexOf("@");
      if (at < 1 || at === value.length - 1) {
        return "***";
      }
      const domain = value.slice(at + 1);
      const lastDot = domain.lastIndexOf(".");
      return lastDot < 1 ? "***" : `${value[0]}***@${domain[0]}***${domain.slice(lastDot)}`;
    }

    default:
      return "***";
  }
}
