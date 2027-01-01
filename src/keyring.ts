/**
 * The unwrapped per-tenant redaction HMAC key handed to the redactor for one
 * pass. The version rides inside every emitted token (`jnr_v{N}_…`): after a
 * rotation, old tokens remain queryable by their embedded version; equality
 * across versions is unsupported by design. Port of `RedactionKeyring.cs`.
 */
export class RedactionKeyring {
  readonly hmacKey: Buffer;
  readonly hmacKeyVersion: number;

  constructor(hmacKey: Buffer | Uint8Array, hmacKeyVersion: number) {
    if (hmacKey == null) {
      throw new Error("hmacKey is required.");
    }
    if (!Number.isInteger(hmacKeyVersion) || hmacKeyVersion < 1) {
      throw new RangeError("hmacKeyVersion must be an integer >= 1.");
    }
    this.hmacKey = Buffer.isBuffer(hmacKey) ? hmacKey : Buffer.from(hmacKey);
    this.hmacKeyVersion = hmacKeyVersion;
  }
}
