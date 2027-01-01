import { createHmac } from "node:crypto";
import { base32Encode } from "./base32.js";
import type { RedactionKeyring } from "./keyring.js";

/**
 * Deterministic tokenization (SPEC-cert-gateway-architecture §5.2 "hash"):
 * `jnr_v{keyVersion}_{base32(HMAC-SHA-256(key, value))}` — full 32-byte digest,
 * 52 lowercase base32 chars. Same tenant + key version + value ⇒ same token, so
 * equality assertions and cross-request joins survive redaction. Numbers are
 * tokenized over their literal JSON text (`1.50` ≠ `1.5`). Port of
 * `HmacTokenizer.cs`.
 */
export function tokenize(valueUtf8: Buffer | string, keys: RedactionKeyring): string {
  const hmac = createHmac("sha256", keys.hmacKey);
  if (typeof valueUtf8 === "string") {
    hmac.update(valueUtf8, "utf8");
  } else {
    hmac.update(valueUtf8);
  }
  const digest = hmac.digest();
  return `jnr_v${keys.hmacKeyVersion}_${base32Encode(digest)}`;
}
