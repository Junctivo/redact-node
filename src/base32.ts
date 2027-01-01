/**
 * RFC 4648 base32 encoder — lowercase, no padding — for redaction HMAC tokens
 * (SPEC-cert-gateway-architecture §5.2 "base32 token"). Encode-only: tokens are
 * opaque replacement values; nothing ever decodes one. Port of `Base32.cs` in
 * `Junctivo/redact-dotnet`; a 32-byte digest encodes to 52 lowercase chars.
 */

const ALPHABET = "abcdefghijklmnopqrstuvwxyz234567";

export function base32Encode(data: Uint8Array): string {
  if (data.length === 0) {
    return "";
  }

  // 5 bytes -> 8 chars; partial final group emitted without padding.
  const result = new Array<string>(Math.floor((data.length * 8 + 4) / 5));
  let bitBuffer = 0;
  let bitCount = 0;
  let written = 0;

  for (const b of data) {
    bitBuffer = (bitBuffer << 8) | b;
    bitCount += 8;
    while (bitCount >= 5) {
      bitCount -= 5;
      result[written++] = ALPHABET[(bitBuffer >>> bitCount) & 0x1f]!;
    }
  }

  if (bitCount > 0) {
    result[written++] = ALPHABET[(bitBuffer << (5 - bitCount)) & 0x1f]!;
  }

  return result.join("");
}
