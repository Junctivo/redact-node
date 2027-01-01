import { DetectorKind } from "./model.js";
import { tokenize } from "./hmacTokenizer.js";
import type { RedactionKeyring } from "./keyring.js";

/**
 * The regex detector layer (SPEC-cert-gateway-architecture §5.2): RE2-style
 * discipline — no backreferences, no lookarounds; bounded quantifiers. PAN
 * candidates are post-validated in code (digit count, non-digit boundaries, Luhn
 * checksum) to kill false positives. A cheap character pre-scan (any '@' / enough
 * digits) keeps the common clean string regex-free. Port of `Detectors.cs`.
 */

const PAN_MARKER = "[redacted:pan_luhn]";
const EMAIL_MARKER = "[redacted:email]";

// 12–19 digits with optional single space/hyphen separators; 13..19 enforced in
// code after separator strip so the pattern itself stays backtrack-cheap.
const PAN_CANDIDATE = /[0-9](?:[ -]?[0-9]){11,18}/g;

interface Hit {
  start: number;
  length: number;
  replacement: string;
}

/**
 * Scans one string value; returns the rewritten string, or null when nothing
 * matched. `hashReplacement` = true replaces matches with deterministic HMAC
 * tokens (declared freetext fields, detect_and_hash); false replaces with
 * `[redacted:…]` markers (detect_and_drop).
 */
export function scan(
  text: string,
  detectors: ReadonlySet<DetectorKind>,
  hashReplacement: boolean,
  keys: RedactionKeyring,
  counter: { hits: number },
): string | null {
  let digits = 0;
  let hasAt = false;
  for (const c of text) {
    if (c >= "0" && c <= "9") {
      digits++;
    } else if (c === "@") {
      hasAt = true;
    }
  }

  const tryPan = digits >= 13 && detectors.has(DetectorKind.PanLuhn);
  const tryEmail = hasAt && detectors.has(DetectorKind.Email);
  if (!tryPan && !tryEmail) {
    return null;
  }

  let firstStart = -1;
  let firstLength = 0;
  let firstReplacement = "";
  let hits: Hit[] | undefined;

  if (tryPan) {
    PAN_CANDIDATE.lastIndex = 0;
    for (const match of text.matchAll(PAN_CANDIDATE)) {
      const index = match.index;
      const value = match[0];
      if (!isPanBoundary(text, index, value.length) || !isLuhnValidPan(value)) {
        continue;
      }
      addHit({
        start: index,
        length: value.length,
        replacement: hashReplacement ? tokenize(value, keys) : PAN_MARKER,
      });
    }
  }

  if (tryEmail) {
    for (const match of emailMatches(text)) {
      addHit({
        start: match.start,
        length: match.length,
        replacement: hashReplacement ? tokenize(text.slice(match.start, match.start + match.length), keys) : EMAIL_MARKER,
      });
    }
  }

  if (firstStart < 0) {
    return null;
  }

  if (hits === undefined) {
    counter.hits++;
    return text.slice(0, firstStart) + firstReplacement + text.slice(firstStart + firstLength);
  }

  // Stable sort by start; PAN hits were collected before email hits, so ties
  // keep that order (matches the reference's collection order).
  hits.sort((a, b) => a.start - b.start);

  let result = "";
  let position = 0;
  for (const hit of hits) {
    if (hit.start < position) {
      continue; // overlap with an earlier (already replaced) match
    }
    result += text.slice(position, hit.start);
    result += hit.replacement;
    position = hit.start + hit.length;
    counter.hits++;
  }

  result += text.slice(position);
  return result;

  function addHit(hit: Hit): void {
    if (firstStart < 0) {
      firstStart = hit.start;
      firstLength = hit.length;
      firstReplacement = hit.replacement;
      return;
    }

    hits ??= [{ start: firstStart, length: firstLength, replacement: firstReplacement }];
    hits.push(hit);
  }
}

/** Linear-time equivalent of the deliberately small email detector grammar. */
function* emailMatches(text: string): Generator<{ start: number; length: number }> {
  for (let at = 0; at < text.length; at++) {
    if (text.charCodeAt(at) !== 64) continue;

    let start = at;
    while (start > 0 && isEmailLocal(text.charCodeAt(start - 1))) start--;
    if (start === at) continue;

    let end = at + 1;
    while (end < text.length && isEmailDomain(text.charCodeAt(end))) end++;
    if (end === at + 1) continue;

    let suffixStart = end;
    while (suffixStart > at + 1 && isAsciiLetter(text.charCodeAt(suffixStart - 1))) suffixStart--;
    if (end - suffixStart < 2 || suffixStart <= at + 2 || text.charCodeAt(suffixStart - 1) !== 46) continue;

    yield { start, length: end - start };
    at = end - 1;
  }
}

function isEmailLocal(code: number): boolean {
  return isAsciiLetter(code) || isAsciiDigit(code) || code === 46 || code === 95 || code === 37 || code === 43 || code === 45;
}

function isEmailDomain(code: number): boolean {
  return isAsciiLetter(code) || isAsciiDigit(code) || code === 46 || code === 45;
}

function isAsciiLetter(code: number): boolean {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

/** Boundary chars must not be digits — a 20+-digit run is an id, not a PAN. */
function isPanBoundary(text: string, index: number, length: number): boolean {
  const before = index === 0 || !isAsciiDigit(text.charCodeAt(index - 1));
  const after = index + length === text.length || !isAsciiDigit(text.charCodeAt(index + length));
  return before && after;
}

function isAsciiDigit(code: number): boolean {
  return code >= 48 && code <= 57;
}

function isLuhnValidPan(candidate: string): boolean {
  const digits: number[] = [];
  for (let i = 0; i < candidate.length; i++) {
    const code = candidate.charCodeAt(i);
    if (isAsciiDigit(code)) {
      if (digits.length === 19) {
        return false; // > 19 digits is not a PAN
      }
      digits.push(code - 48);
    }
  }

  if (digits.length < 13) {
    return false;
  }

  let sum = 0;
  let doubleIt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let digit = digits[i]!;
    if (doubleIt) {
      digit *= 2;
      if (digit > 9) {
        digit -= 9;
      }
    }
    sum += digit;
    doubleIt = !doubleIt;
  }

  return sum % 10 === 0;
}
