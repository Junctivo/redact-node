/**
 * Parser for the JSONPath subset admitted in redaction paths
 * (SPEC-cert-gateway-architecture §5.2): child (`$.a.b`, `$['a b']`), recursive
 * descent (`$..name`), wildcard array index (`[*]`). Filter expressions, numeric
 * indexes, slices and unions are excluded by design — they are rejected here with
 * messages that name the supported subset, because a redaction path that silently
 * matched nothing would be a data leak. Port of `JsonPathParser.cs`.
 */

/** One segment of a parsed redaction path. `name === null` = wildcard array index (`[*]`). */
export interface PathSegment {
  readonly name: string | null;
  readonly descendant: boolean;
}

export const SUPPORTED_SUBSET =
  "child ($.a.b), quoted child ($['a b']), recursive descent ($..name), wildcard array index ([*])";

export type ParseResult =
  | { ok: true; segments: PathSegment[] }
  | { ok: false; error: string };

export function parsePath(path: string, subject = "redaction path"): ParseResult {
  if (path == null || path.trim().length === 0) {
    return { ok: false, error: "path is empty." };
  }

  if (path[0] !== "$") {
    return { ok: false, error: `"${path}" — a ${subject} must start with '$'.` };
  }

  const result: PathSegment[] = [];
  let i = 1;
  while (i < path.length) {
    let descendant = false;
    if (path[i] === ".") {
      i++;
      if (i < path.length && path[i] === ".") {
        descendant = true;
        i++;
      }

      if (i >= path.length) {
        return { ok: false, error: `"${path}" — trailing '.' without a segment.` };
      }

      // "$.name" / "$..name"; "$..['name']" and "$..[*]" fall through to '['.
      if (path[i] !== "[") {
        const bare = readBareName(path, i);
        if (!bare.ok) {
          return { ok: false, error: bare.error };
        }
        result.push({ name: bare.name, descendant });
        i = bare.next;
        continue;
      }
    }

    if (i < path.length && path[i] === "[") {
      const bracket = readBracket(path, i, subject);
      if (!bracket.ok) {
        return { ok: false, error: bracket.error };
      }
      result.push({ name: bracket.segment.name, descendant });
      i = bracket.next;
      continue;
    }

    return {
      ok: false,
      error:
        `"${path}" — unexpected character '${path[i]}' at position ${i}. ` +
        `Supported: ${SUPPORTED_SUBSET}.`,
    };
  }

  if (result.length === 0) {
    return {
      ok: false,
      error: `"${path}" — '$' alone selects the whole body; a ${subject} must name a location.`,
    };
  }

  return { ok: true, segments: result };
}

type BareResult = { ok: true; name: string; next: number } | { ok: false; error: string };

function readBareName(path: string, i: number): BareResult {
  const start = i;
  while (i < path.length && path[i] !== "." && path[i] !== "[") {
    const c = path[i]!;
    if (!isAsciiLetterOrDigit(c) && c !== "_" && c !== "-") {
      return {
        ok: false,
        error:
          `"${path}" — '${c}' is not valid in a bare segment name; ` +
          "quote names with special characters as ['name'].",
      };
    }
    i++;
  }

  if (i === start) {
    return { ok: false, error: `"${path}" — empty segment name at position ${start}.` };
  }

  return { ok: true, name: path.slice(start, i), next: i };
}

type BracketResult =
  | { ok: true; segment: PathSegment; next: number }
  | { ok: false; error: string };

function readBracket(path: string, i: number, subject: string): BracketResult {
  const start = i;
  i++; // consume '['

  if (i < path.length && path[i] === "*") {
    if (i + 1 >= path.length || path[i + 1] !== "]") {
      return { ok: false, error: `"${path}" — '[*' must close as '[*]'.` };
    }
    return { ok: true, segment: { name: null, descendant: false }, next: i + 2 };
  }

  if (i < path.length && path[i] === "'") {
    i++;
    const nameStart = i;
    while (i < path.length && path[i] !== "'") {
      i++;
    }

    if (i >= path.length || i + 1 >= path.length || path[i + 1] !== "]") {
      return {
        ok: false,
        error: `"${path}" — quoted segment starting at position ${start} must close as ['name'].`,
      };
    }

    if (i === nameStart) {
      return { ok: false, error: `"${path}" — empty quoted segment name.` };
    }

    return { ok: true, segment: { name: path.slice(nameStart, i), descendant: false }, next: i + 2 };
  }

  // Precise messages for the excluded constructs — the ones users will try.
  let error: string;
  if (i < path.length && path[i] === "?") {
    error = `"${path}" — filter expressions are not supported in ${subject}s. Supported: ${SUPPORTED_SUBSET}.`;
  } else if (i < path.length && isAsciiDigit(path[i]!)) {
    error =
      `"${path}" — numeric array indexes are not supported in ${subject}s ` +
      `(a path pinned to one index breaks silently when the array grows); use [*]. ` +
      `Supported: ${SUPPORTED_SUBSET}.`;
  } else {
    error = `"${path}" — unsupported bracket segment at position ${start}. Supported: ${SUPPORTED_SUBSET}.`;
  }
  return { ok: false, error };
}

function isAsciiLetterOrDigit(c: string): boolean {
  return /[A-Za-z0-9]/.test(c);
}

function isAsciiDigit(c: string): boolean {
  return c >= "0" && c <= "9";
}
