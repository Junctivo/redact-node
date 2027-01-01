import { isUtf8 } from "node:buffer";
import { RedactionAction, MaskShape, UnknownPiiPolicy, applyMask } from "./model.js";
import { TrieNode } from "./trieNode.js";
import { tokenize } from "./hmacTokenizer.js";
import { scan } from "./detectors.js";
import {
  RedactionStatus,
  malformed,
  registerBodyRedactor,
  type IBodyRedactor,
  type RedactionResult,
} from "./bodyRedactor.js";
import type { CompiledRuleset } from "./compiledRuleset.js";
import type { RedactionKeyring } from "./keyring.js";

/**
 * The structured JSON redactor (SPEC-cert-gateway-architecture §5.2 "structured
 * pass"): a single-pass, no-DOM scan over the source, walking the compiled trie
 * NFA-style (an active-state set per depth; recursive-descent nodes are sticky).
 * `drop` is decidable from the property name alone, so a dropped property's name
 * and value are never written. Raw number literals are preserved (`1.50` ≠ `1.5`);
 * strings are re-encoded to standard JSON. Malformed input (bad JSON, comments,
 * trailing content, depth > 64) yields `MalformedInput` — never an exception —
 * and the caller discards the output. Faithful port of `JsonBodyRedactor.cs`;
 * validated byte-for-byte against the shared `sdk-protocol` fixtures.
 */

const MAX_DEPTH = 64;
const CONTAINER_PLACEHOLDER = "[redacted:container]";

interface ReadString {
  value: string;
}

interface StateSet {
  start: number;
  count: number;
}

interface ValueContext extends StateSet {
  action: RedactionAction;
  mask: MaskShape;
  freetext: boolean;
}

class Pass {
  private readonly src: string;
  private pos = 0;
  private depth = 0;
  private readonly out: string[] = [];
  private readonly states: TrieNode[] = [];
  redacted = 0;
  readonly counter = { hits: 0 };

  constructor(
    src: string,
    private readonly rules: CompiledRuleset,
    private readonly keys: RedactionKeyring,
  ) {
    this.src = src;
  }

  run(): string {
    this.ws();
    this.appendClosure(this.rules.bodyRoot, 0);
    const rootStates = { start: 0, count: this.states.length };
    const { action, mask, freetext } = this.resolve(rootStates.start, rootStates.count);
    this.redactResolvedValue(rootStates, action, mask, freetext);
    this.ws();
    if (this.pos !== this.src.length) {
      throw new SyntaxError("trailing content after JSON value.");
    }
    return this.out.join("");
  }

  // ---------------------------------------------------------------- emitting

  private redactResolvedValue(
    states: StateSet,
    action: RedactionAction,
    mask: MaskShape,
    freetext: boolean,
  ): void {
    this.ws();
    const c = this.peek();
    if (c === "{" || c === "[") {
      if (action !== RedactionAction.None) {
        // A scalar action (hash/tokenize/mask) matched a container value.
        this.skipValue();
        this.out.push(JSON.stringify(CONTAINER_PLACEHOLDER));
        this.redacted++;
        return;
      }
      if (c === "{") {
        this.redactObject(states, freetext);
      } else {
        this.redactArray(states, freetext);
      }
      return;
    }
    this.redactScalar(action, mask, freetext);
  }

  private redactObject(states: StateSet, inheritFreetext: boolean): void {
    this.enter();
    this.expect("{");
    this.out.push("{");
    this.ws();
    if (this.peek() === "}") {
      this.pos++;
      this.out.push("}");
      this.leave();
      return;
    }

    let first = true;
    for (;;) {
      this.ws();
      const key = this.readString();
      this.ws();
      this.expect(":");

      const context = this.transitionName(states.start, states.count, key.value, inheritFreetext);

      if (context.action === RedactionAction.Drop) {
        this.ws();
        this.skipValue();
        this.states.length = context.start;
        this.redacted++;
      } else {
        if (!first) this.out.push(",");
        first = false;
        this.out.push(JSON.stringify(key.value)); // re-encoded property name
        this.out.push(":");
        this.redactResolvedValue(context, context.action, context.mask, context.freetext);
        this.states.length = context.start;
      }

      this.ws();
      const sep = this.peek();
      if (sep === ",") {
        this.pos++;
        continue;
      }
      if (sep === "}") {
        this.pos++;
        this.out.push("}");
        break;
      }
      throw new SyntaxError("expected ',' or '}' in object.");
    }
    this.leave();
  }

  private redactArray(states: StateSet, inheritFreetext: boolean): void {
    this.enter();
    this.expect("[");
    this.out.push("[");

    // Element transitions are identical for every element: compute once.
    const elem = this.transitionElement(states.start, states.count, inheritFreetext);

    this.ws();
    if (this.peek() === "]") {
      this.pos++;
      this.out.push("]");
      this.states.length = elem.start;
      this.leave();
      return;
    }

    let first = true;
    for (;;) {
      this.ws();
      if (elem.action === RedactionAction.Drop) {
        this.skipValue(); // array-element drop: element vanishes, array stays valid
        this.redacted++;
      } else {
        if (!first) this.out.push(",");
        first = false;
        this.redactResolvedValue(elem, elem.action, elem.mask, elem.freetext);
        this.states.length = elem.start + elem.count;
      }

      this.ws();
      const sep = this.peek();
      if (sep === ",") {
        this.pos++;
        continue;
      }
      if (sep === "]") {
        this.pos++;
        this.out.push("]");
        break;
      }
      throw new SyntaxError("expected ',' or ']' in array.");
    }
    this.states.length = elem.start;
    this.leave();
  }

  private redactScalar(action: RedactionAction, mask: MaskShape, freetext: boolean): void {
    this.ws();
    const c = this.peek();

    if (c === '"') {
      const value = this.readString().value;
      switch (action) {
        case RedactionAction.Hash:
        case RedactionAction.TokenizeTyped:
          this.out.push(JSON.stringify(tokenize(value, this.keys)));
          this.redacted++;
          return;
        case RedactionAction.Mask:
          this.out.push(JSON.stringify(applyMask(value, mask)));
          this.redacted++;
          return;
        default: {
          const scanCtx = this.shouldScanFreetext(freetext);
          if (scanCtx.scan) {
            const rewritten = scan(
              value,
              this.rules.freetext.detectors,
              scanCtx.hashReplacement,
              this.keys,
              this.counter,
            );
            this.out.push(JSON.stringify(rewritten !== null ? rewritten : value));
          } else {
            this.out.push(JSON.stringify(value));
          }
          return;
        }
      }
    }

    if (c === "-" || (c >= "0" && c <= "9")) {
      const raw = this.readNumberRaw();
      switch (action) {
        case RedactionAction.Hash:
        case RedactionAction.TokenizeTyped:
          // Token over the literal JSON text (documented on the tokenizer).
          this.out.push(JSON.stringify(tokenize(raw, this.keys)));
          this.redacted++;
          return;
        case RedactionAction.Mask:
          this.out.push("0"); // type-shape preserved, value gone
          this.redacted++;
          return;
        default: {
          // §5.2 final sweep must also see numeric tokens — a Luhn-valid PAN sent
          // as a bare JSON number would otherwise survive. A hit turns the value
          // into a string (the JSON type changes, same as the .NET path).
          const scanCtx = this.shouldScanFreetext(freetext);
          if (scanCtx.scan) {
            const rewritten = scan(
              raw,
              this.rules.freetext.detectors,
              scanCtx.hashReplacement,
              this.keys,
              this.counter,
            );
            if (rewritten !== null) {
              this.out.push(JSON.stringify(rewritten));
              return;
            }
          }
          this.out.push(raw);
          return;
        }
      }
    }

    if (c === "t" || c === "f") {
      const literal = c === "t" ? "true" : "false";
      this.readLiteral(literal);
      switch (action) {
        case RedactionAction.Hash:
        case RedactionAction.TokenizeTyped:
          this.out.push(JSON.stringify(tokenize(literal, this.keys)));
          this.redacted++;
          return;
        case RedactionAction.Mask:
          this.out.push("false"); // type-shape preserved, value gone
          this.redacted++;
          return;
        default:
          this.out.push(literal);
          return;
      }
    }

    if (c === "n") {
      this.readLiteral("null");
      this.out.push("null"); // null carries no information; passes through
      return;
    }

    throw new SyntaxError(`unexpected token '${c}'.`);
  }

  private shouldScanFreetext(freetext: boolean): { scan: boolean; hashReplacement: boolean } {
    const detectorCount = this.rules.freetext.detectors.size;
    const scanAsFreetext = freetext && detectorCount > 0;
    const scanUnknown =
      !scanAsFreetext &&
      this.rules.freetext.scanUnknown &&
      this.rules.unknownPiiPolicy !== UnknownPiiPolicy.Off &&
      detectorCount > 0;
    const hashReplacement =
      scanAsFreetext || this.rules.unknownPiiPolicy === UnknownPiiPolicy.DetectAndHash;
    return { scan: scanAsFreetext || scanUnknown, hashReplacement };
  }

  // --------------------------------------------------------------- skipping

  private skipValue(): void {
    this.ws();
    const c = this.peek();
    if (c === '"') {
      this.readString();
    } else if (c === "-" || (c >= "0" && c <= "9")) {
      this.readNumberRaw();
    } else if (c === "{") {
      this.skipObject();
    } else if (c === "[") {
      this.skipArray();
    } else if (c === "t") {
      this.readLiteral("true");
    } else if (c === "f") {
      this.readLiteral("false");
    } else if (c === "n") {
      this.readLiteral("null");
    } else {
      throw new SyntaxError(`unexpected token '${c}'.`);
    }
  }

  private skipObject(): void {
    this.enter();
    this.expect("{");
    this.ws();
    if (this.peek() === "}") {
      this.pos++;
      this.leave();
      return;
    }
    for (;;) {
      this.ws();
      this.readString();
      this.ws();
      this.expect(":");
      this.skipValue();
      this.ws();
      const sep = this.peek();
      if (sep === ",") {
        this.pos++;
        continue;
      }
      if (sep === "}") {
        this.pos++;
        break;
      }
      throw new SyntaxError("expected ',' or '}' in object.");
    }
    this.leave();
  }

  private skipArray(): void {
    this.enter();
    this.expect("[");
    this.ws();
    if (this.peek() === "]") {
      this.pos++;
      this.leave();
      return;
    }
    for (;;) {
      this.skipValue();
      this.ws();
      const sep = this.peek();
      if (sep === ",") {
        this.pos++;
        continue;
      }
      if (sep === "]") {
        this.pos++;
        break;
      }
      throw new SyntaxError("expected ',' or ']' in array.");
    }
    this.leave();
  }

  // ------------------------------------------------------------- primitives

  private peek(): string {
    if (this.pos >= this.src.length) {
      throw new SyntaxError("unexpected end of input.");
    }
    return this.src[this.pos]!;
  }

  private expect(ch: string): void {
    if (this.pos >= this.src.length || this.src[this.pos] !== ch) {
      throw new SyntaxError(`expected '${ch}'.`);
    }
    this.pos++;
  }

  private ws(): void {
    while (this.pos < this.src.length) {
      const c = this.src[this.pos]!;
      if (c === " " || c === "\t" || c === "\n" || c === "\r") {
        this.pos++;
      } else {
        break;
      }
    }
  }

  private enter(): void {
    if (++this.depth > MAX_DEPTH) {
      throw new SyntaxError(`depth exceeds ${MAX_DEPTH}.`);
    }
  }

  private leave(): void {
    this.depth--;
  }

  private readString(): ReadString {
    if (this.src[this.pos] !== '"') {
      throw new SyntaxError("expected string.");
    }
    this.pos++;
    const start = this.pos;
    for (;;) {
      if (this.pos >= this.src.length) {
        throw new SyntaxError("unterminated string.");
      }
      const code = this.src.charCodeAt(this.pos);
      if (code === 0x22) {
        const value = this.src.slice(start, this.pos);
        this.pos++;
        return { value };
      }
      if (code === 0x5c) {
        break;
      }
      if (code < 0x20) {
        throw new SyntaxError("control character in string.");
      }
      this.pos++;
    }

    let value = this.src.slice(start, this.pos);
    for (;;) {
      if (this.pos >= this.src.length) {
        throw new SyntaxError("unterminated string.");
      }
      const c = this.src[this.pos]!;
      if (c === '"') {
        this.pos++;
        return { value };
      }
      if (c === "\\") {
        this.pos++;
        if (this.pos >= this.src.length) {
          throw new SyntaxError("unterminated escape.");
        }
        const e = this.src[this.pos]!;
        switch (e) {
          case '"':
            value += '"';
            break;
          case "\\":
            value += "\\";
            break;
          case "/":
            value += "/";
            break;
          case "b":
            value += "\b";
            break;
          case "f":
            value += "\f";
            break;
          case "n":
            value += "\n";
            break;
          case "r":
            value += "\r";
            break;
          case "t":
            value += "\t";
            break;
          case "u": {
            const hex = this.src.slice(this.pos + 1, this.pos + 5);
            if (hex.length !== 4 || !/^[0-9a-fA-F]{4}$/.test(hex)) {
              throw new SyntaxError("invalid \\u escape.");
            }
            value += String.fromCharCode(parseInt(hex, 16));
            this.pos += 4;
            break;
          }
          default:
            throw new SyntaxError(`invalid escape '\\${e}'.`);
        }
        this.pos++;
      } else if (c.charCodeAt(0) < 0x20) {
        throw new SyntaxError("control character in string.");
      } else {
        value += c;
        this.pos++;
      }
    }
  }

  private readNumberRaw(): string {
    const start = this.pos;
    if (this.src[this.pos] === "-") this.pos++;
    if (this.src[this.pos] === "0") {
      this.pos++;
    } else if (this.isDigit(this.src[this.pos])) {
      while (this.isDigit(this.src[this.pos])) this.pos++;
    } else {
      throw new SyntaxError("invalid number.");
    }
    if (this.src[this.pos] === ".") {
      this.pos++;
      if (!this.isDigit(this.src[this.pos])) throw new SyntaxError("invalid number fraction.");
      while (this.isDigit(this.src[this.pos])) this.pos++;
    }
    if (this.src[this.pos] === "e" || this.src[this.pos] === "E") {
      this.pos++;
      if (this.src[this.pos] === "+" || this.src[this.pos] === "-") this.pos++;
      if (!this.isDigit(this.src[this.pos])) throw new SyntaxError("invalid number exponent.");
      while (this.isDigit(this.src[this.pos])) this.pos++;
    }
    return this.src.slice(start, this.pos);
  }

  private readLiteral(word: string): void {
    if (this.src.slice(this.pos, this.pos + word.length) !== word) {
      throw new SyntaxError(`expected '${word}'.`);
    }
    this.pos += word.length;
  }

  private isDigit(c: string | undefined): boolean {
    return c !== undefined && c >= "0" && c <= "9";
  }

  // ------------------------------------------------------------- trie machinery

  private transitionName(
    sourceStart: number,
    sourceCount: number,
    name: string,
    inheritFreetext: boolean,
  ): ValueContext {
    const start = this.states.length;
    for (let i = sourceStart; i < sourceStart + sourceCount; i++) {
      const node = this.states[i]!;
      if (node.isDescendant) {
        this.appendClosure(node, start);
      }
      const child = node.children.get(name);
      if (child) {
        this.appendClosure(child, start);
      }
    }

    const resolved = this.resolve(start, this.states.length - start);
    return {
      start,
      count: this.states.length - start,
      action: resolved.action,
      mask: resolved.mask,
      freetext: resolved.freetext || inheritFreetext,
    };
  }

  private transitionElement(
    sourceStart: number,
    sourceCount: number,
    inheritFreetext: boolean,
  ): ValueContext {
    const start = this.states.length;
    for (let i = sourceStart; i < sourceStart + sourceCount; i++) {
      const node = this.states[i]!;
      if (node.isDescendant) {
        this.appendClosure(node, start);
      }
      if (node.anyIndex) {
        this.appendClosure(node.anyIndex, start);
      }
    }

    const resolved = this.resolve(start, this.states.length - start);
    return {
      start,
      count: this.states.length - start,
      action: resolved.action,
      mask: resolved.mask,
      freetext: resolved.freetext || inheritFreetext,
    };
  }

  private appendClosure(node: TrieNode, segmentStart: number): void {
    let current: TrieNode | null = node;
    while (current !== null) {
      let present = false;
      for (let i = segmentStart; i < this.states.length; i++) {
        if (this.states[i] === current) {
          present = true;
          break;
        }
      }
      if (!present) {
        this.states.push(current);
      }
      current = current.descendant;
    }
  }

  private resolve(
    start: number,
    count: number,
  ): { action: RedactionAction; mask: MaskShape; freetext: boolean } {
    let action = RedactionAction.None;
    let mask = MaskShape.Full;
    let freetext = false;
    for (let i = start; i < start + count; i++) {
      const node = this.states[i]!;
      if (node.action > action) {
        action = node.action; // enum order = destructiveness ranking
        mask = node.mask;
      }
      freetext ||= node.isFreetext;
    }
    return { action, mask, freetext };
  }
}

class JsonBodyRedactorImpl implements IBodyRedactor {
  readonly format = "json";

  redact(input: Buffer, rules: CompiledRuleset, keys: RedactionKeyring): RedactionResult {
    if (!isUtf8(input)) return malformed;
    const pass = new Pass(input.toString("utf8"), rules, keys);
    try {
      const output = pass.run();
      return {
        status: RedactionStatus.Rewritten,
        output: Buffer.from(output, "utf8"),
        valuesRedacted: pass.redacted,
        detectorHits: pass.counter.hits,
      };
    } catch {
      // Malformed JSON (bad syntax, comments, trailing content, depth > 64) —
      // never an exception to the caller; the body is dropped.
      return malformed;
    }
  }
}

export const JsonBodyRedactor = new JsonBodyRedactorImpl();
registerBodyRedactor(JsonBodyRedactor);
