import sax from "sax";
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
 * The streaming XML redactor (SPEC-cert-gateway-architecture §5.2 "XML via
 * XmlReader equivalent"): a single push-parse over `sax` → a custom writer, no
 * DOM. The SAME compiled trie the JSON pass walks is evaluated NFA-style over the
 * XML structure:
 * - a name edge matches a child element OR an attribute by **local name**
 *   (namespaces are prefix-noise; rules match local names);
 * - the `[*]` edge matches any child element (JSON's array element = XML's
 *   repeated child);
 * - `..` descendant scopes stay active at every depth, as in JSON.
 *
 * Root anchoring mirrors JSON: the document element IS the root context — its
 * children are the "$" properties (so `$.secret` redacts `<r><secret>` exactly as
 * it redacts `{"secret":…}`, and `$.order.card` does NOT match `<order><card>`).
 * A SOAP envelope is structure, not data: Envelope/Header/Body and the Body
 * payload element keep the root context. WS-Security (`wsse:Security`) blocks are
 * structurally stripped; comments and PIs are dropped; DTDs are prohibited (XXE).
 * Malformed input yields `MalformedInput` and the caller discards the output.
 * Faithful port of `XmlBodyRedactor.cs`.
 */

const MAX_DEPTH = 64;
const CONTAINER_PLACEHOLDER = "[redacted:container]";
const XMLNS_URI = "http://www.w3.org/2000/xmlns/";

const WSSE_NAMESPACES = [
  "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd",
  "http://docs.oasis-open.org/wss/oasis-wss-wssecurity-secext-1.1.xsd",
];

const SOAP_NAMESPACES = [
  "http://schemas.xmlsoap.org/soap/envelope/",
  "http://www.w3.org/2003/05/soap-envelope",
];

enum Shell {
  None = 0,
  Document = 1,
  Envelope = 2,
  Body = 3,
}

type FrameKind = "shell" | "element" | "skip" | "replace";

interface Frame {
  kind: FrameKind;
  // shell / element frames:
  setStart: number;
  setCount: number;
  ownedStart: number;
  inheritFreetext: boolean;
  shell: Shell;
  name: string;
  // replace frames:
  action: RedactionAction;
  mask: MaskShape;
  text: string | null;
  textParts: string[] | null;
  hasChild: boolean;
}

interface SaxAttr {
  name: string;
  value: string;
  local: string;
  uri: string;
}

interface SaxTag {
  name: string;
  local: string;
  uri: string;
  attributes: Record<string, SaxAttr>;
}

class Pass {
  private readonly states: TrieNode[] = [];
  private readonly frames: Frame[] = [];
  private readonly out: string[] = [];
  redacted = 0;
  readonly counter = { hits: 0 };
  errored = false;
  private sawElement = false;

  constructor(
    private readonly rules: CompiledRuleset,
    private readonly keys: RedactionKeyring,
  ) {}

  run(input: string): RedactionResult {
    // Seed: the root set closed over descendants. The virtual document frame
    // marks the document element as structural — it IS the root context.
    this.appendClosure(this.rules.bodyRoot, 0);
    const rootCount = this.states.length;
    this.frames.push({
      kind: "shell",
      setStart: 0,
      setCount: rootCount,
      ownedStart: rootCount,
      inheritFreetext: false,
      shell: Shell.Document,
      name: "",
      action: RedactionAction.None,
      mask: MaskShape.Full,
      text: null,
      textParts: null,
      hasChild: false,
    });

    const parser = sax.parser(true, {
      xmlns: true,
      trim: false,
      normalize: false,
      position: false,
    });

    parser.onopentag = (node) => this.onOpen(node as unknown as SaxTag);
    parser.onclosetag = () => this.onClose();
    parser.ontext = (t) => this.onText(t, false);
    parser.oncdata = (t) => this.onText(t, true);
    parser.oncomment = () => {}; // structurally dropped
    parser.onprocessinginstruction = () => {}; // structurally dropped
    parser.ondoctype = () => {
      this.errored = true; // DTDs prohibited (XXE)
    };
    parser.onerror = () => {
      this.errored = true;
    };

    try {
      parser.write(input).close();
    } catch {
      this.errored = true;
    }

    if (this.errored) {
      return malformed;
    }
    // A well-formed XML document must have a root element. Empty, whitespace-only,
    // or comment/PI-only input has none — that is malformed, and the caller must
    // drop it (matches XmlReader's "root element is missing" in the .NET engine).
    if (!this.sawElement) {
      return malformed;
    }
    return {
      status: RedactionStatus.Rewritten,
      output: Buffer.from(this.out.join(""), "utf8"),
      valuesRedacted: this.redacted,
      detectorHits: this.counter.hits,
    };
  }

  // ------------------------------------------------------------------ events

  private onOpen(node: SaxTag): void {
    if (this.errored) return;
    this.sawElement = true; // any element means the document has a root
    const top = this.frames[this.frames.length - 1]!;

    if (top.kind === "skip") {
      this.pushSkip();
      return;
    }
    if (top.kind === "replace") {
      top.hasChild = true;
      this.pushSkip();
      return;
    }

    if (this.frames.length > MAX_DEPTH) {
      this.errored = true;
      return;
    }

    // Structural default: WS-Security blocks carry credentials — always gone.
    if (node.local === "Security" && isWsseNamespace(node.uri)) {
      this.redacted++;
      this.pushSkip();
      return;
    }

    // Structural shells consume no trie edge: the document element and a SOAP
    // envelope's Envelope/Header/Body plus the Body payload element keep the
    // root context.
    const shell = shellFor(top, node);
    if (shell !== null) {
      this.out.push(`<${node.name}${this.redactAttributes(node, top.setStart, top.setCount, top.inheritFreetext)}>`);
      this.frames.push({
        kind: "shell",
        setStart: top.setStart,
        setCount: top.setCount,
        ownedStart: this.states.length,
        inheritFreetext: top.inheritFreetext,
        shell,
        name: node.name,
        action: RedactionAction.None,
        mask: MaskShape.Full,
        text: null,
        textParts: null,
        hasChild: false,
      });
      return;
    }

    const setStart = this.states.length;
    this.transitionElement(top.setStart, top.setCount, node.local);
    const resolved = this.resolve(setStart, this.states.length - setStart);
    const freetext = resolved.freetext || top.inheritFreetext;

    if (resolved.action === RedactionAction.Drop) {
      this.states.length = setStart;
      this.redacted++;
      this.pushSkip();
      return;
    }

    if (
      resolved.action === RedactionAction.Hash ||
      resolved.action === RedactionAction.TokenizeTyped ||
      resolved.action === RedactionAction.Mask
    ) {
      // A scalar action matched the element: its value is replaced wholesale.
      // Attributes go with the value (dropped).
      this.out.push(`<${node.name}>`);
      this.states.length = setStart;
      this.frames.push({
        kind: "replace",
        setStart,
        setCount: 0,
        ownedStart: setStart,
        inheritFreetext: freetext,
        shell: Shell.None,
        name: node.name,
        action: resolved.action,
        mask: resolved.mask,
        text: null,
        textParts: null,
        hasChild: false,
      });
      return;
    }

    // action None: normal element.
    this.out.push(`<${node.name}${this.redactAttributes(node, setStart, this.states.length - setStart, freetext)}>`);
    this.frames.push({
      kind: "element",
      setStart,
      setCount: this.states.length - setStart,
      ownedStart: setStart,
      inheritFreetext: freetext,
      shell: Shell.None,
      name: node.name,
      action: RedactionAction.None,
      mask: MaskShape.Full,
      text: null,
      textParts: null,
      hasChild: false,
    });
  }

  private onClose(): void {
    if (this.errored) return;
    const frame = this.frames.pop();
    if (frame === undefined) {
      this.errored = true;
      return;
    }

    switch (frame.kind) {
      case "skip":
        return;
      case "replace": {
        if (frame.hasChild) {
          this.out.push(escapeXmlText(CONTAINER_PLACEHOLDER));
        } else {
          const text = frame.textParts === null ? frame.text : frame.textParts.join("");
          if (text !== null && text.length > 0) {
            this.out.push(
              escapeXmlText(
                frame.action === RedactionAction.Mask
                  ? applyMask(text, frame.mask)
                  : tokenize(text, this.keys),
              ),
            );
          }
        }
        this.out.push(`</${frame.name}>`);
        this.redacted++;
        return;
      }
      default:
        // shell / element
        this.states.length = frame.ownedStart;
        this.out.push(`</${frame.name}>`);
    }
  }

  private onText(text: string, asCdata: boolean): void {
    if (this.errored) return;
    const top = this.frames[this.frames.length - 1]!;
    if (top.kind === "skip") {
      return;
    }
    if (top.kind === "replace") {
      if (top.text === null) {
        top.text = text;
      } else {
        top.textParts ??= [top.text];
        top.textParts.push(text);
      }
      return;
    }
    const rewritten = this.scanValue(text, top.inheritFreetext);
    if (asCdata && rewritten === text) {
      this.out.push(`<![CDATA[${text}]]>`);
    } else {
      this.out.push(escapeXmlText(rewritten));
    }
  }

  private pushSkip(): void {
    this.frames.push({
      kind: "skip",
      setStart: 0,
      setCount: 0,
      ownedStart: this.states.length,
      inheritFreetext: false,
      shell: Shell.None,
      name: "",
      action: RedactionAction.None,
      mask: MaskShape.Full,
      text: null,
      textParts: null,
      hasChild: false,
    });
  }

  // -------------------------------------------------------------- attributes

  private redactAttributes(
    node: SaxTag,
    setStart: number,
    setCount: number,
    freetext: boolean,
  ): string {
    let parts: string[] | null = null;
    for (const key in node.attributes) {
      const attr = node.attributes[key]!;
      let rendered: string;
      if (attr.uri === XMLNS_URI || attr.name === "xmlns" || attr.name.startsWith("xmlns:")) {
        rendered = ` ${attr.name}="${escapeAttr(attr.value)}"`;
        (parts ??= []).push(rendered);
        continue;
      }

      const leaf = this.transitionLeaf(setStart, setCount, attr.local);
      switch (leaf.action) {
        case RedactionAction.Drop:
          this.redacted++;
          continue;
        case RedactionAction.Hash:
        case RedactionAction.TokenizeTyped:
          rendered = ` ${attr.name}="${escapeAttr(tokenize(attr.value, this.keys))}"`;
          this.redacted++;
          break;
        case RedactionAction.Mask:
          rendered = ` ${attr.name}="${escapeAttr(applyMask(attr.value, leaf.mask))}"`;
          this.redacted++;
          break;
        default:
          rendered = ` ${attr.name}="${escapeAttr(this.scanValue(attr.value, freetext || leaf.freetext))}"`;
          break;
      }
      (parts ??= []).push(rendered);
    }
    return parts === null ? "" : parts.join("");
  }

  private scanValue(value: string, freetext: boolean): string {
    const detectorCount = this.rules.freetext.detectors.size;
    const scanAsFreetext = freetext && detectorCount > 0;
    const scanUnknown =
      !scanAsFreetext &&
      this.rules.freetext.scanUnknown &&
      this.rules.unknownPiiPolicy !== UnknownPiiPolicy.Off &&
      detectorCount > 0;
    if (!scanAsFreetext && !scanUnknown) {
      return value;
    }
    const hashReplacement =
      scanAsFreetext || this.rules.unknownPiiPolicy === UnknownPiiPolicy.DetectAndHash;
    return (
      scan(value, this.rules.freetext.detectors, hashReplacement, this.keys, this.counter) ?? value
    );
  }

  // ------------------------------------------------------------ trie machinery

  private transitionElement(setStart: number, setCount: number, local: string): void {
    const start = this.states.length;
    for (let i = setStart; i < setStart + setCount; i++) {
      const node = this.states[i]!;
      if (node.isDescendant) {
        this.appendClosure(node, start);
      }
      const child = node.children.get(local);
      if (child) {
        this.appendClosure(child, start);
      }
      if (node.anyIndex) {
        this.appendClosure(node.anyIndex, start);
      }
    }
  }

  private transitionLeaf(
    setStart: number,
    setCount: number,
    local: string,
  ): { action: RedactionAction; mask: MaskShape; freetext: boolean } {
    const start = this.states.length;
    for (let i = setStart; i < setStart + setCount; i++) {
      const node = this.states[i]!;
      if (node.isDescendant) {
        this.appendClosure(node, start);
      }
      const child = node.children.get(local);
      if (child) {
        this.appendClosure(child, start);
      }
    }
    const resolved = this.resolve(start, this.states.length - start);
    this.states.length = start; // leaves push nothing durable
    return resolved;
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
        action = node.action;
        mask = node.mask;
      }
      freetext ||= node.isFreetext;
    }
    return { action, mask, freetext };
  }
}

function shellFor(parent: Frame, node: SaxTag): Shell | null {
  switch (parent.shell) {
    case Shell.Document:
      return isSoap(node) && node.local === "Envelope" ? Shell.Envelope : Shell.None;
    case Shell.Envelope:
      if (isSoap(node) && node.local === "Body") return Shell.Body;
      if (isSoap(node) && node.local === "Header") return Shell.None;
      return null;
    case Shell.Body:
      return Shell.None; // the payload element = the root object
    default:
      return null;
  }
}

function isSoap(node: SaxTag): boolean {
  return node.uri === SOAP_NAMESPACES[0] || node.uri === SOAP_NAMESPACES[1];
}

function isWsseNamespace(uri: string): boolean {
  return uri === WSSE_NAMESPACES[0] || uri === WSSE_NAMESPACES[1];
}

function escapeXmlText(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function escapeAttr(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/"/g, "&quot;");
}

class XmlBodyRedactorImpl implements IBodyRedactor {
  readonly format = "xml";

  redact(input: Buffer, rules: CompiledRuleset, keys: RedactionKeyring): RedactionResult {
    try {
      return new Pass(rules, keys).run(decodeXml(input));
    } catch (error) {
      if (error instanceof TypeError || error instanceof RangeError) return malformed;
      throw error;
    }
  }
}

function decodeXml(input: Buffer): string {
  let encoding = "utf-8";
  if (input.length >= 2 && input[0] === 0xff && input[1] === 0xfe) {
    encoding = "utf-16le";
  } else if (input.length >= 2 && input[0] === 0xfe && input[1] === 0xff) {
    encoding = "utf-16be";
  } else if (input.length >= 4 && input[0] === 0x3c && input[1] === 0x00 && input[2] === 0x3f && input[3] === 0x00) {
    encoding = "utf-16le";
  } else if (input.length >= 4 && input[0] === 0x00 && input[1] === 0x3c && input[2] === 0x00 && input[3] === 0x3f) {
    encoding = "utf-16be";
  } else {
    const declaration = input.subarray(0, 256).toString("latin1");
    const match = /<\?xml\s[^>]*encoding\s*=\s*["']([^"']+)["']/i.exec(declaration);
    if (match?.[1]) encoding = match[1];
  }

  return new TextDecoder(encoding, { fatal: true }).decode(input);
}

export const XmlBodyRedactor = new XmlBodyRedactorImpl();
registerBodyRedactor(XmlBodyRedactor);
