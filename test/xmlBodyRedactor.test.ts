import { describe, it, expect } from "vitest";
import {
  RedactionKeyring,
  compileRuleset,
  XmlBodyRedactor,
  RedactionStatus,
  type CompiledRuleset,
} from "../src/index.js";

const KEYS = new RedactionKeyring(Buffer.alloc(32), 1);

function compile(yaml: string): CompiledRuleset {
  const r = compileRuleset(yaml);
  expect(r.errors, JSON.stringify(r.errors)).toHaveLength(0);
  return r.ruleset!;
}

function redact(yaml: string, body: string): string {
  const result = XmlBodyRedactor.redact(Buffer.from(body, "utf8"), compile(yaml), KEYS);
  expect(result.status).toBe(RedactionStatus.Rewritten);
  return result.output!.toString("utf8");
}

describe("XmlBodyRedactor", () => {
  it("DocumentElementIsRoot_OrderDotCardIsNoOp", () => {
    // `<order>` is the document-root shell, so $.order.card does not bind — the
    // engine leaves the value untouched (this is the sdk-protocol xml_hash golden).
    expect(
      redact('body:\n  - { path: "$.order.card", action: hash }\n', "<order><card>4111111111111111</card></order>"),
    ).toBe("<order><card>4111111111111111</card></order>");
  });

  it("RootChild_DollarCard_MatchesUnderDocumentElement", () => {
    // $.card DOES bind to <card> because <order> is unwrapped as the root.
    const out = redact('body:\n  - { path: "$.card", action: hash }\n', "<order><card>4111111111111111</card></order>");
    expect(out).toMatch(/^<order><card>jnr_v1_[a-z2-7]{52}<\/card><\/order>$/);
  });

  it("Drop_RemovesElementSubtree", () => {
    expect(
      redact('body:\n  - { path: "$.secret", action: drop }\n', "<r><secret>x</secret><keep>y</keep></r>"),
    ).toBe("<r><keep>y</keep></r>");
  });

  it("ScalarActionOnElementWithChildren_WritesContainerPlaceholder", () => {
    expect(
      redact('body:\n  - { path: "$.blob", action: hash }\n', "<r><blob><a>1</a></blob></r>"),
    ).toBe("<r><blob>[redacted:container]</blob></r>");
  });

  it("ScalarActionOnSplitText_ReplacesCombinedText", () => {
    expect(
      redact('body:\n  - { path: "$.note", action: mask, keep: last4 }\n', "<r><note>abc<![CDATA[def]]></note></r>"),
    ).toBe("<r><note>***cdef</note></r>");
  });

  it("Attribute_MatchedByLocalName_IsHashed", () => {
    const out = redact('body:\n  - { path: "$.card", action: hash }\n', '<r><card token="secret">text</card></r>');
    // The scalar hash on <card> replaces the whole value; attributes go with it.
    expect(out).toMatch(/^<r><card>jnr_v1_[a-z2-7]{52}<\/card><\/r>$/);
  });

  it("WsseSecurity_IsStructurallyStripped", () => {
    const xml =
      '<Envelope xmlns="http://schemas.xmlsoap.org/soap/envelope/">' +
      '<Header><Security xmlns="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">' +
      "<Token>secret</Token></Security></Header>" +
      "<Body><ping>ok</ping></Body></Envelope>";
    const out = redact("body: []\n", xml);
    expect(out).not.toContain("secret");
    expect(out).not.toContain("Security");
    expect(out).toContain("<ping>ok</ping>");
  });

  it("SoapBodyPayload_IsRootContext", () => {
    // Inside SOAP Body the payload element is unwrapped as root, so $.card binds.
    const xml =
      '<Envelope xmlns="http://schemas.xmlsoap.org/soap/envelope/">' +
      "<Body><reserve><card>4111111111111111</card></reserve></Body></Envelope>";
    const out = redact('body:\n  - { path: "$.card", action: hash }\n', xml);
    expect(out).toContain("jnr_v1_");
    expect(out).not.toContain("4111111111111111");
  });

  it("Comments_AreDropped", () => {
    expect(redact("body: []\n", "<r><!-- 4111111111111111 --><a>x</a></r>")).toBe("<r><a>x</a></r>");
  });

  it("Malformed_IsDropped", () => {
    const result = XmlBodyRedactor.redact(Buffer.from("<r><unclosed></r>", "utf8"), compile("body: []\n"), KEYS);
    expect(result.status).toBe(RedactionStatus.MalformedInput);
    expect(result.output).toBeNull();
  });

  it.each(["", "   ", "\n\t ", "<!-- only a comment -->"])(
    "NoDocumentElement_IsDropped (%j)",
    (xml) => {
      // A well-formed XML document needs a root element; none here → malformed
      // (parity with the .NET XmlReader "root element is missing" contract).
      const result = XmlBodyRedactor.redact(Buffer.from(xml, "utf8"), compile("body: []\n"), KEYS);
      expect(result.status).toBe(RedactionStatus.MalformedInput);
      expect(result.output).toBeNull();
    },
  );

  it("InvalidUtf8_IsDropped", () => {
    const result = XmlBodyRedactor.redact(Buffer.from([0x3c, 0x72, 0x3e, 0xc3, 0x28, 0x3c, 0x2f, 0x72, 0x3e]), compile("body: []\n"), KEYS);
    expect(result.status).toBe(RedactionStatus.MalformedInput);
    expect(result.output).toBeNull();
  });

  it("Iso88591Declaration_DecodesAndRedactsBeforeUtf8Output", () => {
    const ascii = Buffer.from(
      '<?xml version="1.0" encoding="ISO-8859-1"?><r><card>4111111111111111</card><name>Jos',
      "ascii",
    );
    const input = Buffer.concat([ascii, Buffer.from([0xe9]), Buffer.from("</name></r>", "ascii")]);
    const result = XmlBodyRedactor.redact(
      input,
      compile('body:\n  - { path: "$.card", action: mask }\n'),
      KEYS,
    );

    expect(result.status).toBe(RedactionStatus.Rewritten);
    expect(result.output!.toString("utf8")).not.toContain("4111111111111111");
    expect(result.output!.toString("utf8")).toContain("José");
  });

  it("Utf16LeBom_DecodesAndRedactsBeforeUtf8Output", () => {
    const xml = '<?xml version="1.0" encoding="UTF-16"?><r><card>4111111111111111</card><name>José</name></r>';
    const input = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(xml, "utf16le")]);
    const result = XmlBodyRedactor.redact(
      input,
      compile('body:\n  - { path: "$.card", action: mask }\n'),
      KEYS,
    );

    expect(result.status).toBe(RedactionStatus.Rewritten);
    expect(result.output!.toString("utf8")).not.toContain("4111111111111111");
    expect(result.output!.toString("utf8")).toContain("José");
  });

  it("Dtd_IsProhibited", () => {
    const result = XmlBodyRedactor.redact(
      Buffer.from('<!DOCTYPE r [<!ENTITY x "y">]><r>&x;</r>', "utf8"),
      compile("body: []\n"),
      KEYS,
    );
    expect(result.status).toBe(RedactionStatus.MalformedInput);
  });
});
