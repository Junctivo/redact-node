import {
  DetectorKind,
  RedactionKeyring,
  compileRuleset,
  scan,
  JsonBodyRedactor,
  XmlBodyRedactor,
  tokenize,
  type CompiledRuleset,
} from "../src/index.js";

/**
 * Throughput harness (the Node twin of `redact-dotnet`'s BenchmarkDotNet suite).
 * Three ruleset shapes across payload sizes; reports throughput, wall time, and
 * process CPU time so speedups can be checked against host CPU cost. Not a tuned
 * server measurement — dev-laptop numbers, a floor. Run: `npm run bench`.
 */

const KEYS = new RedactionKeyring(Buffer.alloc(32), 1);

const RULESETS: Record<string, CompiledRuleset> = {
  // Pure traversal cost — a rule that never matches.
  NoMatch: compile("body:\n  - { path: \"$.never.matches.anything\", action: drop }\n"),
  // Deliberately hash-heavy: recursive-descent drop + a hash on every array element.
  Typical: compile(
    [
      "body:",
      '  - { path: "$..password", action: drop }',
      '  - { path: "$.guest.email", action: mask, keep: domain }',
      '  - { path: "$.payment.cardNumber", action: hash }',
      '  - { path: "$.items[*].ratePlan", action: hash }',
      '  - { path: "$.confirmation", action: mask, keep: last4 }',
      "",
    ].join("\n"),
  ),
  // Every string swept through both detectors.
  ScanHeavy: compile(
    "freetext:\n  scan_unknown: true\n  detectors: [pan_luhn, email]\ndefaults:\n  unknown_pii_policy: detect_and_hash\n",
  ),
};

const SIZES = [1024, 8192, 65536, 1048576];
const XML_SIZES = [1024, 8192, 65536];

interface BodyBenchResult {
  throughputMib: number;
  wallUs: number;
  cpuUs: number;
  cpuMsPerMib: number;
}

interface OpBenchResult {
  wallNs: number;
  cpuNs: number;
}

function compile(yaml: string): CompiledRuleset {
  const r = compileRuleset(yaml);
  if (!r.success) throw new Error(JSON.stringify(r.errors));
  return r.ruleset!;
}

/** A booking-shaped document grown via its items[] array to ~targetBytes. */
function buildBookingJson(targetBytes: number): Buffer {
  const items: unknown[] = [];
  const base = {
    guest: { email: "jane.doe@example.com", password: "hunter2" },
    payment: { cardNumber: "4111111111111111" },
    confirmation: "CONF-4821",
    note: "guest requested late checkout",
    items,
  };
  let json = "";
  do {
    items.push({
      ratePlan: "RATE-STD-2026",
      nights: 3,
      note: "no allergies; contact billing@hotel.example for 4111 1111 1111 1111",
    });
    json = JSON.stringify(base);
  } while (Buffer.byteLength(json, "utf8") < targetBytes);
  return Buffer.from(json, "utf8");
}

function buildBookingXml(targetBytes: number): Buffer {
  const items: string[] = [];
  let xml = "";
  do {
    items.push(
      '<item><ratePlan>RATE-STD-2026</ratePlan><nights>3</nights>' +
        "<note>no allergies; contact billing@hotel.example for 4111 1111 1111 1111</note></item>",
    );
    xml =
      "<booking><guest><email>jane.doe@example.com</email><password>hunter2</password></guest>" +
      '<payment><cardNumber>4111111111111111</cardNumber></payment><confirmation>CONF-4821</confirmation>' +
      `<items>${items.join("")}</items></booking>`;
  } while (Buffer.byteLength(xml, "utf8") < targetBytes);
  return Buffer.from(xml, "utf8");
}

function benchBody(
  redact: (payload: Buffer, rules: CompiledRuleset, keys: RedactionKeyring) => unknown,
  rules: CompiledRuleset,
  payload: Buffer,
): BodyBenchResult {
  const warmup = 20;
  for (let i = 0; i < warmup; i++) redact(payload, rules, KEYS);

  // Scale iterations so each measurement runs a meaningful amount of work.
  const iters = Math.max(20, Math.floor(4_000_000 / payload.length));
  const cpuStart = process.cpuUsage();
  const start = process.hrtime.bigint();
  for (let i = 0; i < iters; i++) redact(payload, rules, KEYS);
  const elapsedNs = Number(process.hrtime.bigint() - start);
  const cpu = process.cpuUsage(cpuStart);

  const wallNs = elapsedNs / iters;
  const cpuUs = (cpu.user + cpu.system) / iters;
  const mib = payload.length / (1024 * 1024);
  return {
    throughputMib: mib / (wallNs / 1e9),
    wallUs: wallNs / 1000,
    cpuUs,
    cpuMsPerMib: cpuUs / 1000 / mib,
  };
}

function benchOps(fn: () => unknown, iterations: number): OpBenchResult {
  for (let i = 0; i < 10_000; i++) fn();
  const cpuStart = process.cpuUsage();
  const start = process.hrtime.bigint();
  for (let i = 0; i < iterations; i++) fn();
  const elapsedNs = Number(process.hrtime.bigint() - start);
  const cpu = process.cpuUsage(cpuStart);
  return {
    wallNs: elapsedNs / iterations,
    cpuNs: ((cpu.user + cpu.system) * 1000) / iterations,
  };
}

function fmtSize(bytes: number): string {
  return bytes >= 1048576 ? `${bytes / 1048576} MB` : `${bytes / 1024} KB`;
}

function fmtThroughput(mibPerSecond: number): string {
  return `~${Math.round(mibPerSecond)} MiB/s`;
}

function fmtUs(microseconds: number): string {
  return microseconds >= 1000 ? `${(microseconds / 1000).toFixed(2)} ms` : `${Math.round(microseconds)} us`;
}

function fmtNs(nanoseconds: number): string {
  return nanoseconds >= 1000 ? `${(nanoseconds / 1000).toFixed(2)} us` : `${Math.round(nanoseconds)} ns`;
}

function fmtCpuPerMib(cpuMsPerMib: number): string {
  return `${cpuMsPerMib.toFixed(2)} ms`;
}

console.log(`Node ${process.version} · ${process.platform}/${process.arch}\n`);
console.log("JSON");
console.log("| Ruleset   | Payload | Throughput | Wall/op | CPU/op | CPU/MiB |");
console.log("|-----------|--------:|-----------:|--------:|-------:|--------:|");
for (const [name, rules] of Object.entries(RULESETS)) {
  for (const size of SIZES) {
    const payload = buildBookingJson(size);
    const result = benchBody((p, r, k) => JsonBodyRedactor.redact(p, r, k), rules, payload);
    console.log(
      `| ${name.padEnd(9)} | ${fmtSize(size).padStart(5)} | ${fmtThroughput(result.throughputMib).padStart(10)} | ${fmtUs(result.wallUs).padStart(7)} | ${fmtUs(result.cpuUs).padStart(6)} | ${fmtCpuPerMib(result.cpuMsPerMib).padStart(7)} |`,
    );
  }
}

console.log("\nXML");
console.log("| Ruleset   | Payload | Throughput | Wall/op | CPU/op | CPU/MiB |");
console.log("|-----------|--------:|-----------:|--------:|-------:|--------:|");
for (const [name, rules] of Object.entries({ Typical: RULESETS.Typical, ScanHeavy: RULESETS.ScanHeavy })) {
  for (const size of XML_SIZES) {
    const payload = buildBookingXml(size);
    const result = benchBody((p, r, k) => XmlBodyRedactor.redact(p, r, k), rules, payload);
    console.log(
      `| ${name.padEnd(9)} | ${fmtSize(size).padStart(5)} | ${fmtThroughput(result.throughputMib).padStart(10)} | ${fmtUs(result.wallUs).padStart(7)} | ${fmtUs(result.cpuUs).padStart(6)} | ${fmtCpuPerMib(result.cpuMsPerMib).padStart(7)} |`,
    );
  }
}

const bothDetectors = new Set([DetectorKind.PanLuhn, DetectorKind.Email]);
const panDetector = new Set([DetectorKind.PanLuhn]);
const tokenBuffer = Buffer.from("4111111111111111", "utf8");
console.log("\nMicro");
console.log("| Case | Wall/op | CPU/op |");
console.log("|------|--------:|-------:|");
const tokenBufferResult = benchOps(() => tokenize(tokenBuffer, KEYS), 100_000);
console.log(`| tokenize(Buffer) | ${fmtNs(tokenBufferResult.wallNs)} | ${fmtNs(tokenBufferResult.cpuNs)} |`);
const tokenStringResult = benchOps(() => tokenize("4111111111111111", KEYS), 100_000);
console.log(`| tokenize(string) | ${fmtNs(tokenStringResult.wallNs)} | ${fmtNs(tokenStringResult.cpuNs)} |`);
const panResult = benchOps(
  () => scan("charge card 4111111111111111 today", panDetector, false, KEYS, { hits: 0 }),
  100_000,
);
console.log(`| detector single PAN | ${fmtNs(panResult.wallNs)} | ${fmtNs(panResult.cpuNs)} |`);
const bothDetectorsResult = benchOps(
  () =>
    scan("charge card 4111111111111111 and email ada.lovelace@example.com today", bothDetectors, true, KEYS, {
      hits: 0,
    }),
  50_000,
);
console.log(`| detector PAN+email | ${fmtNs(bothDetectorsResult.wallNs)} | ${fmtNs(bothDetectorsResult.cpuNs)} |`);
