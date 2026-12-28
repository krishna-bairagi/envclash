/**
 * Redacted-by-default OASIS SARIF 2.1.0, W3C OTLP Traces, and Strict WebCrypto Ed25519 `envclash.receipt.v1`
 * (Zero Node Buffer, strict lowercase 64-hex, strict canonical Base64 round-trip, strict PEM envelope,
 * full expectedReport claim binding for DomClamp Plane 14 interop!).
 */

import { ENVCLASH_VERSION, type EnvClashReport, type Severity } from "./types.ts";

const TEXT_ENCODER = new TextEncoder();
const HEX64_RE = /^[0-9a-f]{64}$/;
const ISO8601_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/;
const SAFE_SARIF_KEY_RE = /^[A-Za-z_][A-Za-z0-9_.-]{0,127}$/;

/** RT-11: Strict calendar date validation (rejects impossible rolled-over dates like 2026-02-31!). */
function isValidStrictIsoDate(s: string): boolean {
  const m = ISO8601_RE.exec(s);
  if (!m) return false;
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const min = Number(m[5]);
  const sec = Number(m[6]);
  if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || min > 59 || sec > 59) return false;
  const probe = new Date(Date.UTC(year, month - 1, day));
  return probe.getUTCFullYear() === year && probe.getUTCMonth() === month - 1 && probe.getUTCDate() === day;
}
const VALID_DIALECTS = new Set<string>([
  "docker_cli",
  "docker_compose",
  "node_native",
  "npm_dotenv",
  "python_dotenv",
  "go_godotenv",
  "bash_safe",
]);

export function canonicalizeJcs(value: unknown): string {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "number") {
    if (!Number.isFinite(value)) throw new Error("Non-finite number forbidden in JCS");
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (t === "string") return JSON.stringify(value);
  if (Array.isArray(value)) {
    const items: string[] = [];
    for (let i = 0; i < value.length; i++) {
      items.push(i in value && value[i] !== undefined ? canonicalizeJcs(value[i]) : "null");
    }
    return `[${items.join(",")}]`;
  }
  if (t === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJcs(obj[k])}`).join(",")}}`;
  }
  throw new Error(`Unsupported JCS type: ${t}`);
}

export async function sha256Hex(data: string | Uint8Array): Promise<string> {
  const raw = typeof data === "string" ? TEXT_ENCODER.encode(data) : data;
  const copy = new Uint8Array(raw.byteLength);
  copy.set(raw);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", copy);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
  return btoa(bin);
}

function base64ToBytesStrict(b64: string): Uint8Array {
  if (/[\s]/.test(b64) || !/^[A-Za-z0-9+/]+={0,2}$/.test(b64) || b64.length % 4 !== 0) {
    throw new Error("Non-canonical Base64 encoding");
  }
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  if (bytesToBase64(out) !== b64) throw new Error("Non-canonical Base64 trailing pad bits");
  return out;
}

function spkiDerToPem(der: Uint8Array): string {
  const b64 = bytesToBase64(der);
  const lines = b64.match(/.{1,64}/g) ?? [b64];
  return `-----BEGIN PUBLIC KEY-----\n${lines.join("\n")}\n-----END PUBLIC KEY-----`;
}

function spkiPemToDer(pem: string): Uint8Array {
  const m = /^-----BEGIN PUBLIC KEY-----\r?\n([A-Za-z0-9+/=\r\n]+)\r?\n-----END PUBLIC KEY-----\r?\n?$/.exec(pem.trim());
  if (!m) throw new Error("Malformed SPKI PEM envelope");
  return base64ToBytesStrict(m[1]!.replace(/\r?\n/g, ""));
}

export async function generateEd25519KeyPair(): Promise<{
  privateKey: CryptoKey;
  publicKey: CryptoKey;
  publicKeyPem: string;
  keyFingerprint: string;
}> {
  const kp = (await globalThis.crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
  const spki = new Uint8Array(await globalThis.crypto.subtle.exportKey("spki", kp.publicKey));
  const keyFingerprint = await sha256Hex(spki);
  return {
    privateKey: kp.privateKey,
    publicKey: kp.publicKey,
    publicKeyPem: spkiDerToPem(spki),
    keyFingerprint,
  };
}

export interface EnvClashReceiptPayload {
  schema: "envclash.receipt.v1";
  toolVersion: string;
  issuedAt: string;
  status: string;
  redacted: boolean;
  dialectsAnalyzed: string[];
  totalKeys: number;
  clashesCount: number;
  reportSha256: string;
}

const REQUIRED_KEYS = [
  "schema",
  "toolVersion",
  "issuedAt",
  "status",
  "redacted",
  "dialectsAnalyzed",
  "totalKeys",
  "clashesCount",
  "reportSha256",
] as const;

const REQUIRED_KEY_SET = new Set<string>(REQUIRED_KEYS);

export interface EnvClashSignedReceipt {
  schema: "envclash.receipt.v1";
  domainPrefix: "envclash.receipt.v1";
  payload: EnvClashReceiptPayload;
  payloadSha256: string;
  signatureB64: string;
  publicKeyPem: string;
  keyFingerprint: string;
}

export async function signEnvClashReceipt(
  report: EnvClashReport,
  keyPair?: { privateKey: CryptoKey; publicKeyPem: string; keyFingerprint: string },
): Promise<EnvClashSignedReceipt> {
  const kp = keyPair ?? (await generateEd25519KeyPair());
  const reportSha256 = await sha256Hex(canonicalizeJcs(report));
  const payload: EnvClashReceiptPayload = {
    schema: "envclash.receipt.v1",
    toolVersion: ENVCLASH_VERSION,
    issuedAt: new Date().toISOString(),
    status: report.status,
    redacted: report.redacted,
    dialectsAnalyzed: [...report.dialectsAnalyzed],
    totalKeys: report.totalKeys,
    clashesCount: report.clashesCount,
    reportSha256,
  };
  const payloadSha256 = await sha256Hex(canonicalizeJcs(payload));
  const msg = TEXT_ENCODER.encode(`envclash.receipt.v1:${payloadSha256}`);
  const sigBuf = await globalThis.crypto.subtle.sign("Ed25519", kp.privateKey, msg);
  return {
    schema: "envclash.receipt.v1",
    domainPrefix: "envclash.receipt.v1",
    payload,
    payloadSha256,
    signatureB64: bytesToBase64(new Uint8Array(sigBuf)),
    publicKeyPem: kp.publicKeyPem,
    keyFingerprint: kp.keyFingerprint,
  };
}

export async function verifyEnvClashReceipt(
  receipt: EnvClashSignedReceipt,
  pinnedKeyFingerprint?: string,
  expectedReport?: EnvClashReport,
): Promise<{ valid: boolean; reason?: string }> {
  try {
    if (!receipt || typeof receipt !== "object" || receipt.schema !== "envclash.receipt.v1") {
      return { valid: false, reason: "Invalid receipt schema" };
    }
    if (receipt.domainPrefix !== "envclash.receipt.v1") {
      return { valid: false, reason: `Invalid domainPrefix '${String(receipt.domainPrefix)}'` };
    }
    if (!receipt.payload || typeof receipt.payload !== "object" || Array.isArray(receipt.payload)) {
      return { valid: false, reason: "Invalid receipt payload" };
    }
    const pObj = receipt.payload as unknown as Record<string, unknown>;
    for (const k of Object.keys(pObj)) {
      if (!REQUIRED_KEY_SET.has(k)) return { valid: false, reason: `Unexpected forged payload field '${k}'` };
    }
    for (const reqKey of REQUIRED_KEYS) {
      if (!Object.prototype.hasOwnProperty.call(pObj, reqKey)) {
        return { valid: false, reason: `Missing required payload field '${reqKey}'` };
      }
    }
    if (
      receipt.payload.schema !== "envclash.receipt.v1" ||
      typeof receipt.payload.toolVersion !== "string" ||
      receipt.payload.toolVersion.length === 0 ||
      typeof receipt.payload.issuedAt !== "string" ||
      !isValidStrictIsoDate(receipt.payload.issuedAt) ||
      !["CLEAN", "CLASH_FOUND", "UNSUPPORTED_OR_BUDGET"].includes(receipt.payload.status) ||
      typeof receipt.payload.redacted !== "boolean" ||
      !Array.isArray(receipt.payload.dialectsAnalyzed) ||
      receipt.payload.dialectsAnalyzed.length === 0 ||
      !receipt.payload.dialectsAnalyzed.every((d) => typeof d === "string" && VALID_DIALECTS.has(d)) ||
      new Set(receipt.payload.dialectsAnalyzed).size !== receipt.payload.dialectsAnalyzed.length ||
      !Number.isInteger(receipt.payload.totalKeys) ||
      receipt.payload.totalKeys < 0 ||
      !Number.isInteger(receipt.payload.clashesCount) ||
      receipt.payload.clashesCount < 0 ||
      receipt.payload.clashesCount > receipt.payload.totalKeys ||
      (receipt.payload.status === "CLEAN" && receipt.payload.clashesCount !== 0) ||
      (receipt.payload.status === "CLASH_FOUND" && receipt.payload.clashesCount < 1) ||
      (receipt.payload.status === "UNSUPPORTED_OR_BUDGET" &&
        (receipt.payload.clashesCount !== 0 || receipt.payload.totalKeys !== 0)) ||
      !HEX64_RE.test(receipt.payload.reportSha256)
    ) {
      return { valid: false, reason: "Malformed payload field types, calendar date, or status/count invariants" };
    }
    if (
      typeof receipt.keyFingerprint !== "string" ||
      typeof receipt.payloadSha256 !== "string" ||
      !HEX64_RE.test(receipt.keyFingerprint) ||
      !HEX64_RE.test(receipt.payloadSha256)
    ) {
      return { valid: false, reason: "Invalid lowercase 64-hex keyFingerprint or payloadSha256" };
    }
    if (pinnedKeyFingerprint !== undefined && !HEX64_RE.test(pinnedKeyFingerprint)) {
      return { valid: false, reason: "Invalid pinnedKeyFingerprint" };
    }

    const spki = spkiPemToDer(receipt.publicKeyPem);
    const derivedFp = await sha256Hex(spki);
    if (derivedFp !== receipt.keyFingerprint) return { valid: false, reason: "keyFingerprint mismatch" };
    if (pinnedKeyFingerprint !== undefined && derivedFp !== pinnedKeyFingerprint) {
      return { valid: false, reason: "Pinned fingerprint mismatch" };
    }
    if (expectedReport !== undefined) {
      const expectedSha = await sha256Hex(canonicalizeJcs(expectedReport));
      if (expectedSha !== receipt.payload.reportSha256) {
        return { valid: false, reason: "reportSha256 mismatch" };
      }
      if (
        receipt.payload.status !== expectedReport.status ||
        receipt.payload.toolVersion !== expectedReport.toolVersion ||
        receipt.payload.redacted !== expectedReport.redacted ||
        receipt.payload.totalKeys !== expectedReport.totalKeys ||
        receipt.payload.clashesCount !== expectedReport.clashesCount ||
        canonicalizeJcs(receipt.payload.dialectsAnalyzed) !== canonicalizeJcs(expectedReport.dialectsAnalyzed)
      ) {
        return { valid: false, reason: "Receipt payload claims diverge from expectedReport" };
      }
    }
    const recomputedHash = await sha256Hex(canonicalizeJcs(receipt.payload));
    if (recomputedHash !== receipt.payloadSha256) return { valid: false, reason: "Payload SHA-256 mismatch" };

    const pubKey = await globalThis.crypto.subtle.importKey("spki", new Uint8Array(spki), { name: "Ed25519" }, false, ["verify"]);
    const msg = TEXT_ENCODER.encode(`envclash.receipt.v1:${recomputedHash}`);
    const sig = base64ToBytesStrict(receipt.signatureB64);
    if (sig.byteLength !== 64) return { valid: false, reason: "Invalid Ed25519 signature byte length" };
    const ok = await globalThis.crypto.subtle.verify("Ed25519", pubKey, new Uint8Array(sig), msg);
    return ok ? { valid: true } : { valid: false, reason: "Ed25519 signature verification failed" };
  } catch (err) {
    return { valid: false, reason: err instanceof Error ? err.message : String(err) };
  }
}

function severityToSarif(sev: Severity): "error" | "warning" | "note" {
  if (sev === "CRITICAL" || sev === "HIGH") return "error";
  if (sev === "MEDIUM") return "warning";
  return "note";
}

/** Emits strictly REDACTED OASIS SARIF 2.1.0 (never leaks secret values into CI Code Scanning logs!). */
export function buildSarifReport(report: EnvClashReport, sourceFile = ".env"): Record<string, unknown> {
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "EnvClash",
            version: ENVCLASH_VERSION,
            informationUri: "https://github.com/krishna-bairagi/envclash",
          },
        },
        results: report.findings.map((f) => ({
          ruleId: f.kind,
          level: severityToSarif(f.severity),
          message: { text: `${f.title}. ${f.explanation} Remediation: ${f.remediation}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: sourceFile },
                region: { startLine: f.lineNumber },
              },
            },
          ],
          properties: {
            findingId: f.id,
            // RT-02: Never emit unvalidated raw keys in SARIF!
            logicalKey: SAFE_SARIF_KEY_RE.test(f.logicalKey) ? f.logicalKey : `<REDACTED_KEY>`,
            impossibleUniversalDotenv: f.impossibleUniversalDotenv,
            redacted: true,
          },
        })),
      },
    ],
  };
}

export async function buildOtlpTrace(report: EnvClashReport): Promise<Record<string, unknown>> {
  const hash = await sha256Hex(canonicalizeJcs(report));
  const nowNs = BigInt(Date.now()) * 1_000_000n;
  const durNs = BigInt(Math.max(1, Math.round(report.elapsedMs * 1_000_000)));
  return {
    resourceSpans: [
      {
        resource: {
          attributes: [
            { key: "service.name", value: { stringValue: "envclash" } },
            { key: "service.version", value: { stringValue: ENVCLASH_VERSION } },
          ],
        },
        scopeSpans: [
          {
            scope: { name: "@envclash/core", version: ENVCLASH_VERSION },
            spans: [
              {
                traceId: hash.slice(0, 32),
                spanId: hash.slice(32, 48),
                name: "envclash.audit_dotenv_matrix",
                kind: 1,
                startTimeUnixNano: nowNs.toString(),
                endTimeUnixNano: (nowNs + durNs).toString(),
                attributes: [
                  { key: "envclash.status", value: { stringValue: report.status } },
                  { key: "envclash.clashes_count", value: { intValue: String(report.clashesCount) } },
                  { key: "envclash.total_keys", value: { intValue: String(report.totalKeys) } },
                  { key: "envclash.redacted", value: { boolValue: report.redacted } },
                ],
                status: { code: report.status === "CLEAN" ? 1 : 2 },
              },
            ],
          },
        ],
      },
    ],
  };
}
