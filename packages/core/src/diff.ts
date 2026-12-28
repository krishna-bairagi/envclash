/**
 * EnvClash Differential Matrix, Per-Run CSPRNG Salted HMAC-SHA-256 Redactor,
 * Canonical Cross-Parser Safe Rewrite Synthesizer, and Quote-Aware `compose.yaml` `env_file:` Discovery.
 *
 * Hardened via Pre-GA Red-Team Audit (RT-02, RT-08, RT-09, RT-11):
 *  - RT-02: Zero raw secret leaks in `logicalKey`, `title`, `explanation`, `remediation`, `rewrittenText`,
 *           or `advisories` when `reveal: false`! Non-identifier bare keys are masked as `<REDACTED_KEY len=N>`.
 *  - RT-08: Computes `impossibleUniversalDotenv` independently of headline clash kind (never masked by BOM/export!),
 *           preserves distinct exactKeys (`export FOO=1` + `FOO=2`), compares all selected dialects on escape divergence,
 *           and verifies `fullyUniversal` by checking multiline/duplicate rewrite constraints!
 *  - RT-09: Quote-aware, block-scalar-aware, indent-scoped `extractComposeEnvFiles()`.
 *  - RT-11: Fails closed (`UNSUPPORTED_OR_BUDGET`) if `dialects` array is empty!
 */

import { decodeEnvBytes, parseDialect } from "./dialects.ts";
import {
  DEFAULT_DIALECT_IDS,
  ENVCLASH_VERSION,
  type ClashFinding,
  type ClashKind,
  type DialectId,
  type DialectParseResult,
  type EnvClashOptions,
  type EnvClashPreset,
  type EnvClashReport,
  type ParsedEntry,
  type RedactedDialectValue,
  type SafeRewriteResult,
  type Severity,
} from "./types.ts";

const TEXT_ENCODER = new TextEncoder();
const SAFE_KEY_RE = /^[A-Za-z_][A-Za-z0-9_.-]{0,127}$/;

async function createSaltedHasher(): Promise<(val: string) => Promise<string>> {
  const saltBytes = new Uint8Array(32);
  globalThis.crypto.getRandomValues(saltBytes);
  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    saltBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const cache = new Map<string, string>();
  return async (val: string): Promise<string> => {
    const hit = cache.get(val);
    if (hit !== undefined) return hit;
    const mac = await globalThis.crypto.subtle.sign("HMAC", key, TEXT_ENCODER.encode(val));
    const hex = Array.from(new Uint8Array(mac))
      .slice(0, 6)
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
    const tag = `hmac:${hex}`;
    cache.set(val, tag);
    return tag;
  };
}

function normalizeLogicalKey(rawKey: string): string {
  let k = rawKey;
  if (k.startsWith("\uFEFF")) k = k.slice(1);
  if (/^export[ \t]+/.test(k)) k = k.replace(/^export[ \t]+/, "");
  return k.trim();
}

/** RT-02: Mask non-identifier / suspicious bare-line keys when `reveal: false` so malformed secrets never leak! */
function sanitizeKeyLabel(key: string, reveal: boolean): string {
  if (reveal) return key;
  if (SAFE_KEY_RE.test(key)) return key;
  return `<NON_IDENT_KEY len=${key.length}>`;
}

/** Strip YAML comment `#...` ONLY outside single/double quotes when preceded by whitespace (RT-09). */
function stripYamlCommentQuoteAware(s: string): string {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i]!;
    if (inDouble && ch === "\\" && i + 1 < s.length) {
      i++;
      continue;
    }
    if (!inDouble && ch === "'") inSingle = !inSingle;
    else if (!inSingle && ch === '"') inDouble = !inDouble;
    else if (!inSingle && !inDouble && ch === "#" && (i === 0 || /\s/.test(s[i - 1]!))) {
      return s.slice(0, i).trimEnd();
    }
  }
  return s.trimEnd();
}

/** Unquote a single YAML scalar token cleanly. */
function unquoteYamlScalar(raw: string): string {
  const t = raw.trim();
  if ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'"))) {
    return t.slice(1, -1);
  }
  return t;
}

/** Split YAML flow sequence `[a, "b,c"]` respecting quotes (RT-09). */
function splitYamlFlowItems(inner: string): string[] {
  const out: string[] = [];
  let cur = "";
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i]!;
    if (inDouble && ch === "\\" && i + 1 < inner.length) {
      cur += ch + inner[i + 1]!;
      i++;
      continue;
    }
    if (!inDouble && ch === "'") inSingle = !inSingle;
    else if (!inSingle && ch === '"') inDouble = !inDouble;
    else if (!inSingle && !inDouble && ch === ",") {
      const clean = unquoteYamlScalar(cur);
      if (clean) out.push(clean);
      cur = "";
      continue;
    }
    cur += ch;
  }
  const clean = unquoteYamlScalar(cur);
  if (clean) out.push(clean);
  return out;
}

/**
 * RT-09: Quote-aware, block-scalar-aware, indent-scoped `env_file:` extractor for `compose.yaml`.
 */
export function extractComposeEnvFiles(composeYaml: string): string[] {
  const files: string[] = [];
  const lines = composeYaml.replace(/\r\n/g, "\n").split("\n");
  let inEnvFileIndent = -1;
  let envItemMapIndent = -1;
  let blockScalarIndent = -1;

  for (const raw of lines) {
    const trimmed = raw.trim();
    if (trimmed === "" || trimmed.startsWith("#")) continue;
    const indent = raw.length - raw.trimStart().length;

    // Skip lines belonging to a YAML block scalar (`|`, `>`, `|-`, `>-`)!
    if (blockScalarIndent !== -1) {
      if (indent > blockScalarIndent) continue;
      blockScalarIndent = -1;
    }

    const noComment = stripYamlCommentQuoteAware(trimmed);
    if (/[|>] [-+]?$|:\s*[|>][-+]?\d*$/.test(noComment)) {
      blockScalarIndent = indent;
      continue;
    }

    if (inEnvFileIndent !== -1 && indent <= inEnvFileIndent) {
      inEnvFileIndent = -1;
      envItemMapIndent = -1;
    }

    const inlineMatch = /^env_file\s*:\s*(.+)$/.exec(noComment);
    if (inlineMatch) {
      const rest = inlineMatch[1]!.trim();
      if (rest.startsWith("[") && rest.endsWith("]")) {
        files.push(...splitYamlFlowItems(rest.slice(1, -1)));
      } else if (rest) {
        files.push(unquoteYamlScalar(rest));
      }
      continue;
    }

    if (/^env_file\s*:$/.test(noComment)) {
      inEnvFileIndent = indent;
      envItemMapIndent = -1;
      continue;
    }

    if (inEnvFileIndent !== -1) {
      // Flow map list item: `- { path: .env.a, required: false }`
      const flowMapItem = /^-\s*\{([\s\S]*)\}\s*$/.exec(noComment);
      if (flowMapItem) {
        for (const pair of splitYamlFlowItems(flowMapItem[1]!)) {
          const pm = /^path\s*:\s*(.+)$/.exec(pair.trim());
          if (pm) files.push(unquoteYamlScalar(pm[1]!));
        }
        continue;
      }

      const listItem = /^-\s+(?:(path)\s*:\s*)?(.+)$/.exec(noComment);
      if (listItem) {
        if (listItem[1] === "path") {
          envItemMapIndent = indent + 2;
        }
        files.push(unquoteYamlScalar(listItem[2]!));
        continue;
      }

      // Only accept `path:` at the list-item mapping indentation (NOT deeper nested mappings!)
      if (envItemMapIndent === -1 || indent <= envItemMapIndent) {
        const pathItem = /^path\s*:\s*(.+)$/.exec(noComment);
        if (pathItem) {
          envItemMapIndent = indent;
          files.push(unquoteYamlScalar(pathItem[1]!));
        }
      }
    }
  }

  return [...new Set(files)];
}

/**
 * RT-08: Compute whether a key has NO universal `.env` representation INDEPENDENTLY of headline clash kind
 * (so BOM or `export ` NEVER masks `$` expansion, `#` truncation, or `\n` escape impossibility!).
 */
function hasImpossibleCrossDialectValue(
  rawEntries: Map<DialectId, ParsedEntry | undefined>,
  rawSourceLine: string,
  dialects: readonly DialectId[],
): boolean {
  const hasDockerCli = dialects.includes("docker_cli");
  const eqIdx = rawSourceLine.indexOf("=");
  const rawValPart = eqIdx !== -1 ? rawSourceLine.slice(eqIdx + 1) : rawSourceLine;

  // 1. `$` expansion across Docker CLI (literal) + expanding dialect (Compose/Bash/godotenv/python)
  const anyExpanded = [...rawEntries.values()].some((e) => e?.hadDollarExpansion);
  const hasExpandingDialect = dialects.some(
    (d) => d === "docker_compose" || d === "bash_safe" || d === "go_godotenv" || d === "python_dotenv",
  );
  const hasUnescapedDollarSyntax =
    !rawValPart.trim().startsWith("'") && /\$(?:[A-Za-z0-9_{]|\$)/.test(rawValPart);
  if ((anyExpanded || (hasExpandingDialect && hasUnescapedDollarSyntax)) && hasDockerCli) return true;

  // 2. `#` inside value when Docker CLI (keeps quotes literal) + stripping dialect (Node/dotenv/Compose/Python/Go/Bash)
  if (rawValPart.includes("#") && hasDockerCli && dialects.length > 1) return true;

  // 3. Quoted value needing quotes for whitespace/newline/hash/dollar when Docker CLI is active
  const dockerCliVal = rawEntries.get("docker_cli")?.value;
  if (
    dockerCliVal &&
    ((dockerCliVal.startsWith('"') && dockerCliVal.endsWith('"')) ||
      (dockerCliVal.startsWith("'") && dockerCliVal.endsWith("'")))
  ) {
    const inner = dockerCliVal.slice(1, -1);
    if (inner.includes("#") || inner.includes("$") || /\s/.test(inner) || inner.includes("\n")) return true;
  }

  // 4. Escape divergence (`\n`, `\r`, `\t`) across expanding vs literal dialects
  if (rawValPart.includes("\\n") || rawValPart.includes("\\r") || rawValPart.includes("\\t")) {
    const vals = new Set([...rawEntries.values()].filter((e) => e && e.value !== null).map((e) => e!.value!));
    if (vals.size > 1) return true;
  }

  return false;
}

function classifyClash(
  displayKey: string,
  observedKeys: readonly string[],
  rawEntries: Map<DialectId, ParsedEntry | undefined>,
  rawSourceLine: string,
  dialects: readonly DialectId[],
): {
  kind: ClashKind;
  severity: Severity;
  title: string;
  explanation: string;
  remediation: string;
  impossibleUniversalDotenv: boolean;
} {
  // RT-08: Always compute impossibility independently!
  const impossible = hasImpossibleCrossDialectValue(rawEntries, rawSourceLine, dialects);

  if (observedKeys.some((k) => k.startsWith("\uFEFF"))) {
    return {
      kind: "BOM_KEY_CORRUPTION",
      severity: "CRITICAL",
      title: `UTF-8 BOM corrupts line-1 key '${displayKey}' (Node/python-dotenv keep \\uFEFF; Compose/godotenv/Bash reject!)`,
      explanation: `Leading UTF-8 BOM (EF BB BF) is stripped by Docker CLI & npm dotenv, kept as '\\uFEFF${displayKey}' in Node util.parseEnv & python-dotenv, and rejected by Docker Compose, Go godotenv, and Bash.`,
      remediation: impossible
        ? `Strip UTF-8 BOM AND pass '${displayKey}' via secret mount/JSON (value also contains cross-parser incompatible syntax).`
        : `Save the .env file as UTF-8 WITHOUT BOM (strip leading 0xEF 0xBB 0xBF bytes).`,
      impossibleUniversalDotenv: impossible,
    };
  }

  if (observedKeys.some((k) => /^export[ \t]+/.test(k)) || /^export[ \t]+/.test(rawSourceLine.trim())) {
    return {
      kind: "EXPORT_LITERAL_KEY",
      severity: "CRITICAL",
      title: `Docker CLI rejects 'export ${displayKey}' (whitespace in key) while Compose/Node/Python/Go/Bash set '${displayKey}'`,
      explanation: `Docker CLI (--env-file / kvfile.Parse) does not strip 'export ' and rejects whitespace in variable names ('poorly formatted environment'), whereas Compose, Node, dotenv, Python, Go, and Bash strip 'export ' and set "${displayKey}".`,
      remediation: impossible
        ? `Remove 'export ' AND move '${displayKey}' to a mounted secret/JSON (value also has cross-parser incompatible syntax).`
        : `Remove the 'export ' prefix (use plain '${displayKey}=...' and 'set -a; source .env; set +a' in bash).`,
      impossibleUniversalDotenv: impossible,
    };
  }

  const expandedDialects: DialectId[] = [];
  for (const [d, ent] of rawEntries.entries()) {
    if (ent?.hadDollarExpansion) expandedDialects.push(d);
  }
  if (expandedDialects.length > 0) {
    return {
      kind: "DOLLAR_EXPANSION",
      severity: "CRITICAL",
      title: `Unescaped '$' in '${displayKey}' is silently mutated by ${expandedDialects.join(", ")} (corrupts bcrypt hashes & secrets!)`,
      explanation: `${expandedDialects.join(", ")} interpolate/rewrite '$VAR'/'$$' inside '${displayKey}', while Docker CLI, Node, and npm dotenv keep '$' literal.`,
      remediation: impossible
        ? `No universal .env syntax agrees between Docker CLI (literal) and expanding parsers: pass '${displayKey}' via Docker secret mount or JSON config.`
        : `Wrap '${displayKey}' in single quotes ('...') (or escape '$$' in compose-only files).`,
      impossibleUniversalDotenv: impossible,
    };
  }

  const eqIdx = rawSourceLine.indexOf("=");
  if (eqIdx !== -1 && /^[ \t]+/.test(rawSourceLine.slice(eqIdx + 1))) {
    return {
      kind: "WS_AROUND_EQUALS",
      severity: "HIGH",
      title: `Whitespace after '=' on '${displayKey}' breaks Bash and stays literal in Docker CLI`,
      explanation: `Docker CLI preserves leading spaces after '=', Bash executes the following token as a command, while Compose/Node/dotenv/Python/Go trim it.`,
      remediation: `Remove all spaces immediately before and after '=' ('${displayKey}=...').`,
      impossibleUniversalDotenv: impossible,
    };
  }

  // RT-08: Compare across ALL selected dialects (not hardcoded node_native/bash_safe!)
  const rawValPart = eqIdx !== -1 ? rawSourceLine.slice(eqIdx + 1) : rawSourceLine;
  if (rawValPart.includes("\\n") || rawValPart.includes("\\r") || rawValPart.includes("\\t")) {
    const distinctVals = new Set(
      [...rawEntries.values()].filter((e) => e && e.value !== null).map((e) => e!.value!),
    );
    if (distinctVals.size > 1) {
      return {
        kind: "ESCAPE_DIVERGENCE",
        severity: "HIGH",
        title: `Escape sequence ('\\n'/'\\r'/'\\t') in '${displayKey}' expands in some parsers but stays literal in others`,
        explanation: `Double-quoted '\\n' becomes a real newline (0x0A) in Node, npm dotenv, Compose, Python, and Go, while Bash and Docker CLI keep literal '\\' + 'n'.`,
        remediation: `Avoid '\\n' escapes in shared .env files (use base64-encoded PEM/keys or mounted secret files).`,
        impossibleUniversalDotenv: true,
      };
    }
  }

  const dockerCliVal = rawEntries.get("docker_cli")?.value;
  if (
    dockerCliVal !== null &&
    dockerCliVal !== undefined &&
    ((dockerCliVal.startsWith('"') && dockerCliVal.endsWith('"')) ||
      (dockerCliVal.startsWith("'") && dockerCliVal.endsWith("'")))
  ) {
    const anyDiff = [...rawEntries.entries()].some(([d, e]) => d !== "docker_cli" && e && e.value !== dockerCliVal);
    if (anyDiff) {
      return {
        kind: "QUOTE_PRESERVED",
        severity: "CRITICAL",
        title: `Docker CLI keeps literal quotes on '${displayKey}' while other parsers strip them`,
        explanation: `docker run --env-file passes surrounding quote characters verbatim into ${displayKey} (causing 401 auth failures), whereas other parsers strip them.`,
        remediation: impossible
          ? `Value contains whitespace/'#'/'$' so removing quotes breaks other parsers; pass '${displayKey}' via mounted secret/JSON.`
          : `Remove surrounding quotes on '${displayKey}' so all selected parsers receive the exact same unquoted value.`,
        impossibleUniversalDotenv: impossible,
      };
    }
  }

  if (rawValPart.includes("#")) {
    return {
      kind: "HASH_TRUNCATION",
      severity: "CRITICAL",
      title: `Unquoted '#' in '${displayKey}' truncates value across parsers`,
      explanation: `Node util.parseEnv, npm dotenv, and godotenv strip from ANY '#'; Compose, Python, and Bash strip ' #' after whitespace; Docker CLI keeps everything literal.`,
      remediation: impossible
        ? `No universal .env syntax agrees on '#' between Docker CLI and stripping parsers: rotate secret without '#' or pass via secret mount/JSON.`
        : `Wrap '${displayKey}' in single quotes ('...') so '#' is never treated as a comment.`,
      impossibleUniversalDotenv: impossible,
    };
  }

  if (!rawSourceLine.includes("=")) {
    return {
      kind: "BARE_KEY_OR_COLON",
      severity: "HIGH",
      title: `Non-'=' line for '${displayKey}' diverges (Go godotenv/npm dotenv accept ':'; bare KEY varies across parsers)`,
      explanation: `Bare keys without '=' inherit host env in Docker/Compose, yield None in python-dotenv, are skipped by Node/dotenv, and execute as commands in Bash.`,
      remediation: `Always use explicit '${displayKey}=value' assignment syntax.`,
      impossibleUniversalDotenv: false,
    };
  }

  return {
    kind: "KEY_PRESENCE_MISMATCH",
    severity: "MEDIUM",
    title: `Cross-parser value/presence mismatch on '${displayKey}'`,
    explanation: `Selected .env parsers disagree on the parsed value or presence of '${displayKey}'.`,
    remediation: `Rewrite '${displayKey}' as plain unquoted ASCII KEY=value (no quotes, '#', '$', or whitespace) or isolate per-runtime config.`,
    impossibleUniversalDotenv: impossible,
  };
}

function buildSafeRewrite(
  text: string,
  findings: readonly ClashFinding[],
  reveal: boolean,
): SafeRewriteResult {
  const cleanText = text.startsWith("\uFEFF") ? text.slice(1) : text;
  const changesApplied: string[] = [];
  if (text.startsWith("\uFEFF")) {
    changesApplied.push("Stripped UTF-8 BOM (0xEF 0xBB 0xBF) from start of file.");
  }

  const impossibleKeys: Array<{ key: string; reason: string }> = [];
  const impossibleSet = new Set<string>();
  for (const f of findings) {
    if (f.impossibleUniversalDotenv && !impossibleSet.has(f.logicalKey)) {
      impossibleSet.add(f.logicalKey);
      impossibleKeys.push({ key: f.logicalKey, reason: f.title });
    }
  }

  const outLines: string[] = [];
  const seenKeys = new Set<string>();
  let hasManualReview = false;
  const lines = cleanText.replace(/\r\n/g, "\n").split("\n");

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i]!;
    const trimmed = raw.trim();
    if (trimmed === "" || trimmed.startsWith("#")) {
      outLines.push(raw);
      continue;
    }
    let line = trimmed;
    if (/^export[ \t]+/.test(line)) {
      line = line.replace(/^export[ \t]+/, "");
      changesApplied.push(`Removed 'export ' prefix on line ${i + 1}.`);
    }
    const eq = line.indexOf("=");
    if (eq === -1) {
      hasManualReview = true;
      // RT-02: Never leak raw malformed line into rewrittenText when reveal=false!
      outLines.push(`# [MANUAL REVIEW] Non-'=' line ${i + 1} (len=${line.length})`);
      continue;
    }
    const rawKey = line.slice(0, eq).trim();
    const keyLabel = sanitizeKeyLabel(rawKey, reveal);
    let val = line.slice(eq + 1).trim();

    // RT-08: Collapse multiline quoted values cleanly instead of splitting line 2 into a bogus comment!
    if ((val.startsWith('"') && !val.slice(1).includes('"')) || (val.startsWith("'") && !val.slice(1).includes("'"))) {
      const q = val[0]!;
      while (i + 1 < lines.length) {
        i++;
        if (lines[i]!.includes(q)) break;
      }
      hasManualReview = true;
      if (!impossibleSet.has(keyLabel)) {
        impossibleSet.add(keyLabel);
        impossibleKeys.push({ key: keyLabel, reason: "Multiline quoted value diverges across Docker CLI vs Compose/Node/Bash." });
      }
      outLines.push(`# [NO UNIVERSAL .env FORM — MULTILINE VALUE] ${keyLabel}=<REDACTED>`);
      continue;
    }

    // RT-08: Deduplicate repeated keys in rewrite (keep latest!)
    if (seenKeys.has(keyLabel)) {
      changesApplied.push(`Deduplicated repeated key '${keyLabel}'.`);
      // Remove earlier output line for this key
      const prevIdx = outLines.findIndex((l) => l.startsWith(`${keyLabel}=`));
      if (prevIdx !== -1) outLines.splice(prevIdx, 1);
    }
    seenKeys.add(keyLabel);

    if (impossibleSet.has(keyLabel)) {
      outLines.push(`# [NO UNIVERSAL .env FORM — PASS VIA SECRET MOUNT/JSON] ${keyLabel}=<REDACTED>`);
      continue;
    }

    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      const inner = val.slice(1, -1);
      if (!inner.includes("#") && !inner.includes("$") && !/\s/.test(inner)) {
        val = inner;
        changesApplied.push(`Unquoted simple token value on '${keyLabel}' for Docker CLI parity.`);
      }
    }

    outLines.push(reveal ? `${keyLabel}=${val}` : `${keyLabel}=<REDACTED len=${val.length}>`);
  }

  return {
    fullyUniversal: impossibleKeys.length === 0 && !hasManualReview,
    rewrittenText: outLines.join("\n"),
    impossibleKeys,
    changesApplied: [...new Set(changesApplied)],
  };
}

/**
 * Main entrypoint: Audit raw `.env` bytes/text across up to 7 real native `.env` parsers!
 */
export async function auditEnvClash(
  input: Uint8Array | string,
  options: EnvClashOptions = {},
): Promise<EnvClashReport> {
  const t0 = performance.now();
  const dialects: DialectId[] = options.dialects
    ? ([...new Set(options.dialects)] as DialectId[])
    : [...DEFAULT_DIALECT_IDS];
  const externalEnv = options.externalEnv ?? {};
  const reveal = options.reveal === true;

  // RT-11: Fail closed on empty dialect selection!
  if (dialects.length === 0) {
    return {
      schemaVersion: "envclash.report.v1",
      toolVersion: ENVCLASH_VERSION,
      status: "UNSUPPORTED_OR_BUDGET",
      redacted: !reveal,
      hasUtf8Bom: false,
      hasLoneCr: false,
      dialectsAnalyzed: [],
      totalLines: 0,
      totalKeys: 0,
      clashesCount: 0,
      findings: [],
      safeRewrite: null,
      unsupportedReasons: ["At least one dialect must be selected (fail-closed)."],
      advisories: [],
      elapsedMs: Number((performance.now() - t0).toFixed(3)),
    };
  }

  const decoded = decodeEnvBytes(input);
  if (decoded.unsupportedReasons.length > 0) {
    return {
      schemaVersion: "envclash.report.v1",
      toolVersion: ENVCLASH_VERSION,
      status: "UNSUPPORTED_OR_BUDGET",
      redacted: !reveal,
      hasUtf8Bom: decoded.hasUtf8Bom,
      hasLoneCr: decoded.hasLoneCr,
      dialectsAnalyzed: dialects,
      totalLines: 0,
      totalKeys: 0,
      clashesCount: 0,
      findings: [],
      safeRewrite: null,
      unsupportedReasons: decoded.unsupportedReasons,
      advisories: [],
      elapsedMs: Number((performance.now() - t0).toFixed(3)),
    };
  }

  const parsedMap = new Map<DialectId, DialectParseResult>();
  const unsupportedReasons: string[] = [];
  const advisories: string[] = [];

  if (decoded.hasLoneCr) {
    advisories.push("Lone CR ('\\r') line endings detected; normalize to LF ('\\n') for cross-OS consistency.");
  }

  for (const d of dialects) {
    const res = parseDialect(d, decoded.text, externalEnv);
    parsedMap.set(d, res);
    unsupportedReasons.push(...res.unsupportedReasons);
    advisories.push(...res.warnings);
  }

  if (unsupportedReasons.length > 0) {
    return {
      schemaVersion: "envclash.report.v1",
      toolVersion: ENVCLASH_VERSION,
      status: "UNSUPPORTED_OR_BUDGET",
      redacted: !reveal,
      hasUtf8Bom: decoded.hasUtf8Bom,
      hasLoneCr: decoded.hasLoneCr,
      dialectsAnalyzed: dialects,
      totalLines: decoded.text.replace(/\r\n/g, "\n").split("\n").length,
      totalKeys: 0,
      clashesCount: 0,
      findings: [],
      safeRewrite: null,
      unsupportedReasons,
      advisories,
      elapsedMs: Number((performance.now() - t0).toFixed(3)),
    };
  }

  // Track keys defined via `export KEY=...` so Docker CLI's whitespace-in-key rejection
  // is NEVER masked by a subsequent plain `KEY=...` duplicate line (RT-08)!
  const exportPrefixedKeys = new Set<string>();
  for (const rawLine of decoded.text.replace(/\r\n/g, "\n").split("\n")) {
    const cleanLine = rawLine.startsWith("\uFEFF") ? rawLine.slice(1) : rawLine;
    const em = /^[ \t]*export[ \t]+([^=\r\n]+?)[ \t]*=/.exec(cleanLine);
    if (em) {
      exportPrefixedKeys.add(em[1]!.trim());
    }
  }

  // Group all observed keys by canonical logicalKey AND track all exact keys per dialect (RT-08!)
  const logicalGroups = new Map<
    string,
    {
      observedKeys: Set<string>;
      lineNumber: number;
      rawSourceLine: string;
      perDialectRaw: Map<DialectId, ParsedEntry | undefined>;
      perDialectKeyCount: Map<DialectId, number>;
    }
  >();

  for (const d of dialects) {
    const res = parsedMap.get(d)!;
    for (const [exactKey, entry] of Object.entries(res.entries)) {
      const logical = normalizeLogicalKey(exactKey);
      let grp = logicalGroups.get(logical);
      if (!grp) {
        grp = {
          observedKeys: new Set<string>(),
          lineNumber: entry.lineNumber,
          rawSourceLine: entry.rawLine,
          perDialectRaw: new Map<DialectId, ParsedEntry | undefined>(),
          perDialectKeyCount: new Map<DialectId, number>(),
        };
        logicalGroups.set(logical, grp);
      }
      grp.observedKeys.add(exactKey);
      grp.perDialectKeyCount.set(d, (grp.perDialectKeyCount.get(d) ?? 0) + 1);
      if (entry.lineNumber < grp.lineNumber) {
        grp.lineNumber = entry.lineNumber;
        grp.rawSourceLine = entry.rawLine;
      }
      // RT-08: Prefer keeping the corrupted key (`export FOO` / `\uFEFFFOO`) visible if a dialect emitted BOTH!
      const prev = grp.perDialectRaw.get(d);
      const isCorrupted = exactKey.startsWith("\uFEFF") || /^export[ \t]+/.test(exactKey);
      if (!prev || isCorrupted) {
        grp.perDialectRaw.set(d, entry);
      }
    }
  }

  const hashValue = await createSaltedHasher();
  const findings: ClashFinding[] = [];

  for (const [logicalKey, grp] of logicalGroups.entries()) {
    const observedKeys = [...grp.observedKeys];
    const displayKey = sanitizeKeyLabel(logicalKey, reveal);
    const displayObserved = observedKeys.map((k) => {
      if (reveal) return k;
      if (k.startsWith("\uFEFF")) return `\uFEFF${sanitizeKeyLabel(k.slice(1), false)}`;
      if (/^export[ \t]+/.test(k)) return `export ${sanitizeKeyLabel(k.replace(/^export[ \t]+/, ""), false)}`;
      return sanitizeKeyLabel(k, false);
    });

    const perDialect = {} as Record<DialectId, RedactedDialectValue>;
    const canonicalStates = new Set<string>();

    for (const d of dialects) {
      const ent = grp.perDialectRaw.get(d);
      const multiKeys = (grp.perDialectKeyCount.get(d) ?? 0) > 1;
      if (!ent) {
        canonicalStates.add("ABSENT");
        perDialect[d] = {
          dialect: d,
          present: false,
          isNull: false,
          length: null,
          saltedDigest: null,
          ...(reveal ? { revealedValue: undefined } : {}),
        };
      } else if (ent.value === null) {
        canonicalStates.add(`NULL:${ent.key}:${multiKeys}`);
        perDialect[d] = {
          dialect: d,
          present: true,
          isNull: true,
          length: null,
          saltedDigest: null,
          lineNumber: ent.lineNumber,
          ...(reveal ? { revealedValue: null } : {}),
        };
      } else {
        const digest = await hashValue(ent.value);
        canonicalStates.add(`VAL:${ent.key}:${ent.value}:${multiKeys}`);
        perDialect[d] = {
          dialect: d,
          present: true,
          isNull: false,
          length: ent.value.length,
          saltedDigest: digest,
          lineNumber: ent.lineNumber,
          ...(reveal ? { revealedValue: ent.value } : {}),
        };
      }
    }

    const hasCorruptedObservedKey =
      observedKeys.some((k) => k.startsWith("\uFEFF") || /^export[ \t]+/.test(k)) ||
      (dialects.includes("docker_cli") && exportPrefixedKeys.has(logicalKey));

    if (canonicalStates.size <= 1 && !hasCorruptedObservedKey) {
      const hasDup = [...grp.perDialectRaw.values()].some((e) => e?.hadDuplicate);
      if (hasDup && dialects.includes("docker_cli")) {
        findings.push({
          id: `EC-${String(findings.length + 1).padStart(3, "0")}`,
          kind: "DUPLICATE_SHADOW",
          severity: "MEDIUM",
          logicalKey: displayKey,
          observedKeys: displayObserved,
          lineNumber: grp.lineNumber,
          title: `Duplicate key '${displayKey}' shadows earlier definition (ordered slice in Docker CLI vs last-wins map)`,
          explanation: `Multiple definitions of '${displayKey}' appear in the same .env file. Docker CLI emits duplicate entries in an ordered slice while Compose/Node/Python/Go overwrite into a map.`,
          remediation: `Keep a single canonical definition of '${displayKey}'.`,
          impossibleUniversalDotenv: false,
          perDialect,
        });
      }
      continue;
    }

    const effectiveRawLine =
      dialects.includes("docker_cli") && exportPrefixedKeys.has(logicalKey) && !/^export[ \t]+/.test(grp.rawSourceLine.trim())
        ? `export ${grp.rawSourceLine}`
        : grp.rawSourceLine;
    const classified = classifyClash(displayKey, observedKeys, grp.perDialectRaw, effectiveRawLine, dialects);
    findings.push({
      id: `EC-${String(findings.length + 1).padStart(3, "0")}`,
      kind: classified.kind,
      severity: classified.severity,
      logicalKey: displayKey,
      observedKeys: displayObserved,
      lineNumber: grp.lineNumber,
      title: classified.title,
      explanation: classified.explanation,
      remediation: classified.remediation,
      impossibleUniversalDotenv: classified.impossibleUniversalDotenv,
      perDialect,
    });
  }

  const sevRank: Record<Severity, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  findings.sort((a, b) => {
    const sr = sevRank[a.severity] - sevRank[b.severity];
    if (sr !== 0) return sr;
    return a.lineNumber - b.lineNumber;
  });
  findings.forEach((f, idx) => {
    f.id = `EC-${String(idx + 1).padStart(3, "0")}`;
  });

  const safeRewrite = findings.length > 0 ? buildSafeRewrite(decoded.text, findings, reveal) : null;

  return {
    schemaVersion: "envclash.report.v1",
    toolVersion: ENVCLASH_VERSION,
    status: findings.length > 0 ? "CLASH_FOUND" : "CLEAN",
    redacted: !reveal,
    hasUtf8Bom: decoded.hasUtf8Bom,
    hasLoneCr: decoded.hasLoneCr,
    dialectsAnalyzed: dialects,
    totalLines: decoded.text.replace(/\r\n/g, "\n").split("\n").length,
    totalKeys: logicalGroups.size,
    clashesCount: findings.length,
    findings,
    safeRewrite,
    unsupportedReasons: [],
    advisories,
    elapsedMs: Number((performance.now() - t0).toFixed(3)),
  };
}

export const ENVCLASH_PRESETS: readonly EnvClashPreset[] = [
  {
    id: "six_line_polyglot_bomb",
    name: "6-Line Polyglot .env Bomb (BOM, Quotes, #, export, bcrypt $)",
    shortTag: "CRITICAL · 6 Clashes",
    description:
      "Synthetic demo hitting ALL 6 classic production .env bugs across Docker CLI, Compose, Node, npm dotenv, python-dotenv, godotenv, and Bash!",
    content:
      "\uFEFFDATABASE_URL=postgres://app:demo@db.local:5432/app\n" +
      'API_TOKEN="sk_test_synthetic_000000"\n' +
      "DB_PASS=p@ss#word\n" +
      "CACHE_PASS=p@ss #word\n" +
      "export NODE_ENV=production\n" +
      "ADMIN_HASH=$2b$12$R9h/cIPz0gi.URNNX3kh2O\n" +
      'BASE= "https://api.example.com"\n',
  },
  {
    id: "bcrypt_dollar_eater",
    name: "Bcrypt $2b$12$ Hash Eaten by Compose, Go & Bash",
    shortTag: "CRITICAL · $ Eaten",
    description:
      "Unquoted bcrypt hash '$2b$12$R9h...' is kept intact by Docker CLI, Node, npm dotenv & python-dotenv, yet silently mangled by Compose, godotenv, and Bash!",
    content: "ADMIN_HASH=$2b$12$R9h/cIPz0gi.URNNX3kh2O\n",
  },
  {
    id: "docker_literal_quotes",
    name: "Docker CLI Literal Quotes & export Prefix",
    shortTag: "CRITICAL · 401 Bug",
    description:
      "docker run --env-file keeps literal quotes around API_TOKEN and creates a variable literally named 'export NODE_ENV'!",
    content: 'API_TOKEN="sk_test_demo_12345"\nexport NODE_ENV=production\n',
  },
  {
    id: "hash_comment_split",
    name: "Inline '#' Password Split (p@ss#word vs p@ss #word)",
    shortTag: "CRITICAL · Truncated",
    description:
      "Node, npm dotenv, and godotenv truncate 'p@ss#word' -> 'p@ss'; Compose, Python, and Bash keep 'p@ss#word' but truncate 'p@ss #word'; Docker CLI keeps both!",
    content: "DB_PASS=p@ss#word\nCACHE_PASS=p@ss #word\n",
  },
  {
    id: "escape_and_colon",
    name: "Double-Quoted \\n Escape & YAML Colon KEY: val",
    shortTag: "HIGH · Escape/Colon",
    description:
      "Double-quoted '\\n' expands to a real newline in Node/Compose/Python/Go but stays literal in Bash & Docker CLI; 'PORT: 8080' only works in Go godotenv & npm dotenv!",
    content: 'CERT_PEM="line1\\nline2"\nPORT: 8080\n',
  },
  {
    id: "clean_universal_env",
    name: "Clean Universal .env (0 Clashes Across All 7 Parsers)",
    shortTag: "CLEAN · 0 Clashes",
    description:
      "UTF-8 without BOM, plain unquoted ASCII KEY=value without '#', '$', quotes, 'export', or spaces around '=' — 100% byte-identical across all 7 parsers!",
    content:
      "# Safe universal .env (zero cross-parser drift)\n" +
      "NODE_ENV=production\n" +
      "PORT=8080\n" +
      "LOG_LEVEL=info\n" +
      "API_BASE_URL=https://api.example.com/v1\n",
  },
];
