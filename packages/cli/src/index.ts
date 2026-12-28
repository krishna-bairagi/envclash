#!/usr/bin/env bun
/**
 * EnvClash CLI, CD Preflight / compose.yaml Scanner, and Hardened Read-Only JSON-RPC 2.0 MCP Server
 * (Hardened via RT-02, RT-10, RT-11).
 */

import * as fs from "node:fs";
import * as path from "node:path";
import {
  DEFAULT_DIALECT_IDS,
  ENVCLASH_PRESETS,
  ENVCLASH_VERSION,
  MAX_FILE_BYTES,
  auditEnvClash,
  buildOtlpTrace,
  buildSarifReport,
  extractComposeEnvFiles,
  signEnvClashReceipt,
  type DialectId,
  type EnvClashReport,
} from "@envclash/core";

const MAX_MCP_HEADER_BYTES = 16 * 1024;
const MAX_MCP_BODY_BYTES = 4 * 1024 * 1024;
const VALID_DIALECTS = new Set<string>(DEFAULT_DIALECT_IDS);

/**
 * RT-10: Walk EVERY path component from `anchorRoot` (or `cwd`/fs root) using `lstatSync`
 * so intermediate parent-directory symlinks AND dangling symlinks are ALWAYS refused fail-closed (exit 3)!
 */
function readFileNoSymlink(
  filePath: string,
  anchorRoot?: string,
): { bytes: Uint8Array | null; error?: string; code?: number; notFound?: boolean } {
  const baseAnchor = anchorRoot ? path.resolve(anchorRoot) : process.cwd();
  const abs = path.resolve(anchorRoot ?? process.cwd(), filePath);

  if (anchorRoot) {
    if (abs !== baseAnchor && !abs.startsWith(baseAnchor + path.sep)) {
      return { bytes: null, error: `Path escapes workspace root (fail-closed): ${filePath}`, code: 3 };
    }
  }

  // Walk segments relative to baseAnchor (if inside it) or relative to path.dirname(abs)
  const walkBase = abs.startsWith(baseAnchor + path.sep) ? baseAnchor : path.parse(abs).root;
  const relSegs = path.relative(walkBase, abs).split(path.sep).filter(Boolean);
  let cur = walkBase;
  for (let i = 0; i < relSegs.length; i++) {
    cur = path.join(cur, relSegs[i]!);
    let lst: fs.Stats;
    try {
      lst = fs.lstatSync(cur);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "ENOENT") {
        return { bytes: null, error: `File not found: ${filePath}`, code: 2, notFound: true };
      }
      return { bytes: null, error: `Cannot stat '${filePath}' (${code ?? "IO_ERROR"})`, code: 3 };
    }
    if (lst.isSymbolicLink()) {
      return { bytes: null, error: `Refusing symlink segment (fail-closed): ${filePath}`, code: 3 };
    }
    if (i === relSegs.length - 1) {
      if (!lst.isFile()) {
        return { bytes: null, error: `Not a regular file: ${filePath}`, code: 2 };
      }
      if (lst.size > MAX_FILE_BYTES) {
        return { bytes: null, error: `File exceeds ${MAX_FILE_BYTES} byte limit (fail-closed): ${filePath}`, code: 3 };
      }
    }
  }

  try {
    if (anchorRoot) {
      const realAnchor = fs.realpathSync(baseAnchor);
      const realTarget = fs.realpathSync(abs);
      if (realTarget !== realAnchor && !realTarget.startsWith(realAnchor + path.sep)) {
        return { bytes: null, error: `Resolved realpath escapes workspace root: ${filePath}`, code: 3 };
      }
    }
    const raw = fs.readFileSync(abs);
    return { bytes: new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength) };
  } catch (err) {
    return { bytes: null, error: `Cannot read '${filePath}': ${(err as Error).message}`, code: 3 };
  }
}

function parseDialectsFlag(raw: string): DialectId[] | null {
  const parts = raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  if (parts.length === 0) return null;
  for (const p of parts) {
    if (!VALID_DIALECTS.has(p)) return null;
  }
  return [...new Set(parts)] as DialectId[];
}

function formatTextReport(report: EnvClashReport, label: string): string {
  const lines: string[] = [];
  lines.push(
    `EnvClash v${report.toolVersion} — ${report.status} (${label}) | ${report.dialectsAnalyzed.length} parsers in ${report.elapsedMs} ms`,
  );
  lines.push(
    `Keys: ${report.totalKeys} | Clashes: ${report.clashesCount} | Redacted: ${report.redacted} | UTF-8 BOM: ${report.hasUtf8Bom}`,
  );
  if (report.unsupportedReasons.length > 0) {
    lines.push("");
    lines.push("Fail-closed UNSUPPORTED_OR_BUDGET:");
    for (const r of report.unsupportedReasons) lines.push(`  - ${r}`);
    return lines.join("\n");
  }
  if (report.findings.length === 0) {
    lines.push("CLEAN — All selected .env parsers agree byte-for-byte.");
    return lines.join("\n");
  }
  lines.push("");
  for (const f of report.findings) {
    const imp = f.impossibleUniversalDotenv ? " [NO UNIVERSAL .env FORM]" : "";
    lines.push(`[${f.severity}] ${f.id} ${f.kind} (line ${f.lineNumber}, key=${f.logicalKey})${imp}`);
    lines.push(`  ${f.title}`);
    const summary = report.dialectsAnalyzed
      .map((d) => {
        const cell = f.perDialect[d];
        if (!cell?.present) return `${d}=ABSENT`;
        if (cell.isNull) return `${d}=NULL`;
        if (!report.redacted && cell.revealedValue !== undefined) {
          return `${d}=${JSON.stringify(cell.revealedValue)}`;
        }
        return `${d}=${cell.saltedDigest}(len=${cell.length})`;
      })
      .join(" | ");
    lines.push(`  ${summary}`);
    lines.push(`  Fix: ${f.remediation}`);
  }
  return lines.join("\n");
}

function exitCodeFor(report: EnvClashReport): number {
  if (report.status === "UNSUPPORTED_OR_BUDGET") return 3;
  if (report.status === "CLASH_FOUND") return 1;
  return 0;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return Boolean(v && typeof v === "object" && !Array.isArray(v));
}

/**
 * RT-11: Hardened Read-Only JSON-RPC 2.0 MCP Stdio Server:
 *  - Enforces `jsonrpc === "2.0"`
 *  - Uses `TextDecoder("utf-8", { fatal: true })` (rejects invalid UTF-8 bytes)
 *  - Splits headers strictly on `\r\n` and validates `Content-Length` against `/^(0|[1-9]\d*)$/`
 *  - Rejects duplicate `dialects`
 *  - Always runs with `reveal: false` (redacted!)
 */
async function runMcpServer(): Promise<void> {
  const enc = new TextEncoder();
  const dec = new TextDecoder("utf-8", { fatal: true });
  const chunks: Uint8Array[] = [];
  let totalBuffered = 0;

  const send = (obj: Record<string, unknown>): void => {
    const body = enc.encode(JSON.stringify(obj));
    const header = enc.encode(`Content-Length: ${body.byteLength}\r\n\r\n`);
    const out = new Uint8Array(header.byteLength + body.byteLength);
    out.set(header, 0);
    out.set(body, header.byteLength);
    process.stdout.write(out);
  };

  const flatten = (): Uint8Array => {
    if (chunks.length === 0) return new Uint8Array(0);
    if (chunks.length === 1) return chunks[0]!;
    const flat = new Uint8Array(totalBuffered);
    let off = 0;
    for (const c of chunks) {
      flat.set(c, off);
      off += c.byteLength;
    }
    chunks.length = 0;
    chunks.push(flat);
    return flat;
  };

  const consume = (n: number): void => {
    const flat = flatten();
    const rest = flat.subarray(n);
    chunks.length = 0;
    if (rest.byteLength > 0) chunks.push(rest);
    totalBuffered = rest.byteLength;
  };

  const findHeaderEnd = (bytes: Uint8Array): number => {
    const limit = Math.min(bytes.length, MAX_MCP_HEADER_BYTES);
    for (let i = 0; i <= limit - 4; i++) {
      if (bytes[i] === 13 && bytes[i + 1] === 10 && bytes[i + 2] === 13 && bytes[i + 3] === 10) return i;
    }
    return -1;
  };

  const handleMessage = async (raw: unknown): Promise<void> => {
    if (!isPlainObject(raw) || raw.jsonrpc !== "2.0") {
      send({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Request: expected JSON-RPC 2.0 object" } });
      return;
    }
    const hasId = Object.prototype.hasOwnProperty.call(raw, "id");
    const id = hasId ? (raw.id ?? null) : undefined;
    const method = raw.method;
    if (typeof method !== "string") {
      if (hasId) send({ jsonrpc: "2.0", id, error: { code: -32600, message: "Missing string method" } });
      return;
    }

    if (method === "initialize") {
      if (hasId) {
        send({
          jsonrpc: "2.0",
          id,
          result: {
            protocolVersion: "2024-11-05",
            capabilities: { tools: {} },
            serverInfo: { name: "envclash", version: ENVCLASH_VERSION },
          },
        });
      }
      return;
    }
    if (!hasId) return;

    if (method === "tools/list") {
      send({
        jsonrpc: "2.0",
        id,
        result: {
          tools: [
            {
              name: "envclash_audit_dotenv",
              description:
                "Audit a .env string across Docker CLI, Compose, Node, npm dotenv, python-dotenv, godotenv & Bash (redacted-by-default).",
              inputSchema: {
                type: "object",
                properties: {
                  content: { type: "string" },
                  dialects: { type: "array", items: { type: "string" } },
                },
                required: ["content"],
              },
            },
          ],
        },
      });
      return;
    }

    if (method === "tools/call") {
      if (!isPlainObject(raw.params) || raw.params.name !== "envclash_audit_dotenv") {
        send({ jsonrpc: "2.0", id, error: { code: -32601, message: "Unknown tool" } });
        return;
      }
      if (!isPlainObject(raw.params.arguments) || typeof raw.params.arguments.content !== "string") {
        send({ jsonrpc: "2.0", id, error: { code: -32602, message: "Missing required string 'content'" } });
        return;
      }
      let dialects: DialectId[] | undefined;
      if (raw.params.arguments.dialects !== undefined) {
        const arr = raw.params.arguments.dialects;
        if (
          !Array.isArray(arr) ||
          arr.length === 0 ||
          !arr.every((x) => typeof x === "string" && VALID_DIALECTS.has(x)) ||
          new Set(arr).size !== arr.length
        ) {
          send({ jsonrpc: "2.0", id, error: { code: -32602, message: "Invalid or duplicate 'dialects' array" } });
          return;
        }
        dialects = arr as DialectId[];
      }
      const report = await auditEnvClash(raw.params.arguments.content, { dialects, reveal: false });
      send({
        jsonrpc: "2.0",
        id,
        result: { content: [{ type: "text", text: JSON.stringify(report, null, 2) }] },
      });
      return;
    }

    send({ jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } });
  };

  for await (const chunk of process.stdin) {
    const incoming = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
    chunks.push(incoming);
    totalBuffered += incoming.byteLength;
    while (true) {
      const flat = flatten();
      const headerEnd = findHeaderEnd(flat);
      if (headerEnd === -1) {
        if (flat.byteLength > MAX_MCP_HEADER_BYTES) {
          send({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Header exceeds 16 KiB limit" } });
          return;
        }
        break;
      }
      let headerText: string;
      try {
        headerText = dec.decode(flat.subarray(0, headerEnd));
      } catch {
        send({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Invalid UTF-8 in MCP header" } });
        return;
      }
      // RT-11: Strict `\r\n` header line split and strict non-leading-zero integer Content-Length!
      const headerLines = headerText.split("\r\n");
      const clValues: string[] = [];
      for (const hl of headerLines) {
        if (hl.includes("\n")) {
          send({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Bare LF forbidden in MCP headers" } });
          return;
        }
        const m = /^content-length:\s*(.+?)\s*$/i.exec(hl);
        if (m) clValues.push(m[1]!);
      }
      if (clValues.length !== 1 || !/^(0|[1-9]\d*)$/.test(clValues[0]!)) {
        send({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid or duplicate Content-Length" } });
        return;
      }
      const len = Number.parseInt(clValues[0]!, 10);
      if (!Number.isFinite(len) || len < 0 || len > MAX_MCP_BODY_BYTES) {
        send({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Content-Length exceeds 4 MiB limit" } });
        return;
      }
      const bodyStart = headerEnd + 4;
      if (flat.byteLength < bodyStart + len) break;
      const bodyBytes = flat.subarray(bodyStart, bodyStart + len);
      consume(bodyStart + len);
      try {
        const bodyText = dec.decode(bodyBytes);
        await handleMessage(JSON.parse(bodyText));
      } catch {
        send({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
      }
    }
  }
}

function printHelp(): void {
  console.log(`EnvClash v${ENVCLASH_VERSION} — Catch .env bugs where Docker keeps quotes & Compose eats bcrypt $

Usage:
  envclash --version
  envclash demo [--json|--sarif|--otlp|--receipt] [--reveal]
  envclash check <file> [--dialects d1,d2,...] [--reveal] [--json|--sarif|--otlp|--receipt]
  envclash preflight [dir] [--dialects d1,d2,...] [--json]
  envclash mcp   (read-only redacted JSON-RPC 2.0 MCP stdio server)

Dialects: ${DEFAULT_DIALECT_IDS.join(", ")}

Exit codes:
  0 = CLEAN (all selected parsers agree byte-for-byte)
  1 = CLASH_FOUND
  2 = Usage / argument error
  3 = Fail-closed UNSUPPORTED_OR_BUDGET`);
}

/** RT-10: Strict CLI flag parser rejecting unknown, duplicate, or conflicting flags (exit 2)! */
interface ParsedCliFlags {
  fmt: "text" | "json" | "sarif" | "otlp" | "receipt";
  reveal: boolean;
  dialects?: DialectId[];
  positionals: string[];
}

function parseStrictFlags(
  args: readonly string[],
  allowedFormats: ReadonlySet<string>,
  allowReveal: boolean,
  allowDialects: boolean,
): ParsedCliFlags {
  let fmt: ParsedCliFlags["fmt"] = "text";
  let fmtSet = false;
  let reveal = false;
  let dialects: DialectId[] | undefined;
  let dialectsSet = false;
  const positionals: string[] = [];

  for (let i = 1; i < args.length; i++) {
    const a = args[i]!;
    if (a === "--json" || a === "--sarif" || a === "--otlp" || a === "--receipt") {
      const f = a.slice(2) as ParsedCliFlags["fmt"];
      if (!allowedFormats.has(f)) {
        console.error(`Flag '${a}' is not supported for '${args[0]}'`);
        process.exit(2);
      }
      if (fmtSet) {
        console.error(`Conflicting or duplicate output format flag '${a}'`);
        process.exit(2);
      }
      fmt = f;
      fmtSet = true;
    } else if (a === "--reveal") {
      if (!allowReveal) {
        console.error(`Flag '--reveal' is not supported for '${args[0]}'`);
        process.exit(2);
      }
      reveal = true;
    } else if (a === "--dialects") {
      if (!allowDialects) {
        console.error(`Flag '--dialects' is not supported for '${args[0]}'`);
        process.exit(2);
      }
      if (dialectsSet) {
        console.error("Duplicate '--dialects' flag");
        process.exit(2);
      }
      const raw = args[++i];
      if (!raw || raw.startsWith("--")) {
        console.error("Invalid '--dialects' value");
        process.exit(2);
      }
      const parsed = parseDialectsFlag(raw);
      if (!parsed) {
        console.error(`Unknown dialect in '${raw}'. Valid: ${DEFAULT_DIALECT_IDS.join(", ")}`);
        process.exit(2);
      }
      dialects = parsed;
      dialectsSet = true;
    } else if (a.startsWith("-")) {
      console.error(`Unknown flag '${a}'`);
      process.exit(2);
    } else {
      positionals.push(a);
    }
  }

  return { fmt, reveal, dialects, positionals };
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  if (args.length === 0) {
    printHelp();
    process.exit(0);
  }
  const cmd = args[0]!;
  // RT-10: Only honor top-level --help / --version as first arg (never hijack subcommands!)
  if (cmd === "--help" || cmd === "-h") {
    printHelp();
    process.exit(0);
  }
  if (cmd === "--version" || cmd === "-v") {
    console.log(ENVCLASH_VERSION);
    process.exit(0);
  }

  if (cmd === "mcp") {
    if (args.length > 1) {
      console.error("mcp command takes no arguments");
      process.exit(2);
    }
    await runMcpServer();
    return;
  }

  if (cmd === "demo") {
    const parsed = parseStrictFlags(args, new Set(["json", "sarif", "otlp", "receipt"]), true, true);
    const reports = await Promise.all(
      ENVCLASH_PRESETS.slice(0, 3).map((p) => auditEnvClash(p.content, { dialects: parsed.dialects, reveal: parsed.reveal })),
    );
    if (parsed.fmt === "json") console.log(JSON.stringify(reports, null, 2));
    else if (parsed.fmt === "sarif") console.log(JSON.stringify(buildSarifReport(reports[0]!, ".env.demo"), null, 2));
    else if (parsed.fmt === "otlp") console.log(JSON.stringify(await buildOtlpTrace(reports[0]!), null, 2));
    else if (parsed.fmt === "receipt") console.log(JSON.stringify(await signEnvClashReceipt(reports[0]!), null, 2));
    else {
      for (let i = 0; i < reports.length; i++) {
        console.log(`\n=== Preset #${i + 1}: ${ENVCLASH_PRESETS[i]!.name} ===`);
        console.log(formatTextReport(reports[i]!, ENVCLASH_PRESETS[i]!.id));
      }
    }
    process.exit(0);
  }

  if (cmd === "check") {
    const parsed = parseStrictFlags(args, new Set(["json", "sarif", "otlp", "receipt"]), true, true);
    if (parsed.positionals.length !== 1) {
      console.error("Usage: envclash check <file> [--dialects d1,d2,...] [--reveal] [--json|--sarif|--otlp|--receipt]");
      process.exit(2);
    }
    const target = parsed.positionals[0]!;
    const loaded = readFileNoSymlink(target);
    if (!loaded.bytes) {
      console.error(loaded.error);
      process.exit(loaded.code ?? 3);
    }
    // Note: `--receipt` always signs a redacted report unless explicitly requested
    const report = await auditEnvClash(loaded.bytes, {
      dialects: parsed.dialects,
      reveal: parsed.fmt === "receipt" || parsed.fmt === "sarif" ? false : parsed.reveal,
      sourceFile: target,
    });
    if (parsed.fmt === "json") console.log(JSON.stringify(report, null, 2));
    else if (parsed.fmt === "sarif") console.log(JSON.stringify(buildSarifReport(report, target), null, 2));
    else if (parsed.fmt === "otlp") console.log(JSON.stringify(await buildOtlpTrace(report), null, 2));
    else if (parsed.fmt === "receipt") console.log(JSON.stringify(await signEnvClashReceipt(report), null, 2));
    else console.log(formatTextReport(report, target));
    process.exit(exitCodeFor(report));
  }

  if (cmd === "preflight") {
    const parsed = parseStrictFlags(args, new Set(["json"]), false, true);
    if (parsed.positionals.length > 1) {
      console.error("Usage: envclash preflight [dir] [--dialects d1,d2,...] [--json]");
      process.exit(2);
    }
    const dir = parsed.positionals[0] ?? ".";
    const absDir = path.resolve(dir);

    // RT-10: Refuse symlinked target directory via lstatSync!
    let dirStat: fs.Stats;
    try {
      dirStat = fs.lstatSync(absDir);
    } catch {
      console.error(`Directory not found: ${dir}`);
      process.exit(2);
    }
    if (dirStat.isSymbolicLink()) {
      console.error(`Refusing symlink directory (fail-closed): ${dir}`);
      process.exit(3);
    }
    if (!dirStat.isDirectory()) {
      console.error(`Not a directory: ${dir}`);
      process.exit(2);
    }

    const candidates = new Set<string>();
    const standardNames = [".env", ".env.local", ".env.production", ".env.example"];
    for (const base of standardNames) {
      const check = readFileNoSymlink(base, absDir);
      if (check.bytes) {
        candidates.add(base);
      } else if (!check.notFound) {
        // RT-10: Dangling symlink or unreadable `.env` MUST fail closed (exit 3)!
        console.error(check.error);
        process.exit(3);
      }
    }

    for (const cy of ["compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml"]) {
      const loaded = readFileNoSymlink(cy, absDir);
      if (loaded.bytes) {
        for (const ef of extractComposeEnvFiles(new TextDecoder().decode(loaded.bytes))) {
          candidates.add(ef);
        }
      } else if (!loaded.notFound) {
        // RT-10: Symlink or unreadable compose.yaml MUST fail closed (exit 3)!
        console.error(loaded.error);
        process.exit(3);
      }
    }

    const results: Array<{ file: string; report: EnvClashReport }> = [];
    let worstExit = 0;
    for (const rel of candidates) {
      const loaded = readFileNoSymlink(rel, absDir);
      if (!loaded.bytes) {
        if (loaded.notFound) continue;
        // RT-10: `../outside.env`, intermediate symlinks, or unreadable env_file MUST fail closed (exit 3)!
        console.error(loaded.error);
        process.exit(loaded.code ?? 3);
      }
      const rep = await auditEnvClash(loaded.bytes, { dialects: parsed.dialects, reveal: false, sourceFile: rel });
      results.push({ file: rel, report: rep });
      const c = exitCodeFor(rep);
      if (c === 3) worstExit = 3;
      else if (c === 1 && worstExit === 0) worstExit = 1;
    }

    if (parsed.fmt === "json") {
      console.log(JSON.stringify(results, null, 2));
    } else if (results.length === 0) {
      console.log(`EnvClash preflight: no .env or compose env_file targets found in ${dir}.`);
    } else {
      for (const r of results) console.log(formatTextReport(r.report, r.file) + "\n");
    }
    process.exit(worstExit);
  }

  console.error(`Unknown command '${cmd}'. Run 'envclash --help'.`);
  process.exit(2);
}

if (import.meta.main) {
  main().catch((err) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(2);
  });
}
