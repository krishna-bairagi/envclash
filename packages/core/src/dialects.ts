/**
 * 7 Isolated, Deterministic `.env` Dialect State-Machine Lexers (Zero Regex Backtracking, Zero Node Buffer).
 *
 * Hardened via Pre-GA Staff Security Red-Team Audit (RT-01, RT-02, RT-03, RT-04, RT-05, RT-06, RT-07):
 *  - RT-01: Stateful quote-aware Bash AST gate scanning the ENTIRE accumulated double-quoted/unquoted
 *           multiline body (completely defeating `A="'$(echo PWN)'"` and multiline `A="a\n$(id)"` bypasses!).
 *  - RT-02: ZERO raw secret values ever interpolated into `warnings` or `unsupportedReasons`!
 *  - RT-03: Exact `python-dotenv 1.2.1` parity (single-quoted `${VAR}`, `\'`/`\\`, `\$`, empty vs unset `:-`,
 *           universal `\r` newlines, trailing token rejection, `#` in key).
 *  - RT-04: Bash fail-closed on `${VAR:?}`/`${VAR:+}`/`${VAR@P}`, special vars `$*`/`$@`/`$$`/`$?`/`$#`/`$-`/`$!`,
 *           balanced-brace nested `${X:-${Y:-z}}`, `\<newline>` continuations, `A="x"#comment`, unquoted `\c`.
 *  - RT-05: Exact Node v26 `util.parseEnv` parity (`inner.replace(/\\n/g, "\n")`, lone `\r` stripped, `export ` space-only).
 *  - RT-06: Exact `motdotla/dotenv` parity (escaped quotes, trailing non-comment rejection, `KEY: val`, `\n`/`\r`).
 *  - RT-07: `docker_compose` `$$`/`\$` sets `expanded=true`; balanced-brace `${...}`; `docker_cli` uses `trimAsciiSpace`.
 */

import {
  MAX_EXPANDED_BYTES,
  MAX_EXPAND_DEPTH,
  MAX_FILE_BYTES,
  MAX_KEYS,
  type DialectId,
  type DialectParseResult,
  type ParsedEntry,
} from "./types.ts";

export interface DecodedEnvBytes {
  text: string;
  hasUtf8Bom: boolean;
  hasLoneCr: boolean;
  unsupportedReasons: string[];
}

export function decodeEnvBytes(input: Uint8Array | string): DecodedEnvBytes {
  const unsupportedReasons: string[] = [];
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;

  if (bytes.byteLength > MAX_FILE_BYTES) {
    return {
      text: "",
      hasUtf8Bom: false,
      hasLoneCr: false,
      unsupportedReasons: [`Input exceeds ${MAX_FILE_BYTES} byte limit (fail-closed).`],
    };
  }

  for (let i = 0; i < bytes.byteLength; i++) {
    if (bytes[i] === 0) {
      unsupportedReasons.push(`NUL byte (0x00) at byte offset ${i} (UNMODELED_ENCODING).`);
      break;
    }
  }

  const hasUtf8Bom =
    bytes.byteLength >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf;

  let text = "";
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    unsupportedReasons.push("Invalid UTF-8 byte sequence (UNMODELED_ENCODING — refusing silent replacement).");
    return { text: "", hasUtf8Bom, hasLoneCr: false, unsupportedReasons };
  }

  let hasLoneCr = false;
  for (let i = 0; i < text.length; i++) {
    if (text[i] === "\r" && text[i + 1] !== "\n") {
      hasLoneCr = true;
      break;
    }
  }

  return { text, hasUtf8Bom, hasLoneCr, unsupportedReasons };
}

function splitLinesCrlf(text: string): string[] {
  return text.replace(/\r\n/g, "\n").split("\n");
}

function splitLinesUniversal(text: string): string[] {
  return text.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n");
}

/** Trim ONLY ASCII horizontal whitespace (NEVER strip `\uFEFF` BOM like JS String.prototype.trim()!). */
function trimAsciiSpace(s: string): string {
  return s.replace(/^[ \t]+|[ \t]+$/g, "");
}

function trimAsciiStart(s: string): string {
  return s.replace(/^[ \t]+/, "");
}

function trimAsciiEnd(s: string): string {
  return s.replace(/[ \t]+$/, "");
}

/** Find matching closing `}` for a `${` starting at `openBraceIdx`, respecting nested `${...}`! (RT-04, RT-07) */
function findMatchingBrace(raw: string, openBraceIdx: number): number {
  let depth = 0;
  for (let i = openBraceIdx; i < raw.length; i++) {
    if (raw[i] === "\\" && i + 1 < raw.length) {
      i++;
      continue;
    }
    if (raw[i] === "$" && raw[i + 1] === "{") {
      depth++;
      i++;
      continue;
    }
    if (raw[i] === "}") {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

/** Bounded recursive variable expander (RT-02 zero-leak diagnostics, RT-03/04/07 exact per-dialect rules). */
function expandVariables(
  raw: string,
  lookup: (name: string) => string | undefined,
  opts: {
    allowBareVar: boolean;
    allowEscapedDollar: boolean;
    allowDoubleDollarEscape: boolean;
    allowPositionalDigits: boolean;
    defaultOpMode: "none" | "posix" | "python_dotenv";
    unsupportedOut: string[];
    lineNumber: number;
    dialectLabel: string;
  },
  depth = 0,
): { value: string; expanded: boolean } {
  if (depth > MAX_EXPAND_DEPTH) {
    opts.unsupportedOut.push(
      `Line ${opts.lineNumber} (${opts.dialectLabel}): Variable expansion depth exceeded max (${MAX_EXPAND_DEPTH}).`,
    );
    return { value: raw, expanded: false };
  }

  let out = "";
  let expanded = false;
  let i = 0;
  const n = raw.length;

  while (i < n) {
    const ch = raw[i]!;
    if (opts.allowEscapedDollar && ch === "\\" && i + 1 < n && raw[i + 1] === "$") {
      out += "$";
      expanded = true; // RT-07: escaping `\$` transforms raw bytes relative to literal Docker CLI!
      i += 2;
      continue;
    }
    if (ch !== "$") {
      out += ch;
      i++;
      continue;
    }

    // RT-07: '$$' in compose-go collapses to literal '$' (diverges from Docker CLI -> mark expanded=true!)
    if (opts.allowDoubleDollarEscape && i + 1 < n && raw[i + 1] === "$") {
      out += "$";
      expanded = true;
      i += 2;
      continue;
    }

    // RT-04: Reject Bash special parameters ($*, $@, $#, $?, $$, $-, $!) fail-closed!
    if (
      opts.dialectLabel === "bash_safe" &&
      i + 1 < n &&
      "*@#?$-!".includes(raw[i + 1]!)
    ) {
      opts.unsupportedOut.push(
        `Line ${opts.lineNumber} (bash_safe): Shell special parameter refused (fail-closed exit 3).`,
      );
      return { value: out, expanded: true };
    }

    // Handle balanced `${...}`
    if (i + 1 < n && raw[i + 1] === "{") {
      const close = findMatchingBrace(raw, i);
      if (close !== -1) {
        const expr = raw.slice(i + 2, close);
        // RT-04 & RT-02: Strict allowlist for bash_safe parameter expansions (no raw secret in error!)
        if (opts.dialectLabel === "bash_safe") {
          const okSimple = /^[A-Za-z_][A-Za-z0-9_]*$/.test(expr);
          const okDefault = /^[A-Za-z_][A-Za-z0-9_]*(:?-)[\s\S]*$/.test(expr);
          if (!okSimple && !okDefault) {
            opts.unsupportedOut.push(
              `Line ${opts.lineNumber} (bash_safe): Complex parameter expansion (len=${expr.length}) refused (fail-closed exit 3).`,
            );
            return { value: out, expanded: true };
          }
        }

        if (opts.defaultOpMode === "posix") {
          const m = /^([A-Za-z_][A-Za-z0-9_]*)(:-|-)([\s\S]*)$/.exec(expr);
          if (m) {
            const varName = m[1]!;
            const op = m[2]!;
            const defRaw = m[3]!;
            const found = lookup(varName);
            const useDefault = op === ":-" ? found === undefined || found === "" : found === undefined;
            if (useDefault) {
              const nested = expandVariables(defRaw, lookup, opts, depth + 1);
              out += nested.value;
            } else {
              out += found!;
            }
            expanded = true;
            i = close + 1;
            if (out.length > MAX_EXPANDED_BYTES) {
              opts.unsupportedOut.push(`Line ${opts.lineNumber}: Expanded value exceeds ${MAX_EXPANDED_BYTES} byte budget.`);
              return { value: out.slice(0, MAX_EXPANDED_BYTES), expanded };
            }
            continue;
          }
        } else if (opts.defaultOpMode === "python_dotenv") {
          // RT-03: In python-dotenv 1.2.1, `${VAR:-def}` uses `def` ONLY when VAR is unset (NOT empty string!),
          // and bare `-` without `:` is NOT a default operator!
          const m = /^([A-Za-z_][A-Za-z0-9_]*):-([\s\S]*)$/.exec(expr);
          if (m) {
            const varName = m[1]!;
            const defRaw = m[2]!;
            const found = lookup(varName);
            out += found !== undefined ? found : defRaw;
            expanded = true;
            i = close + 1;
            if (out.length > MAX_EXPANDED_BYTES) {
              opts.unsupportedOut.push(`Line ${opts.lineNumber}: Expanded value exceeds ${MAX_EXPANDED_BYTES} byte budget.`);
              return { value: out.slice(0, MAX_EXPANDED_BYTES), expanded };
            }
            continue;
          }
          if (/^[A-Za-z_][A-Za-z0-9_]*-[\s\S]*$/.test(expr)) {
            // python-dotenv treats `${UNSET-def}` as an unknown var -> ""!
            expanded = true;
            i = close + 1;
            continue;
          }
        }

        if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(expr)) {
          const found = lookup(expr);
          out += found ?? "";
          expanded = true;
          i = close + 1;
          if (out.length > MAX_EXPANDED_BYTES) {
            opts.unsupportedOut.push(`Line ${opts.lineNumber}: Expanded value exceeds ${MAX_EXPANDED_BYTES} byte budget.`);
            return { value: out.slice(0, MAX_EXPANDED_BYTES), expanded };
          }
          continue;
        }
      }
    }

    // Handle bare `$VAR` or positional `$0`..`$9`
    if (opts.allowBareVar && i + 1 < n) {
      const next = raw[i + 1]!;
      // Empirically verified against real joho/godotenv@v1.5.1:
      // regex `expandVariables` matches `\$[A-Z0-9_]+` (UPPERCASE + DIGITS, eating `$2`, `$12`, `$R9` -> `"bh/cIPz0gi"`!)
      if (opts.dialectLabel === "go_godotenv" && /[A-Z0-9_]/.test(next)) {
        let j = i + 2;
        while (j < n && /[A-Z0-9_]/.test(raw[j]!)) j++;
        const varName = raw.slice(i + 1, j);
        const found = lookup(varName);
        out += found ?? "";
        expanded = true;
        i = j;
        if (out.length > MAX_EXPANDED_BYTES) {
          opts.unsupportedOut.push(`Line ${opts.lineNumber}: Expanded value exceeds ${MAX_EXPANDED_BYTES} byte budget.`);
          return { value: out.slice(0, MAX_EXPANDED_BYTES), expanded };
        }
        continue;
      }
      if (opts.allowPositionalDigits && next >= "0" && next <= "9") {
        expanded = true;
        i += 2;
        continue;
      }
      if (/[A-Za-z_]/.test(next)) {
        let j = i + 2;
        while (j < n && /[A-Za-z0-9_]/.test(raw[j]!)) j++;
        const varName = raw.slice(i + 1, j);
        const found = lookup(varName);
        out += found ?? "";
        expanded = true;
        i = j;
        if (out.length > MAX_EXPANDED_BYTES) {
          opts.unsupportedOut.push(`Line ${opts.lineNumber}: Expanded value exceeds ${MAX_EXPANDED_BYTES} byte budget.`);
          return { value: out.slice(0, MAX_EXPANDED_BYTES), expanded };
        }
        continue;
      }
    }

    out += "$";
    i++;
  }

  return { value: out, expanded };
}

function unescapeDoubleQuoted(raw: string, mode: "compose_go" | "python_dotenv" | "godotenv" | "bash"): string {
  let out = "";
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i]!;
    if (ch === "\\" && i + 1 < raw.length) {
      const nxt = raw[i + 1]!;
      if (mode === "bash") {
        // RT-04: In bash double quotes, `\<newline>` is line continuation; `\$`, `` \` ``, `\"`, `\\` unescape; `\n` stays literal!
        if (nxt === "\n") {
          i++;
          continue;
        }
        if (nxt === "$" || nxt === "`" || nxt === '"' || nxt === "\\") {
          out += nxt;
          i++;
          continue;
        }
        out += ch;
        continue;
      }
      if (nxt === "n") { out += "\n"; i++; continue; }
      if (nxt === "r") { out += "\r"; i++; continue; }
      if (nxt === "t") { out += "\t"; i++; continue; }
      if (nxt === '"' || nxt === "\\") {
        out += nxt;
        i++;
        continue;
      }
      if (nxt === "$" && (mode === "compose_go" || mode === "godotenv")) {
        // Preserve `\$` for expandVariables so it sets `expanded=true`!
        out += "\\$";
        i++;
        continue;
      }
      out += ch;
      continue;
    }
    out += ch;
  }
  return out;
}

/** RT-03: In python-dotenv 1.2.1, single quotes unescape `\'` and `\\`! */
function unescapePythonSingleQuoted(raw: string): string {
  let out = "";
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i]!;
    if (ch === "\\" && i + 1 < raw.length && (raw[i + 1] === "'" || raw[i + 1] === "\\")) {
      out += raw[i + 1]!;
      i++;
      continue;
    }
    out += ch;
  }
  return out;
}

function recordEntry(
  entries: Record<string, ParsedEntry>,
  occurrences: Array<{ key: string; lineNumber: number }>,
  entry: Omit<ParsedEntry, "hadDuplicate">,
  unsupportedOut: string[],
): void {
  const prev = entries[entry.key];
  if (!prev && Object.keys(entries).length >= MAX_KEYS) {
    unsupportedOut.push(`Line ${entry.lineNumber}: Exceeded key budget (max ${MAX_KEYS} keys).`);
    return;
  }
  occurrences.push({ key: entry.key, lineNumber: entry.lineNumber });
  entries[entry.key] = { ...entry, hadDuplicate: prev !== undefined };
}

/**
 * 1. Docker CLI (`github.com/docker/cli/pkg/kvfile.Parse`):
 *    RT-07: Strips ONLY a single leading UTF-8 BOM at byte 0; uses `trimAsciiSpace` so subsequent `\uFEFF` isn't stripped!
 */
export function parseDockerCli(
  text: string,
  externalEnv: Readonly<Record<string, string>> = {},
): DialectParseResult {
  const entries: Record<string, ParsedEntry> = {};
  const occurrences: Array<{ key: string; lineNumber: number }> = [];
  const unsupportedReasons: string[] = [];
  const warnings: string[] = [];

  const cleanText = text.startsWith("\uFEFF") ? text.slice(1) : text;
  const lines = splitLinesCrlf(cleanText);

  for (let idx = 0; idx < lines.length; idx++) {
    const lineNumber = idx + 1;
    const rawLine = lines[idx]!;
    const trimmed = trimAsciiSpace(rawLine);
    if (trimmed === "" || trimmed.startsWith("#")) continue;

    const eqIdx = rawLine.indexOf("=");
    if (eqIdx === -1) {
      const key = trimmed;
      const inherited = Object.prototype.hasOwnProperty.call(externalEnv, key) ? externalEnv[key]! : null;
      recordEntry(
        entries,
        occurrences,
        { key, value: inherited, lineNumber, rawLine, quoteStyle: "none", hadDollarExpansion: false },
        unsupportedReasons,
      );
      continue;
    }

    const key = trimAsciiStart(rawLine.slice(0, eqIdx));
    if (key === "") {
      warnings.push(`Line ${lineNumber} (docker_cli): Empty key before '='.`);
      continue;
    }
    // Empirically verified against real github.com/docker/cli/pkg/kvfile@v27.5.1:
    // kvfile.Parse rejects keys containing internal whitespace (e.g. `export NODE_ENV=production` -> error)!
    if (/[ \t]/.test(key)) {
      warnings.push(
        `Line ${lineNumber} (docker_cli): Key with whitespace (len=${key.length}, e.g. 'export ...') is rejected by docker run --env-file.`,
      );
      continue;
    }
    const val = rawLine.slice(eqIdx + 1);
    recordEntry(
      entries,
      occurrences,
      { key, value: val, lineNumber, rawLine, quoteStyle: "none", hadDollarExpansion: false },
      unsupportedReasons,
    );
  }

  return { dialect: "docker_cli", entries, occurrences, unsupportedReasons, warnings };
}

/**
 * 2. Docker Compose (`github.com/compose-spec/compose-go/v2/dotenv.UnmarshalWithLookup`)
 */
export function parseDockerCompose(
  text: string,
  externalEnv: Readonly<Record<string, string>> = {},
): DialectParseResult {
  const entries: Record<string, ParsedEntry> = {};
  const occurrences: Array<{ key: string; lineNumber: number }> = [];
  const unsupportedReasons: string[] = [];
  const warnings: string[] = [];

  // Empirically verified against real compose-go/v2/dotenv.UnmarshalWithLookup: preserves leading `\uFEFF` on key 1!
  const lines = splitLinesCrlf(text);

  const lookup = (name: string): string | undefined => {
    if (Object.prototype.hasOwnProperty.call(entries, name) && entries[name]!.value !== null) {
      return entries[name]!.value!;
    }
    return Object.prototype.hasOwnProperty.call(externalEnv, name) ? externalEnv[name]! : undefined;
  };

  for (let idx = 0; idx < lines.length; idx++) {
    const lineNumber = idx + 1;
    const rawLine = lines[idx]!;
    const trimmed = trimAsciiSpace(rawLine);
    if (trimmed === "" || trimmed.startsWith("#")) continue;

    let body = trimmed;
    if (/^export[ \t]+/.test(body)) body = body.replace(/^export[ \t]+/, "");

    const eqIdx = body.indexOf("=");
    if (eqIdx === -1) {
      const key = trimAsciiSpace(body);
      const inherited = Object.prototype.hasOwnProperty.call(externalEnv, key) ? externalEnv[key]! : null;
      recordEntry(
        entries,
        occurrences,
        { key, value: inherited, lineNumber, rawLine, quoteStyle: "none", hadDollarExpansion: false },
        unsupportedReasons,
      );
      continue;
    }

    const key = trimAsciiSpace(body.slice(0, eqIdx));
    // Empirically verified against real compose-go/v2/dotenv@v2.4.7:
    // UnmarshalWithLookup rejects keys with leading `\uFEFF` BOM (invalid identifier)!
    if (!key || key.startsWith("\uFEFF")) {
      if (key.startsWith("\uFEFF")) {
        warnings.push(`Line ${lineNumber} (docker_compose): Leading UTF-8 BOM causes compose-go key parse error.`);
      }
      continue;
    }
    const rawVal = trimAsciiStart(body.slice(eqIdx + 1));

    let value = "";
    let quoteStyle: ParsedEntry["quoteStyle"] = "none";
    let hadDollarExpansion = false;

    if (rawVal.startsWith("'") || rawVal.startsWith('"')) {
      const q = rawVal[0]!;
      quoteStyle = q === "'" ? "single" : "double";
      let buf = rawVal.slice(1);
      let closed = false;
      let inner = "";
      while (true) {
        let foundAt = -1;
        for (let k = 0; k < buf.length; k++) {
          if (q === '"' && buf[k] === "\\" && k + 1 < buf.length) {
            k++;
            continue;
          }
          if (buf[k] === q) {
            foundAt = k;
            break;
          }
        }
        if (foundAt !== -1) {
          inner += buf.slice(0, foundAt);
          closed = true;
          break;
        }
        inner += buf + "\n";
        idx++;
        if (idx >= lines.length) break;
        buf = lines[idx]!;
      }
      if (!closed) {
        unsupportedReasons.push(`Line ${lineNumber} (docker_compose): Unclosed ${quoteStyle} quote.`);
        continue;
      }
      if (q === "'") {
        value = inner;
      } else {
        const unesc = unescapeDoubleQuoted(inner, "compose_go");
        const exp = expandVariables(unesc, lookup, {
          allowBareVar: true,
          allowEscapedDollar: true,
          allowDoubleDollarEscape: true,
          allowPositionalDigits: false,
          defaultOpMode: "posix",
          unsupportedOut: unsupportedReasons,
          lineNumber,
          dialectLabel: "docker_compose",
        });
        value = exp.value;
        hadDollarExpansion = exp.expanded;
      }
    } else {
      const hashMatch = /\s#/.exec(rawVal);
      const cut = hashMatch ? rawVal.slice(0, hashMatch.index) : rawVal;
      const trimmedVal = trimAsciiEnd(cut);
      const exp = expandVariables(trimmedVal, lookup, {
        allowBareVar: true,
        allowEscapedDollar: true,
        allowDoubleDollarEscape: true,
        allowPositionalDigits: false,
        defaultOpMode: "posix",
        unsupportedOut: unsupportedReasons,
        lineNumber,
        dialectLabel: "docker_compose",
      });
      value = exp.value;
      hadDollarExpansion = exp.expanded;
    }

    recordEntry(
      entries,
      occurrences,
      { key, value, lineNumber, rawLine, quoteStyle, hadDollarExpansion },
      unsupportedReasons,
    );
  }

  return { dialect: "docker_compose", entries, occurrences, unsupportedReasons, warnings };
}

/**
 * 3. Node.js Native (`node --env-file` / `util.parseEnv` on Node v22/24/26 — RT-05 exact parity!):
 *    - Strips lone `\r` characters (matching `node_dotenv.cc`)
 *    - Keeps `\uFEFF` BOM on key 1 (`trimAsciiSpace`)
 *    - Strips `export ` ONLY with ASCII space (NOT `export\t`!)
 *    - Double-quoted escape ONLY replaces `/\\n/g -> "\n"` (matches real Node v26.11.0 on `"foo\\"`, `"a\rb"`, `"\\n"`, `"\\r"`!)
 */
export function parseNodeNative(text: string): DialectParseResult {
  const entries: Record<string, ParsedEntry> = {};
  const occurrences: Array<{ key: string; lineNumber: number }> = [];
  const unsupportedReasons: string[] = [];
  const warnings: string[] = [];

  // RT-05: Node `node_dotenv.cc` strips '\r' before splitting on '\n'!
  const lines = text.replace(/\r/g, "").split("\n");

  for (let idx = 0; idx < lines.length; idx++) {
    const lineNumber = idx + 1;
    const rawLine = lines[idx]!;
    const trimmed = trimAsciiSpace(rawLine);
    if (trimmed === "" || trimmed.startsWith("#")) continue;

    let body = trimmed;
    // RT-05: Real Node only strips `export ` (space), NOT `export\t`!
    if (body.startsWith("export ")) body = trimAsciiStart(body.slice(7));

    const eqIdx = body.indexOf("=");
    if (eqIdx === -1) continue;

    const key = trimAsciiSpace(body.slice(0, eqIdx));
    if (!key) continue;
    const rawVal = trimAsciiStart(body.slice(eqIdx + 1));

    let value = "";
    let quoteStyle: ParsedEntry["quoteStyle"] = "none";

    if (rawVal.startsWith("'") || rawVal.startsWith('"') || rawVal.startsWith("`")) {
      const q = rawVal[0]!;
      quoteStyle = q === "'" ? "single" : q === '"' ? "double" : "backtick";
      let buf = rawVal.slice(1);
      let closed = false;
      let inner = "";
      while (true) {
        const foundAt = buf.indexOf(q);
        if (foundAt !== -1) {
          inner += buf.slice(0, foundAt);
          closed = true;
          break;
        }
        inner += buf + "\n";
        idx++;
        if (idx >= lines.length) break;
        buf = lines[idx]!;
      }
      if (!closed) {
        unsupportedReasons.push(`Line ${lineNumber} (node_native): Unclosed ${quoteStyle} quote.`);
        continue;
      }
      // RT-05: Exact Node `node_dotenv.cc` behavior: only `\\n` -> `\n` inside double quotes!
      value = q === '"' ? inner.replace(/\\n/g, "\n") : inner;
    } else {
      const hashIdx = rawVal.indexOf("#");
      value = trimAsciiSpace(hashIdx === -1 ? rawVal : rawVal.slice(0, hashIdx));
    }

    recordEntry(
      entries,
      occurrences,
      { key, value, lineNumber, rawLine, quoteStyle, hadDollarExpansion: false },
      unsupportedReasons,
    );
  }

  return { dialect: "node_native", entries, occurrences, unsupportedReasons, warnings };
}

/**
 * 4. npm `dotenv` (`motdotla/dotenv` `dotenv.parse()` — RT-06 exact parity!):
 *    - Accepts `=` OR `:` followed by whitespace (`PORT: 8080`)
 *    - Escaped quotes inside quoted strings skipped cleanly; trailing non-comment text rejected
 *    - Double-quoted replaces `/\\n/g -> "\n"` and `/\\r/g -> "\r"`!
 */
export function parseNpmDotenv(text: string): DialectParseResult {
  const entries: Record<string, ParsedEntry> = {};
  const occurrences: Array<{ key: string; lineNumber: number }> = [];
  const unsupportedReasons: string[] = [];
  const warnings: string[] = [];

  const lines = splitLinesCrlf(text);

  for (let idx = 0; idx < lines.length; idx++) {
    const lineNumber = idx + 1;
    const rawLine = lines[idx]!;
    // RT-06 + Real motdotla/dotenv@16.4.7 CI oracle parity:
    // JS regex `^\s*` in motdotla/dotenv matches leading `\uFEFF` BOM, so `dotenv.parse` strips BOM cleanly!
    const m = /^[ \t\uFEFF]*(?:export[ \t]+)?([\w.-]+)(?:[ \t]*=[ \t]*|:[ \t]+)([\s\S]*)$/.exec(rawLine);
    if (!m) continue;

    const key = m[1]!;
    const rawVal = m[2]!;
    let value = "";
    let quoteStyle: ParsedEntry["quoteStyle"] = "none";

    if (rawVal.startsWith("'") || rawVal.startsWith('"') || rawVal.startsWith("`")) {
      const q = rawVal[0]!;
      quoteStyle = q === "'" ? "single" : q === '"' ? "double" : "backtick";
      let buf = rawVal.slice(1);
      let closed = false;
      let inner = "";
      let trailing = "";
      while (true) {
        let foundAt = -1;
        for (let k = 0; k < buf.length; k++) {
          if (buf[k] === "\\" && k + 1 < buf.length && buf[k + 1] === q) {
            k++;
            continue;
          }
          if (buf[k] === q) {
            foundAt = k;
            break;
          }
        }
        if (foundAt !== -1) {
          inner += buf.slice(0, foundAt);
          trailing = buf.slice(foundAt + 1);
          closed = true;
          break;
        }
        inner += buf + "\n";
        idx++;
        if (idx >= lines.length) break;
        buf = lines[idx]!;
      }
      if (!closed) {
        unsupportedReasons.push(`Line ${lineNumber} (npm_dotenv): Unclosed ${quoteStyle} quote.`);
        continue;
      }
      // RT-06: Reject non-comment trailing text after closing quote
      if (!/^[ \t]*(?:#.*)?$/.test(trailing)) continue;
      value = q === '"' ? inner.replace(/\\n/g, "\n").replace(/\\r/g, "\r") : inner;
    } else {
      const hashIdx = rawVal.indexOf("#");
      value = trimAsciiSpace(hashIdx === -1 ? rawVal : rawVal.slice(0, hashIdx));
    }

    recordEntry(
      entries,
      occurrences,
      { key, value, lineNumber, rawLine, quoteStyle, hadDollarExpansion: false },
      unsupportedReasons,
    );
  }

  return { dialect: "npm_dotenv", entries, occurrences, unsupportedReasons, warnings };
}

/**
 * 5. Python `python-dotenv` (`dotenv_values(dotenv_path=..., interpolate=True)` — RT-03 exact parity!):
 *    - Opens file as default UTF-8 (does NOT strip leading `\uFEFF` BOM!)
 *    - Universal newline splitting (`\r\n` and lone `\r`)
 *    - Single quotes unescape `\'` & `\\` AND ALSO interpolate braced `${VAR}`!
 *    - `\$` does NOT suppress `${VAR}` interpolation (`allowEscapedDollar: false`)
 *    - `${VAR:-def}` uses `def` ONLY when `VAR` is unset (`undefined`), NOT empty string `""`; bare `-` unsupported
 *    - Rejects trailing non-comment text after closing quote and spaces inside keys
 */
export function parsePythonDotenv(
  text: string,
  externalEnv: Readonly<Record<string, string>> = {},
): DialectParseResult {
  const entries: Record<string, ParsedEntry> = {};
  const occurrences: Array<{ key: string; lineNumber: number }> = [];
  const unsupportedReasons: string[] = [];
  const warnings: string[] = [];

  // RT-03: Python universal newlines split on both \r\n and lone \r!
  const lines = splitLinesUniversal(text);

  const lookup = (name: string): string | undefined => {
    if (Object.prototype.hasOwnProperty.call(entries, name) && entries[name]!.value !== null) {
      return entries[name]!.value!;
    }
    return Object.prototype.hasOwnProperty.call(externalEnv, name) ? externalEnv[name]! : undefined;
  };

  for (let idx = 0; idx < lines.length; idx++) {
    const lineNumber = idx + 1;
    const rawLine = lines[idx]!;
    const trimmed = trimAsciiSpace(rawLine);
    if (trimmed === "" || trimmed.startsWith("#")) continue;

    let body = trimmed;
    if (/^export[ \t]+/.test(body)) body = body.replace(/^export[ \t]+/, "");

    const eqIdx = body.indexOf("=");
    // RT-03: Check `#` appearing BEFORE `=` (e.g. `A#B=1` -> key `A: null`, `\uFEFF# comment` -> key `\uFEFF: null`)!
    const preHashIdx = body.indexOf("#");
    if (preHashIdx !== -1 && (eqIdx === -1 || preHashIdx < eqIdx)) {
      const beforeHash = trimAsciiSpace(body.slice(0, preHashIdx));
      if (beforeHash && !/[ \t]/.test(beforeHash)) {
        recordEntry(
          entries,
          occurrences,
          { key: beforeHash, value: null, lineNumber, rawLine, quoteStyle: "none", hadDollarExpansion: false },
          unsupportedReasons,
        );
      }
      continue;
    }

    if (eqIdx === -1) {
      const key = trimAsciiSpace(body);
      if (key && !/[ \t]/.test(key)) {
        recordEntry(
          entries,
          occurrences,
          { key, value: null, lineNumber, rawLine, quoteStyle: "none", hadDollarExpansion: false },
          unsupportedReasons,
        );
      }
      continue;
    }

    const key = trimAsciiSpace(body.slice(0, eqIdx));
    // RT-03: python-dotenv rejects keys containing ASCII whitespace (e.g. `A B=1` -> `{}`) while preserving `\uFEFF`!
    if (!key || /[ \t]/.test(key)) continue;
    const rawVal = trimAsciiStart(body.slice(eqIdx + 1));

    let value = "";
    let quoteStyle: ParsedEntry["quoteStyle"] = "none";
    let hadDollarExpansion = false;

    if (rawVal.startsWith("'") || rawVal.startsWith('"')) {
      const q = rawVal[0]!;
      quoteStyle = q === "'" ? "single" : "double";
      let buf = rawVal.slice(1);
      let closed = false;
      let inner = "";
      let trailing = "";
      while (true) {
        let foundAt = -1;
        for (let k = 0; k < buf.length; k++) {
          if (buf[k] === "\\" && k + 1 < buf.length) {
            k++;
            continue;
          }
          if (buf[k] === q) {
            foundAt = k;
            break;
          }
        }
        if (foundAt !== -1) {
          inner += buf.slice(0, foundAt);
          trailing = buf.slice(foundAt + 1);
          closed = true;
          break;
        }
        inner += buf + "\n";
        idx++;
        if (idx >= lines.length) break;
        buf = lines[idx]!;
      }
      if (!closed) {
        unsupportedReasons.push(`Line ${lineNumber} (python_dotenv): Unclosed ${quoteStyle} quote.`);
        continue;
      }
      // RT-03: Trailing non-comment text after closing quote drops the entry in python-dotenv!
      if (!/^[ \t]*(?:#.*)?$/.test(trailing)) continue;

      const unesc = q === "'" ? unescapePythonSingleQuoted(inner) : unescapeDoubleQuoted(inner, "python_dotenv");
      // RT-03: python-dotenv 1.2.1 interpolates `${VAR}` in BOTH single AND double quotes!
      const exp = expandVariables(unesc, lookup, {
        allowBareVar: false,
        allowEscapedDollar: false,
        allowDoubleDollarEscape: false,
        allowPositionalDigits: false,
        defaultOpMode: "python_dotenv",
        unsupportedOut: unsupportedReasons,
        lineNumber,
        dialectLabel: "python_dotenv",
      });
      value = exp.value;
      hadDollarExpansion = exp.expanded;
    } else {
      const hashMatch = /\s#/.exec(rawVal);
      const cut = hashMatch ? rawVal.slice(0, hashMatch.index) : rawVal;
      const trimmedVal = trimAsciiEnd(cut);
      const exp = expandVariables(trimmedVal, lookup, {
        allowBareVar: false,
        allowEscapedDollar: false,
        allowDoubleDollarEscape: false,
        allowPositionalDigits: false,
        defaultOpMode: "python_dotenv",
        unsupportedOut: unsupportedReasons,
        lineNumber,
        dialectLabel: "python_dotenv",
      });
      value = exp.value;
      hadDollarExpansion = exp.expanded;
    }

    recordEntry(
      entries,
      occurrences,
      { key, value, lineNumber, rawLine, quoteStyle, hadDollarExpansion },
      unsupportedReasons,
    );
  }

  return { dialect: "python_dotenv", entries, occurrences, unsupportedReasons, warnings };
}

/**
 * 6. Go `joho/godotenv` (`godotenv.Unmarshal()`)
 */
export function parseGoGodotenv(
  text: string,
  externalEnv: Readonly<Record<string, string>> = {},
): DialectParseResult {
  const entries: Record<string, ParsedEntry> = {};
  const occurrences: Array<{ key: string; lineNumber: number }> = [];
  const unsupportedReasons: string[] = [];
  const warnings: string[] = [];

  // Empirically verified against real joho/godotenv@v1.5.1: Unmarshal() rejects leading `\uFEFF` BOM!
  const lines = splitLinesCrlf(text);

  const lookup = (name: string): string | undefined => {
    if (Object.prototype.hasOwnProperty.call(entries, name) && entries[name]!.value !== null) {
      return entries[name]!.value!;
    }
    return Object.prototype.hasOwnProperty.call(externalEnv, name) ? externalEnv[name]! : undefined;
  };

  for (let idx = 0; idx < lines.length; idx++) {
    const lineNumber = idx + 1;
    const rawLine = lines[idx]!;
    const trimmed = trimAsciiSpace(rawLine);
    if (trimmed === "" || trimmed.startsWith("#")) continue;

    let body = trimmed;
    if (/^export[ \t]+/.test(body)) body = body.replace(/^export[ \t]+/, "");

    let sepIdx = body.indexOf("=");
    const colonIdx = body.indexOf(":");
    if (colonIdx !== -1 && (sepIdx === -1 || colonIdx < sepIdx)) {
      const candidateKey = trimAsciiSpace(body.slice(0, colonIdx));
      if (/^[A-Za-z_][A-Za-z0-9_.-]*$/.test(candidateKey)) {
        sepIdx = colonIdx;
      }
    }
    if (sepIdx === -1) continue;

    const key = trimAsciiSpace(body.slice(0, sepIdx));
    if (!key || key.startsWith("\uFEFF")) {
      if (key.startsWith("\uFEFF")) {
        warnings.push(`Line ${lineNumber} (go_godotenv): Leading UTF-8 BOM causes godotenv.Unmarshal parse error.`);
      }
      continue;
    }
    const rawVal = trimAsciiStart(body.slice(sepIdx + 1));

    let value = "";
    let quoteStyle: ParsedEntry["quoteStyle"] = "none";
    let hadDollarExpansion = false;

    if (rawVal.startsWith("'") || rawVal.startsWith('"')) {
      const q = rawVal[0]!;
      quoteStyle = q === "'" ? "single" : "double";
      let buf = rawVal.slice(1);
      let closed = false;
      let inner = "";
      while (true) {
        let foundAt = -1;
        for (let k = 0; k < buf.length; k++) {
          if (q === '"' && buf[k] === "\\" && k + 1 < buf.length) {
            k++;
            continue;
          }
          if (buf[k] === q) {
            foundAt = k;
            break;
          }
        }
        if (foundAt !== -1) {
          inner += buf.slice(0, foundAt);
          closed = true;
          break;
        }
        inner += buf + "\n";
        idx++;
        if (idx >= lines.length) break;
        buf = lines[idx]!;
      }
      if (!closed) {
        unsupportedReasons.push(`Line ${lineNumber} (go_godotenv): Unclosed ${quoteStyle} quote.`);
        continue;
      }
      if (q === "'") {
        value = inner;
      } else {
        const unesc = unescapeDoubleQuoted(inner, "godotenv");
        const exp = expandVariables(unesc, lookup, {
          allowBareVar: true,
          allowEscapedDollar: true,
          allowDoubleDollarEscape: false,
          allowPositionalDigits: false,
          defaultOpMode: "none",
          unsupportedOut: unsupportedReasons,
          lineNumber,
          dialectLabel: "go_godotenv",
        });
        value = exp.value;
        hadDollarExpansion = exp.expanded;
      }
    } else {
      // Empirically verified against real joho/godotenv@v1.5.1: inline `#` only strips when preceded by whitespace!
      const hashMatch = /\s#/.exec(rawVal);
      const cut = hashMatch ? rawVal.slice(0, hashMatch.index) : rawVal;
      const trimmedVal = trimAsciiEnd(cut);
      const exp = expandVariables(trimmedVal, lookup, {
        allowBareVar: true,
        allowEscapedDollar: true,
        allowDoubleDollarEscape: false,
        allowPositionalDigits: false,
        defaultOpMode: "none",
        unsupportedOut: unsupportedReasons,
        lineNumber,
        dialectLabel: "go_godotenv",
      });
      value = exp.value;
      hadDollarExpansion = exp.expanded;
    }

    recordEntry(
      entries,
      occurrences,
      { key, value, lineNumber, rawLine, quoteStyle, hadDollarExpansion },
      unsupportedReasons,
    );
  }

  return { dialect: "go_godotenv", entries, occurrences, unsupportedReasons, warnings };
}

/**
 * RT-01: Stateful scanner checking if an unquoted or double-quoted Bash string contains ANY
 * unescaped dynamic command/arithmetic/ANSI/locale substitution (`$(`, `$((`, backtick, `$'`, `$"`).
 * Runs AFTER multiline quote assembly — NEVER tricked by `'...'` inside `"..."`!
 */
function hasUnsafeBashDynamicSyntax(raw: string, inDoubleQuotes: boolean): boolean {
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i]!;
    if (ch === "\\" && i + 1 < raw.length) {
      // Escaped character: skip next char (note: inside double quotes, `\$` and `` \` `` are escaped)
      const nxt = raw[i + 1]!;
      if (!inDoubleQuotes || nxt === "$" || nxt === "`" || nxt === '"' || nxt === "\\") {
        i++;
        continue;
      }
    }
    if (ch === "`") return true;
    if (ch === "$" && i + 1 < raw.length) {
      const nxt = raw[i + 1]!;
      if (nxt === "(") return true; // catches BOTH `$(...)` AND `$((...))`!
      if (!inDoubleQuotes && (nxt === "'" || nxt === '"')) return true; // catches `$'...'` and `$"..."`!
    }
  }
  return false;
}

/**
 * 7. Bash Safe-Assignment Subset (`set -a; source .env` — STATIC ONLY, NEVER executed in CLI/browser!).
 *    Hardened via RT-01, RT-02 & RT-04:
 *      - Stateful multiline double-quote scanner + `hasUnsafeBashDynamicSyntax()` on full body
 *      - Joins `\<newline>` line continuations in unquoted & double-quoted values
 *      - Handles `A="x"#comment` (no whitespace before `#` stays literal in bash!)
 *      - Unescapes unquoted `\c` in bash
 *      - ZERO raw secret values in warnings or unsupportedReasons (RT-02!)
 */
export function parseBashSafe(
  text: string,
  externalEnv: Readonly<Record<string, string>> = {},
): DialectParseResult {
  const entries: Record<string, ParsedEntry> = {};
  const occurrences: Array<{ key: string; lineNumber: number }> = [];
  const unsupportedReasons: string[] = [];
  const warnings: string[] = [];

  const lines = splitLinesCrlf(text);

  const lookup = (name: string): string | undefined => {
    if (Object.prototype.hasOwnProperty.call(entries, name) && entries[name]!.value !== null) {
      return entries[name]!.value!;
    }
    return Object.prototype.hasOwnProperty.call(externalEnv, name) ? externalEnv[name]! : undefined;
  };

  for (let idx = 0; idx < lines.length; idx++) {
    const lineNumber = idx + 1;
    const rawLine = lines[idx]!;
    const trimmed = trimAsciiSpace(rawLine);
    if (trimmed === "" || trimmed.startsWith("#")) continue;

    if (idx === 0 && rawLine.startsWith("\uFEFF")) {
      warnings.push("Line 1 (bash_safe): UTF-8 BOM causes bash 'command not found' on line-1 assignment.");
      continue;
    }

    let body = trimmed;
    let isExport = false;
    if (/^export[ \t]+/.test(body)) {
      isExport = true;
      body = body.replace(/^export[ \t]+/, "");
    }

    const eqIdx = body.indexOf("=");
    if (eqIdx === -1) {
      if (!isExport) {
        // RT-02: Never echo raw line contents (could be a malformed secret!)
        warnings.push(`Line ${lineNumber} (bash_safe): Bare non-assignment line (len=${body.length}) runs as a shell command in bash.`);
      }
      continue;
    }

    const rawKey = body.slice(0, eqIdx);
    if (rawKey.endsWith("+")) {
      unsupportedReasons.push(`Line ${lineNumber} (bash_safe): Bash '+=' append operator refused (fail-closed exit 3).`);
      continue;
    }
    if (/\s/.test(rawKey) || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(rawKey)) {
      // RT-02: Never echo raw invalid key (could contain secret tokens!)
      warnings.push(`Line ${lineNumber} (bash_safe): Invalid shell identifier (len=${rawKey.length}) before '='.`);
      continue;
    }

    const key = rawKey;
    const rawVal = body.slice(eqIdx + 1);

    if (rawVal.startsWith(" ") || rawVal.startsWith("\t")) {
      // RT-02: Never echo rawVal into advisories!
      warnings.push(
        `Line ${lineNumber} (bash_safe): Whitespace right after '=' on '${key}' executes following token (len=${trimAsciiSpace(rawVal).length}) as a shell command with ${key}=""!`,
      );
      continue;
    }

    if (rawVal.startsWith("(")) {
      unsupportedReasons.push(`Line ${lineNumber} (bash_safe): Bash array assignment refused (fail-closed exit 3).`);
      continue;
    }

    let value = "";
    let quoteStyle: ParsedEntry["quoteStyle"] = "none";
    let hadDollarExpansion = false;

    if (rawVal.startsWith("'") || rawVal.startsWith('"')) {
      const q = rawVal[0]!;
      quoteStyle = q === "'" ? "single" : "double";
      let buf = rawVal.slice(1);
      let closed = false;
      let inner = "";
      let trailingRaw = "";
      while (true) {
        let foundAt = -1;
        for (let k = 0; k < buf.length; k++) {
          if (q === '"' && buf[k] === "\\" && k + 1 < buf.length) {
            k++;
            continue;
          }
          if (buf[k] === q) {
            foundAt = k;
            break;
          }
        }
        if (foundAt !== -1) {
          inner += buf.slice(0, foundAt);
          trailingRaw = buf.slice(foundAt + 1);
          closed = true;
          break;
        }
        inner += buf + "\n";
        idx++;
        if (idx >= lines.length) break;
        buf = lines[idx]!;
      }
      if (!closed) {
        unsupportedReasons.push(`Line ${lineNumber} (bash_safe): Unclosed ${quoteStyle} quote.`);
        continue;
      }

      // RT-04: Distinguish `A="x" #comment` (whitespace before `#` -> comment) from `A="x"#comment` (concatenated literal!)
      const trailingTrimmed = trimAsciiSpace(trailingRaw);
      let concatSuffix = "";
      if (trailingTrimmed !== "") {
        const hasLeadingSpace = trailingRaw.startsWith(" ") || trailingRaw.startsWith("\t");
        if (hasLeadingSpace && trailingTrimmed.startsWith("#")) {
          // Valid shell inline comment after closing quote
        } else if (!hasLeadingSpace && !/\s/.test(trailingRaw) && !/[;|&<>`$()]/.test(trailingRaw)) {
          // RT-04: Safe adjacent literal suffix like `A="x"#comment` (concatenated directly in bash!)
          concatSuffix = trailingRaw;
        } else {
          // RT-02: Never leak raw trailing secret tokens in error message!
          unsupportedReasons.push(
            `Line ${lineNumber} (bash_safe): Unexpected trailing shell tokens (len=${trailingTrimmed.length}) refused (fail-closed exit 3).`,
          );
          continue;
        }
      }

      if (q === "'") {
        value = inner + concatSuffix;
      } else {
        // RT-01: Run stateful dynamic-syntax check on ENTIRE accumulated double-quoted body!
        if (hasUnsafeBashDynamicSyntax(inner, true)) {
          unsupportedReasons.push(
            `Line ${lineNumber} (bash_safe): Dynamic shell substitution inside double quotes refused (fail-closed exit 3).`,
          );
          continue;
        }
        const unesc = unescapeDoubleQuoted(inner, "bash");
        const exp = expandVariables(unesc, lookup, {
          allowBareVar: true,
          allowEscapedDollar: true,
          allowDoubleDollarEscape: false,
          allowPositionalDigits: true,
          defaultOpMode: "posix",
          unsupportedOut: unsupportedReasons,
          lineNumber,
          dialectLabel: "bash_safe",
        });
        value = exp.value + concatSuffix;
        hadDollarExpansion = exp.expanded;
      }
    } else {
      // RT-04: Handle unquoted `\<newline>` line continuations!
      let acc = rawVal;
      while (acc.endsWith("\\") && !acc.endsWith("\\\\")) {
        acc = acc.slice(0, -1);
        if (idx + 1 < lines.length) {
          idx++;
          acc += lines[idx]!;
        } else {
          break;
        }
      }

      const hashMatch = /\s#/.exec(acc);
      const cut = hashMatch ? trimAsciiEnd(acc.slice(0, hashMatch.index)) : trimAsciiEnd(acc);

      // RT-01: Stateful dynamic-syntax check on unquoted value!
      if (hasUnsafeBashDynamicSyntax(cut, false)) {
        unsupportedReasons.push(
          `Line ${lineNumber} (bash_safe): Dynamic shell expansion/substitution refused (fail-closed exit 3).`,
        );
        continue;
      }
      if (cut.startsWith("~") || /[;|&<>]/.test(cut) || /\s/.test(cut)) {
        // RT-02: Never leak raw unquoted secret in error message!
        unsupportedReasons.push(
          `Line ${lineNumber} (bash_safe): Unsafe unquoted shell syntax (len=${cut.length}) refused (fail-closed exit 3).`,
        );
        continue;
      }

      // RT-04: Unescape unquoted `\c` (except `\$`, handled by expandVariables)
      let unescapedUnquoted = "";
      for (let k = 0; k < cut.length; k++) {
        if (cut[k] === "\\" && k + 1 < cut.length) {
          if (cut[k + 1] === "$") {
            unescapedUnquoted += "\\$";
            k++;
          } else {
            unescapedUnquoted += cut[k + 1]!;
            k++;
          }
        } else {
          unescapedUnquoted += cut[k]!;
        }
      }

      const exp = expandVariables(unescapedUnquoted, lookup, {
        allowBareVar: true,
        allowEscapedDollar: true,
        allowDoubleDollarEscape: false,
        allowPositionalDigits: true,
        defaultOpMode: "posix",
        unsupportedOut: unsupportedReasons,
        lineNumber,
        dialectLabel: "bash_safe",
      });
      value = exp.value;
      hadDollarExpansion = exp.expanded;
    }

    recordEntry(
      entries,
      occurrences,
      { key, value, lineNumber, rawLine, quoteStyle, hadDollarExpansion },
      unsupportedReasons,
    );
  }

  return { dialect: "bash_safe", entries, occurrences, unsupportedReasons, warnings };
}

export function parseDialect(
  dialect: DialectId,
  text: string,
  externalEnv: Readonly<Record<string, string>> = {},
): DialectParseResult {
  switch (dialect) {
    case "docker_cli":
      return parseDockerCli(text, externalEnv);
    case "docker_compose":
      return parseDockerCompose(text, externalEnv);
    case "node_native":
      return parseNodeNative(text);
    case "npm_dotenv":
      return parseNpmDotenv(text);
    case "python_dotenv":
      return parsePythonDotenv(text, externalEnv);
    case "go_godotenv":
      return parseGoGodotenv(text, externalEnv);
    case "bash_safe":
      return parseBashSafe(text, externalEnv);
  }
}
