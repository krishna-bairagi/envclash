/**
 * EnvClash v1.0.0 — Zero-dependency 7-Dialect `.env` Differential Parser & Safe-Rewrite Engine.
 * Pure TypeScript over Uint8Array (ZERO Node Buffer imports, safe for CSP connect-src 'none' browsers).
 */

export const ENVCLASH_VERSION = "1.0.0";

export const MAX_FILE_BYTES = 1_048_576; // 1 MiB
export const MAX_KEYS = 2_000;
export const MAX_EXPANDED_BYTES = 65_536;
export const MAX_EXPAND_DEPTH = 8;

export type DialectId =
  | "docker_cli"
  | "docker_compose"
  | "node_native"
  | "npm_dotenv"
  | "python_dotenv"
  | "go_godotenv"
  | "bash_safe";

export const DEFAULT_DIALECT_IDS: readonly DialectId[] = [
  "docker_cli",
  "docker_compose",
  "node_native",
  "npm_dotenv",
  "python_dotenv",
  "go_godotenv",
  "bash_safe",
];

export interface DialectSpec {
  id: DialectId;
  label: string;
  shortLabel: string;
  pinnedTarget: string;
  expandsVariables: boolean;
  stripsQuotes: boolean;
  stripsExportPrefix: boolean;
}

export const DIALECT_SPECS: Readonly<Record<DialectId, DialectSpec>> = {
  docker_cli: {
    id: "docker_cli",
    label: "Docker CLI (--env-file)",
    shortLabel: "Docker CLI",
    pinnedTarget: "github.com/docker/cli/pkg/kvfile.Parse",
    expandsVariables: false,
    stripsQuotes: false,
    stripsExportPrefix: false,
  },
  docker_compose: {
    id: "docker_compose",
    label: "Docker Compose (.env)",
    shortLabel: "Compose",
    pinnedTarget: "github.com/compose-spec/compose-go/v2/dotenv",
    expandsVariables: true,
    stripsQuotes: true,
    stripsExportPrefix: true,
  },
  node_native: {
    id: "node_native",
    label: "Node.js (--env-file / util.parseEnv)",
    shortLabel: "Node Native",
    pinnedTarget: "Node 22/24/26 node_dotenv.cc",
    expandsVariables: false,
    stripsQuotes: true,
    stripsExportPrefix: true,
  },
  npm_dotenv: {
    id: "npm_dotenv",
    label: "npm dotenv (dotenv.parse)",
    shortLabel: "npm dotenv",
    pinnedTarget: "motdotla/dotenv v16/v17",
    expandsVariables: false,
    stripsQuotes: true,
    stripsExportPrefix: true,
  },
  python_dotenv: {
    id: "python_dotenv",
    label: "Python (python-dotenv)",
    shortLabel: "py-dotenv",
    pinnedTarget: "theskumar/python-dotenv v1.0+",
    expandsVariables: true,
    stripsQuotes: true,
    stripsExportPrefix: true,
  },
  go_godotenv: {
    id: "go_godotenv",
    label: "Go (joho/godotenv)",
    shortLabel: "godotenv",
    pinnedTarget: "github.com/joho/godotenv v1.5+",
    expandsVariables: true,
    stripsQuotes: true,
    stripsExportPrefix: true,
  },
  bash_safe: {
    id: "bash_safe",
    label: "Bash (set -a; source)",
    shortLabel: "Bash",
    pinnedTarget: "GNU bash safe-assignment subset (static, never exec'd)",
    expandsVariables: true,
    stripsQuotes: true,
    stripsExportPrefix: true,
  },
};

export type ClashKind =
  | "BOM_KEY_CORRUPTION"
  | "EXPORT_LITERAL_KEY"
  | "QUOTE_PRESERVED"
  | "HASH_TRUNCATION"
  | "DOLLAR_EXPANSION"
  | "ESCAPE_DIVERGENCE"
  | "WS_AROUND_EQUALS"
  | "BARE_KEY_OR_COLON"
  | "DUPLICATE_SHADOW"
  | "KEY_PRESENCE_MISMATCH";

export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export type AuditStatus = "CLEAN" | "CLASH_FOUND" | "UNSUPPORTED_OR_BUDGET";

export interface ParsedEntry {
  key: string;
  /** null means key exists with explicit None/inherited-absent semantics (e.g. bare KEY in python-dotenv or docker_cli) */
  value: string | null;
  lineNumber: number;
  rawLine: string;
  quoteStyle: "none" | "single" | "double" | "backtick";
  hadDollarExpansion: boolean;
  hadDuplicate: boolean;
}

export interface DialectParseResult {
  dialect: DialectId;
  /** Ordered map of final winning value per key */
  entries: Record<string, ParsedEntry>;
  /** All parsed key occurrences in file order (for duplicate-key tracking) */
  occurrences: Array<{ key: string; lineNumber: number }>;
  /** Fail-closed unsupported or syntax errors in this dialect */
  unsupportedReasons: string[];
  /** Non-fatal syntax skip warnings (e.g. invalid line skipped by dialect) */
  warnings: string[];
}

export interface RedactedDialectValue {
  dialect: DialectId;
  present: boolean;
  /** True when key exists with explicit null/None (bare key without '=') */
  isNull: boolean;
  /** Length in UTF-16 code units (or null if absent/isNull) */
  length: number | null;
  /** Per-run CSPRNG salted HMAC-SHA-256 prefix (12 hex chars) so equal values match without leaking low-entropy secrets! */
  saltedDigest: string | null;
  /** Populated ONLY when reveal=true (explicit local opt-in; NEVER populated in default SARIF/CLI/receipts!) */
  revealedValue?: string | null;
  lineNumber?: number;
}

export interface ClashFinding {
  id: string;
  kind: ClashKind;
  severity: Severity;
  /** Canonical logical key (BOM and `export ` stripped for grouping) */
  logicalKey: string;
  /** Exact keys observed across dialects (e.g. ["\uFEFFDATABASE_URL", "DATABASE_URL"] or ["export NODE_ENV", "NODE_ENV"]) */
  observedKeys: string[];
  lineNumber: number;
  title: string;
  explanation: string;
  remediation: string;
  /** True if NO universal `.env` representation exists across the selected dialects (e.g. `$` across Docker CLI & Compose) */
  impossibleUniversalDotenv: boolean;
  perDialect: Record<DialectId, RedactedDialectValue>;
}

export interface SafeRewriteResult {
  /** True if every line has a canonical representation where ALL selected dialects agree byte-for-byte */
  fullyUniversal: boolean;
  /** Safe rewritten `.env` text (redacted placeholders unless reveal=true) */
  rewrittenText: string;
  /** Keys that mathematically CANNOT agree across selected dialects (e.g. `$` in Docker CLI vs Compose) */
  impossibleKeys: Array<{ key: string; reason: string }>;
  changesApplied: string[];
}

export interface EnvClashReport {
  schemaVersion: "envclash.report.v1";
  toolVersion: string;
  status: AuditStatus;
  redacted: boolean;
  hasUtf8Bom: boolean;
  hasLoneCr: boolean;
  dialectsAnalyzed: DialectId[];
  totalLines: number;
  totalKeys: number;
  clashesCount: number;
  findings: ClashFinding[];
  safeRewrite: SafeRewriteResult | null;
  unsupportedReasons: string[];
  advisories: string[];
  elapsedMs: number;
}

export interface EnvClashOptions {
  dialects?: readonly DialectId[];
  /** Explicit external OS environment lookup map (default empty `{}` matching `env -i`) */
  externalEnv?: Readonly<Record<string, string>>;
  /** When false (DEFAULT), values are redacted to per-run CSPRNG HMAC-SHA-256 prefix + length! */
  reveal?: boolean;
  /** Optional filename for SARIF/diagnostics */
  sourceFile?: string;
}

export interface EnvClashPreset {
  id: string;
  name: string;
  shortTag: string;
  description: string;
  /** Raw UTF-8 text (may begin with \uFEFF BOM!) */
  content: string;
}
