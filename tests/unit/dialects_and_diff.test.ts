import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import {
  ENVCLASH_PRESETS,
  auditEnvClash,
  buildOtlpTrace,
  buildSarifReport,
  extractComposeEnvFiles,
  signEnvClashReceipt,
  verifyEnvClashReceipt,
} from "@envclash/core";

describe("EnvClash Core Engine — 7-Dialect .env Differential, Salted HMAC Redaction & Fail-Closed AST", () => {
  test("1. 6-line Polyglot Bomb catches BOM, literal quotes, #, export, bcrypt $, and space after '='", async () => {
    const rep = await auditEnvClash(ENVCLASH_PRESETS[0]!.content, { reveal: true });
    expect(rep.status).toBe("CLASH_FOUND");
    expect(rep.hasUtf8Bom).toBe(true);
    expect(rep.clashesCount).toBeGreaterThanOrEqual(6);
    const kinds = new Set(rep.findings.map((f) => f.kind));
    expect(kinds.has("BOM_KEY_CORRUPTION")).toBe(true);
    expect(kinds.has("QUOTE_PRESERVED")).toBe(true);
    expect(kinds.has("HASH_TRUNCATION")).toBe(true);
    expect(kinds.has("EXPORT_LITERAL_KEY")).toBe(true);
    expect(kinds.has("DOLLAR_EXPANSION")).toBe(true);
    expect(kinds.has("WS_AROUND_EQUALS")).toBe(true);
    expect(rep.safeRewrite?.fullyUniversal).toBe(false);
    expect(rep.safeRewrite?.impossibleKeys.some((k) => k.key === "ADMIN_HASH")).toBe(true);
  });

  test("2. Per-run CSPRNG Salted HMAC-SHA-256 redacts values & changes salt across runs (defeats offline dictionary!)", async () => {
    const content = 'FLAG="true"\nPORT="5432"\n';
    const r1 = await auditEnvClash(content);
    const r2 = await auditEnvClash(content);
    expect(r1.redacted).toBe(true);
    expect(r2.redacted).toBe(true);

    const f1 = r1.findings.find((f) => f.logicalKey === "FLAG")!;
    const f2 = r2.findings.find((f) => f.logicalKey === "FLAG")!;
    // Within a single run, equal parsed values share the exact same salted digest!
    expect(f1.perDialect.docker_compose.saltedDigest).toBe(f1.perDialect.node_native.saltedDigest);
    expect(f1.perDialect.docker_cli.saltedDigest).not.toBe(f1.perDialect.node_native.saltedDigest);
    // Across two independent runs, fresh 256-bit CSPRNG salt produces DIFFERENT digests!
    expect(f1.perDialect.node_native.saltedDigest).not.toBe(f2.perDialect.node_native.saltedDigest);
    // Raw value MUST NOT appear anywhere in default redacted report!
    expect(JSON.stringify(r1)).not.toContain("5432");
  });

  test("3. Fail-closed exit 3 (UNSUPPORTED_OR_BUDGET) on invalid UTF-8, NUL bytes, unclosed quote & dynamic Bash AST", async () => {
    // Invalid UTF-8
    const badUtf8 = await auditEnvClash(new Uint8Array([0x41, 0x3d, 0xff, 0xfe]));
    expect(badUtf8.status).toBe("UNSUPPORTED_OR_BUDGET");

    // NUL byte
    const nulBytes = await auditEnvClash(new Uint8Array([0x41, 0x3d, 0x31, 0x00, 0x32]));
    expect(nulBytes.status).toBe("UNSUPPORTED_OR_BUDGET");

    // Unclosed quote
    const unclosed = await auditEnvClash('API_TOKEN="unterminated\n');
    expect(unclosed.status).toBe("UNSUPPORTED_OR_BUDGET");

    // Dynamic Bash constructs refused fail-closed!
    const badBashInputs = [
      "A=$(whoami)\n",
      "A=`id`\n",
      "A=$'\\x41'\n",
      'A=$"hello"\n',
      "A=$((1+2))\n",
      "A=${B:=1}\n",
      "A=~/secret\n",
      "A+=extra\n",
      "A=(one two)\n",
      "A=foo; rm -rf /\n",
      "A=foo > /tmp/out\n",
    ];
    for (const s of badBashInputs) {
      const r = await auditEnvClash(s);
      expect(r.status, `Expected fail-closed UNSUPPORTED_OR_BUDGET for: ${s.trim()}`).toBe("UNSUPPORTED_OR_BUDGET");
    }
  });

  test("4. compose.yaml env_file discovery, SARIF 2.1.0, OTLP, strict Ed25519 receipt, CLI preflight & MCP stdio", async () => {
    const compose = `
services:
  api:
    image: app
    env_file:
      - .env
      - path: config/prod.env
        required: false
  worker:
    env_file: .env.worker
`;
    const discovered = extractComposeEnvFiles(compose);
    expect(discovered).toEqual([".env", "config/prod.env", ".env.worker"]);

    const rep = await auditEnvClash(ENVCLASH_PRESETS[0]!.content);
    const sarif = buildSarifReport(rep, ".env") as { version: string; runs: Array<{ results: unknown[] }> };
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0]!.results.length).toBeGreaterThanOrEqual(6);
    // Secret values MUST NEVER appear in SARIF!
    expect(JSON.stringify(sarif)).not.toContain("sk_test_synthetic_000000");

    const otlp = (await buildOtlpTrace(rep)) as { resourceSpans: unknown[] };
    expect(otlp.resourceSpans.length).toBe(1);

    const receipt = await signEnvClashReceipt(rep);
    expect((await verifyEnvClashReceipt(receipt, receipt.keyFingerprint, rep)).valid).toBe(true);
    const tampered = { ...receipt, payload: { ...receipt.payload, clashesCount: 0 } };
    expect((await verifyEnvClashReceipt(tampered, receipt.keyFingerprint, rep)).valid).toBe(false);

    // CLI preflight on temp repo with compose.yaml + symlink refusal
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ec-cli-"));
    try {
      fs.writeFileSync(path.join(tmpDir, "compose.yaml"), "services:\n  api:\n    env_file: .env.app\n");
      fs.writeFileSync(path.join(tmpDir, ".env.app"), 'API_TOKEN="quoted_val"\n');
      const p1 = spawnSync("bun", ["run", "packages/cli/src/index.ts", "preflight", tmpDir, "--json"], {
        cwd: path.resolve(import.meta.dir, "../.."),
        encoding: "utf8",
      });
      expect(p1.status).toBe(1);
      expect(p1.stdout).toContain("QUOTE_PRESERVED");
      expect(p1.stdout).not.toContain("quoted_val");

      // Symlink refusal -> exit 3
      fs.symlinkSync(path.join(tmpDir, ".env.app"), path.join(tmpDir, ".env.link"));
      const p2 = spawnSync("bun", ["run", "packages/cli/src/index.ts", "check", path.join(tmpDir, ".env.link")], {
        cwd: path.resolve(import.meta.dir, "../.."),
        encoding: "utf8",
      });
      expect(p2.status).toBe(3);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }

    // MCP stdio initialize + tools/call (always redacted!)
    const frame = (s: string) => `Content-Length: ${Buffer.byteLength(s, "utf8")}\r\n\r\n${s}`;
    const r1 = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
    const r2 = JSON.stringify({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "envclash_audit_dotenv", arguments: { content: 'API_TOKEN="my_secret_token"\n' } },
    });
    const mcp = spawnSync("bun", ["run", "packages/cli/src/index.ts", "mcp"], {
      cwd: path.resolve(import.meta.dir, "../.."),
      input: frame(r1) + frame(r2),
      encoding: "utf8",
    });
    expect(mcp.status).toBe(0);
    expect(mcp.stdout).toContain("QUOTE_PRESERVED");
    expect(mcp.stdout).not.toContain("my_secret_token");
  });
});
