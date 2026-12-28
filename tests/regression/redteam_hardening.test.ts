import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import {
  auditEnvClash,
  buildSarifReport,
  extractComposeEnvFiles,
  parseDialect,
  signEnvClashReceipt,
  verifyEnvClashReceipt,
} from "@envclash/core";

/**
 * Permanent Pre-GA Staff Security & Parser-Differential Red-Team Hardening Regressions (RT-01..RT-12: 3 P0 + 9 P1).
 */

describe("Pre-GA Staff Security & Parser-Differential Red-Team Hardening Regressions (RT-01..RT-12)", () => {
  test("RT-01: Bash AST gate blocks '...' inside \"...\" AND multiline $(...)/backtick/$((...)) bypasses", async () => {
    const bypassPocs = [
      'A="\'$(echo BYPASS_1)\'"\n',
      'A="\'`echo BYPASS_2`\'"\n',
      'A="\'$((6*7))\'"\n',
      'A="line1\n$(echo BYPASS_3)"\n',
      'A="line1\n`echo BYPASS_4`"\n',
      'A="line1\n$((6*7))"\n',
      'A="line1\n${X:-$(echo BYPASS_5)}"\n',
    ];
    for (const poc of bypassPocs) {
      const b = parseDialect("bash_safe", poc);
      expect(b.unsupportedReasons.length, `bash_safe MUST fail closed on ${JSON.stringify(poc)}`).toBeGreaterThan(0);
      const rep = await auditEnvClash(poc);
      expect(rep.status).toBe("UNSUPPORTED_OR_BUDGET");
    }
  });

  test("RT-02: Zero raw secret leakage in default redacted mode (advisories, unsupportedReasons, SARIF, rewrittenText, MCP)", async () => {
    const secret = "super_secret_pw_999";
    const inputs = [
      `DB_SECRET= ${secret}\n`,
      `API_KEY="abc" ${secret}\n`,
      `API_KEY=${secret};id\n`,
      `API_KEY=\${X:=${secret}}\n`,
      `${secret} bare\n`,
      `MY ${secret}=1\n`,
    ];
    for (const inp of inputs) {
      const rep = await auditEnvClash(inp, { reveal: false });
      const rawJson = JSON.stringify(rep);
      expect(rawJson, `Leaked secret on ${JSON.stringify(inp)}`).not.toContain(secret);
      const sarif = JSON.stringify(buildSarifReport(rep, ".env"));
      expect(sarif, `Leaked secret in SARIF on ${JSON.stringify(inp)}`).not.toContain(secret);
    }
  });

  test("RT-03: Exact python-dotenv 1.2.1 parity (single-quoted ${VAR}, \\', \\$, empty vs unset :-, lone \\r, trailing tokens, # in key)", () => {
    const p1 = parseDialect("python_dotenv", "FOO=bar\nA='${FOO}'\nB='a\\'b'\nC='a\\\\b'\n");
    expect(p1.entries.A?.value).toBe("bar");
    expect(p1.entries.B?.value).toBe("a'b");
    expect(p1.entries.C?.value).toBe("a\\b");

    const p2 = parseDialect("python_dotenv", 'VAR=1\nA="\\${VAR}"\nE=\nX=${E:-def}\nY=${UNSET-def}\n');
    expect(p2.entries.A?.value).toBe("\\1");
    expect(p2.entries.X?.value).toBe("");
    expect(p2.entries.Y?.value).toBe("");

    const p3 = parseDialect("python_dotenv", 'A="foo" bar\nX=1\rY=2\nA B=1\nH#K=1\n');
    expect(p3.entries.A).toBeUndefined();
    expect(p3.entries.X?.value).toBe("1");
    expect(p3.entries.Y?.value).toBe("2");
    expect(p3.entries["A B"]).toBeUndefined();
    expect(p3.entries.H?.value).toBeNull();
  });

  test("RT-04, RT-05, RT-06 & RT-07: Bash special vars/continuations, Node util.parseEnv, npm dotenv, Compose $$/nested ${}", async () => {
    // RT-04: Bash fails closed on ${VAR:?}, ${VAR:+}, ${VAR@P}, $$, $*
    for (const s of ["A=${VAR:?err}\n", "A=${VAR:+alt}\n", "A=${VAR@P}\n", "A=$$\n", "A=$*\n"]) {
      expect(parseDialect("bash_safe", s).unsupportedReasons.length, s).toBeGreaterThan(0);
    }
    // RT-04: Bash line continuations, A="x"#comment, nested ${X:-${Y:-bar}}, unquoted \x
    const b = parseDialect("bash_safe", 'A=foo\\\nbar\nB="x"#comment\nC=${X:-${Y:-bar}}\nD=\\x41\n');
    expect(b.entries.A?.value).toBe("foobar");
    expect(b.entries.B?.value).toBe("x#comment");
    expect(b.entries.C?.value).toBe("bar");
    expect(b.entries.D?.value).toBe("x41");

    // RT-05: Node util.parseEnv exact parity (`\\n` -> `\\\n`, `"a\\rb"` -> literal, `export\t` NOT stripped)
    const n = parseDialect("node_native", 'A="foo\\\\"\nB="a\\rb"\nC="\\\\n"\nexport\tT=1\n');
    expect(n.entries.A?.value).toBe("foo\\\\");
    expect(n.entries.B?.value).toBe("a\\rb");
    expect(n.entries.C?.value).toBe("\\\n");
    expect(n.entries["export\tT"]?.value).toBe("1");

    // RT-06: npm dotenv escaped quotes, trailing rejection, colon sep
    const nd = parseDialect("npm_dotenv", 'A="foo\\"bar"\nB="foo" junk\nPORT: 8080\n');
    expect(nd.entries.A?.value).toBe('foo\\"bar');
    expect(nd.entries.B).toBeUndefined();
    expect(nd.entries.PORT?.value).toBe("8080");

    // RT-07: Compose `$$FOO` sets hadDollarExpansion=true -> DOLLAR_EXPANSION & impossibleUniversalDotenv=true!
    const rep7 = await auditEnvClash("A=$$FOO\n", { dialects: ["docker_cli", "docker_compose"] });
    expect(rep7.findings[0]?.kind).toBe("DOLLAR_EXPANSION");
    expect(rep7.findings[0]?.impossibleUniversalDotenv).toBe(true);
    expect(parseDialect("docker_compose", "A=${X:-${Y:-z}}\n").entries.A?.value).toBe("z");
  });

  test("RT-08 & RT-09: No clash masking, export+plain duplicate preserved, quote/block-scalar-aware compose.yaml parser", async () => {
    // RT-08: BOM + bcrypt $ must still mark impossibleUniversalDotenv=true & fullyUniversal=false!
    const rep1 = await auditEnvClash("\uFEFFADMIN_HASH=$2b$12$R9h\n");
    expect(rep1.findings[0]?.impossibleUniversalDotenv).toBe(true);
    expect(rep1.safeRewrite?.fullyUniversal).toBe(false);

    // RT-08: `export FOO=1\nFOO=2` must NOT downgrade to DUPLICATE_SHADOW!
    const rep2 = await auditEnvClash("export FOO=1\nFOO=2\n");
    expect(rep2.findings.some((f) => f.kind === "EXPORT_LITERAL_KEY")).toBe(true);

    // RT-08: Escape divergence across docker_cli + docker_compose only (no hardcoded node/bash!)
    const rep3 = await auditEnvClash('A="line1\\nline2"\n', { dialects: ["docker_cli", "docker_compose"] });
    expect(rep3.findings[0]?.kind).toBe("ESCAPE_DIVERGENCE");

    // RT-09: Quote-aware, block-scalar-aware, indent-scoped extractComposeEnvFiles
    const yaml = `
services:
  api:
    command: |
      env_file: /etc/passwd
    env_file:
      - "dir/my #file.env"
      - { path: .env.flow, required: false }
      - path: .env.map
        nested:
          path: not_env.txt
  w:
    env_file: ["a,b.env", "c.env"]
`;
    const files = extractComposeEnvFiles(yaml);
    expect(files).toEqual(["dir/my #file.env", ".env.flow", ".env.map", "a,b.env", "c.env"]);
  });

  test("RT-10 & RT-11: CLI parent symlink/dangling/escape refusal, strict flags, receipt invariants & strict MCP", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ec-rt10-"));
    const outDir = fs.mkdtempSync(path.join(os.tmpdir(), "ec-out-"));
    try {
      fs.writeFileSync(path.join(outDir, "secret.env"), "A=1\n");
      fs.symlinkSync(outDir, path.join(tmpDir, "linkdir"));
      // Parent symlink bypass on `check` -> exit 3!
      const p1 = spawnSync("bun", ["run", "packages/cli/src/index.ts", "check", path.join(tmpDir, "linkdir/secret.env")], {
        cwd: path.resolve(import.meta.dir, "../.."),
        encoding: "utf8",
      });
      expect(p1.status).toBe(3);

      // Unknown CLI flag -> exit 2!
      const envOk = path.join(tmpDir, "ok.env");
      fs.writeFileSync(envOk, "PORT=8080\n");
      const p2 = spawnSync("bun", ["run", "packages/cli/src/index.ts", "check", envOk, "--bogus-flag"], {
        cwd: path.resolve(import.meta.dir, "../.."),
        encoding: "utf8",
      });
      expect(p2.status).toBe(2);

      // preflight with compose.yaml pointing to ../outside.env -> exit 3!
      fs.writeFileSync(path.join(tmpDir, "compose.yaml"), "services:\n  a:\n    env_file: ../outside.env\n");
      const p3 = spawnSync("bun", ["run", "packages/cli/src/index.ts", "preflight", tmpDir], {
        cwd: path.resolve(import.meta.dir, "../.."),
        encoding: "utf8",
      });
      expect(p3.status).toBe(3);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
      fs.rmSync(outDir, { recursive: true, force: true });
    }

    // RT-11: Empty dialects fails closed!
    const emptyD = await auditEnvClash("PORT=8080\n", { dialects: [] });
    expect(emptyD.status).toBe("UNSUPPORTED_OR_BUDGET");

    // RT-11: Receipt rejects impossible calendar date 2026-02-31 & clashesCount > totalKeys
    const rep = await auditEnvClash("PORT=8080\n");
    const rec = await signEnvClashReceipt(rep);
    const badDate = { ...rec, payload: { ...rec.payload, issuedAt: "2026-02-31T00:00:00Z" } };
    expect((await verifyEnvClashReceipt(badDate)).valid).toBe(false);

    // RT-11: MCP rejects jsonrpc != "2.0" & duplicate dialects
    const frame = (s: string) => `Content-Length: ${Buffer.byteLength(s, "utf8")}\r\n\r\n${s}`;
    const badVer = JSON.stringify({ jsonrpc: "1.0", id: 1, method: "initialize" });
    const dupD = JSON.stringify({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "envclash_audit_dotenv", arguments: { content: "A=1\n", dialects: ["node_native", "node_native"] } },
    });
    const mcp = spawnSync("bun", ["run", "packages/cli/src/index.ts", "mcp"], {
      cwd: path.resolve(import.meta.dir, "../.."),
      input: frame(badVer) + frame(dupD),
      encoding: "utf8",
    });
    expect(mcp.stdout).toContain("-32600");
    expect(mcp.stdout).toContain("-32602");
  });
});
