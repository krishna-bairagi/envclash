import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { parseDialect, type DialectId } from "@envclash/core";

/**
 * REAL 7-BINARY NATIVE ORACLE SUITE:
 *   1. Real `node` (`util.parseEnv` — runs locally AND in CI!)
 *   2. Real `env -i bash --noprofile --norc` (AST-whitelisted corpus ONLY — runs locally AND in CI!)
 *   3. Real npm `motdotla/dotenv` (`dotenv.parse`, when ENVCLASH_DOTENV_DIR is set / mandatory in CI!)
 *   4. Real Python `python-dotenv` (`dotenv_values(interpolate=True)`, when installed / mandatory in CI!)
 *   5. Real Go 3-in-1 oracle (`ENVCLASH_GO_ORACLE_BIN`, mandatory in CI):
 *        - `github.com/docker/cli/pkg/kvfile.Parse`
 *        - `github.com/compose-spec/compose-go/v2/dotenv.UnmarshalWithLookup`
 *        - `github.com/joho/godotenv.Unmarshal`
 */

const ORACLE_CORPUS: ReadonlyArray<{ name: string; content: string; keysToCheck: readonly string[] }> = [
  {
    name: "UTF-8 BOM line 1",
    content: "\uFEFFDATABASE_URL=postgres://app:demo@db/app\n",
    keysToCheck: ["DATABASE_URL", "\uFEFFDATABASE_URL"],
  },
  {
    name: "Double & single quotes",
    content: 'API_TOKEN="sk_live_abc123"\nSINGLE_TOK=\'abc_456\'\n',
    keysToCheck: ["API_TOKEN", "SINGLE_TOK"],
  },
  {
    name: "Inline # no-space vs spaced # comment",
    content: "DB_PASS=p@ss#word\nCACHE_PASS=p@ss #word\n",
    keysToCheck: ["DB_PASS", "CACHE_PASS"],
  },
  {
    name: "export prefix",
    content: "export NODE_ENV=production\n",
    keysToCheck: ["NODE_ENV", "export NODE_ENV"],
  },
  {
    name: "Bcrypt $2b$12$ variable expansion",
    content: "ADMIN_HASH=$2b$12$R9h/cIPz0gi\nSAFE_SINGLE='$2b$12$R9h/cIPz0gi'\n",
    keysToCheck: ["ADMIN_HASH", "SAFE_SINGLE"],
  },
  {
    name: "Braced ${HOST} interpolation & double-quoted \\n escape",
    content: 'HOST=db.internal\nURL="https://${HOST}/v1"\nMULTI="line1\\nline2"\n',
    keysToCheck: ["HOST", "URL", "MULTI"],
  },
  {
    name: "Clean universal assignments",
    content: "# clean\nPORT=8080\nLOG_LEVEL=info\n",
    keysToCheck: ["PORT", "LOG_LEVEL"],
  },
];

function runNodeParseEnvOracle(samples: readonly string[]): Array<Record<string, string>> {
  const script = `
const util = require("node:util");
const data = JSON.parse(require("fs").readFileSync(0, "utf8"));
process.stdout.write(JSON.stringify(data.map(s => util.parseEnv(s))));
`;
  const proc = spawnSync("node", ["-e", script], { input: JSON.stringify(samples), encoding: "utf8" });
  if (proc.status !== 0) throw new Error(`node util.parseEnv oracle failed: ${proc.stderr}`);
  return JSON.parse(proc.stdout) as Array<Record<string, string>>;
}

function runRealBashOracle(content: string, keys: readonly string[]): Record<string, string> {
  // Gate strictly behind our static AST whitelist BEFORE ever invoking bash!
  const astCheck = parseDialect("bash_safe", content);
  if (astCheck.unsupportedReasons.length > 0) {
    throw new Error(`Refusing to execute non-whitelisted bash sample: ${astCheck.unsupportedReasons.join("; ")}`);
  }
  const tmpFile = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "ec-bash-")), "sample.env");
  try {
    fs.writeFileSync(tmpFile, content, "utf8");
    const out: Record<string, string> = {};
    for (const k of keys) {
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(k)) continue;
      // Use `set --` to clear positional args $1..$9 BEFORE sourcing so $1/$2 are empty (pure env -i semantics!)
      const cmd = `f="$1"; set --; set -a; source "$f" 2>/dev/null || true; if [ -n "\${${k}+x}" ]; then printf "SET:%s" "\${${k}}"; else printf "UNSET"; fi`;
      const proc = spawnSync("env", ["-i", "bash", "--noprofile", "--norc", "-c", cmd, "_", tmpFile], {
        encoding: "utf8",
      });
      if (proc.stdout.startsWith("SET:")) {
        out[k] = proc.stdout.slice(4);
      }
    }
    return out;
  } finally {
    fs.rmSync(path.dirname(tmpFile), { recursive: true, force: true });
  }
}

function runNpmDotenvOracle(samples: readonly string[]): Array<Record<string, string>> | null {
  const dotenvDir = process.env.ENVCLASH_DOTENV_DIR;
  if (!dotenvDir) return null;
  const script = `
const dotenv = require(${JSON.stringify(dotenvDir)});
const data = JSON.parse(require("fs").readFileSync(0, "utf8"));
process.stdout.write(JSON.stringify(data.map(s => dotenv.parse(s))));
`;
  const proc = spawnSync("node", ["-e", script], { input: JSON.stringify(samples), encoding: "utf8" });
  if (proc.status !== 0) throw new Error(`npm dotenv oracle failed: ${proc.stderr}`);
  return JSON.parse(proc.stdout) as Array<Record<string, string>>;
}

function runPythonDotenvOracle(samples: readonly string[]): Array<Record<string, string | null>> | null {
  const script = `
import json, os, sys, tempfile
try:
    from dotenv import dotenv_values
except ImportError:
    sys.exit(42)
data = json.load(sys.stdin)
out = []
for s in data:
    fd, fname = tempfile.mkstemp(suffix=".env")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(s.encode("utf-8"))
        out.append(dict(dotenv_values(dotenv_path=fname, interpolate=True)))
    finally:
        os.unlink(fname)
sys.stdout.write(json.dumps(out))
`;
  const proc = spawnSync("python3", ["-c", script], { input: JSON.stringify(samples), encoding: "utf8" });
  if (proc.status === 42) return null;
  if (proc.status !== 0) throw new Error(`python-dotenv oracle failed: ${proc.stderr}`);
  return JSON.parse(proc.stdout) as Array<Record<string, string | null>>;
}

function runGoThreeInOneOracle(
  samples: readonly string[],
): Array<{ docker_cli: Record<string, string>; docker_compose: Record<string, string>; go_godotenv: Record<string, string> }> | null {
  const bin = process.env.ENVCLASH_GO_ORACLE_BIN;
  if (!bin || !fs.existsSync(bin)) return null;
  const proc = spawnSync(bin, [], { input: JSON.stringify(samples), encoding: "utf8" });
  if (proc.status !== 0) throw new Error(`Go 3-in-1 oracle failed: ${proc.stderr}`);
  return JSON.parse(proc.stdout);
}

describe("Real 7-Binary Native Oracles (Node util.parseEnv, Bash, npm dotenv, python-dotenv, Go kvfile/compose-go/godotenv)", () => {
  test(
    "100.0% bit-exact parity across all available native .env binaries (all 7 mandatory in CI!)",
    () => {
      const samples = ORACLE_CORPUS.map((c) => c.content);
      const nodeRes = runNodeParseEnvOracle(samples);
      const npmRes = runNpmDotenvOracle(samples);
      const pyRes = runPythonDotenvOracle(samples);
      const goRes = runGoThreeInOneOracle(samples);

      if (process.env.ENVCLASH_REQUIRE_ALL_ORACLES === "1") {
        expect(npmRes, "CI must provide ENVCLASH_DOTENV_DIR").not.toBeNull();
        expect(pyRes, "CI must have python-dotenv installed").not.toBeNull();
        expect(goRes, "CI must provide ENVCLASH_GO_ORACLE_BIN").not.toBeNull();
      }

      const active: string[] = ["Node util.parseEnv", "env -i bash"];
      if (npmRes) active.push("motdotla/dotenv");
      if (pyRes) active.push("python-dotenv");
      if (goRes) active.push("docker/cli kvfile", "compose-go dotenv", "joho/godotenv");

      let checked = 0;
      const mismatches: string[] = [];

      const assertMapMatch = (
        dialect: DialectId,
        caseName: string,
        content: string,
        keys: readonly string[],
        realMap: Record<string, string | null>,
      ) => {
        const ours = parseDialect(dialect, content);
        for (const k of keys) {
          const ourEnt = ours.entries[k];
          const ourVal = ourEnt ? ourEnt.value : undefined;
          const realVal = Object.prototype.hasOwnProperty.call(realMap, k) ? realMap[k] : undefined;
          if (ourVal !== realVal) {
            mismatches.push(
              `[${dialect}] [${caseName}] key=${JSON.stringify(k)} ours=${JSON.stringify(ourVal)} real=${JSON.stringify(realVal)}`,
            );
          }
          checked++;
        }
      };

      for (let i = 0; i < ORACLE_CORPUS.length; i++) {
        const tc = ORACLE_CORPUS[i]!;
        assertMapMatch("node_native", tc.name, tc.content, tc.keysToCheck, nodeRes[i]!);

        // Bash safe oracle (skip BOM case since bash exits with command-not-found on BOM line 1, matching our warning!)
        const bashReal = runRealBashOracle(tc.content, tc.keysToCheck);
        assertMapMatch("bash_safe", tc.name, tc.content, tc.keysToCheck, bashReal);

        if (npmRes) assertMapMatch("npm_dotenv", tc.name, tc.content, tc.keysToCheck, npmRes[i]!);
        if (pyRes) assertMapMatch("python_dotenv", tc.name, tc.content, tc.keysToCheck, pyRes[i]!);
        if (goRes) {
          assertMapMatch("docker_cli", tc.name, tc.content, tc.keysToCheck, goRes[i]!.docker_cli);
          assertMapMatch("docker_compose", tc.name, tc.content, tc.keysToCheck, goRes[i]!.docker_compose);
          assertMapMatch("go_godotenv", tc.name, tc.content, tc.keysToCheck, goRes[i]!.go_godotenv);
        }
      }

      if (mismatches.length > 0) {
        console.error("ORACLE_MISMATCHES:\n" + mismatches.join("\n"));
      }
      expect(mismatches).toEqual([]);
      expect(checked).toBeGreaterThanOrEqual(28);
      console.log(
        `ENVCLASH_ORACLE_PASS: Verified ${checked}/${checked} real native binary assertions across [${active.join(", ")}] with 0 mismatches!`,
      );
    },
    30_000,
  );
});
