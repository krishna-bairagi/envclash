# EnvClash — `.env` Bugs: Docker Keeps Quotes, Compose Eats Bcrypt `$`

> **Live Zero-Upload Offline Playground (`CSP connect-src 'none'` — Synthetic Demo Loaded):** [https://envclash-playground-krishna-bairagis-projects-3d510404.vercel.app](https://envclash-playground-krishna-bairagis-projects-3d510404.vercel.app)

`.env` has no RFC, yet every polyglot repo shares one file across **Docker CLI (`--env-file`)**, **Docker Compose**, **Node.js (`--env-file` / `util.parseEnv`)**, **npm `dotenv`**, **Python `python-dotenv`**, **Go `godotenv`**, and **Bash (`set -a; source`)**.

**One 6-line `.env` silently mutates in 6 different ways:**

1. **UTF-8 BOM (`EF BB BF`) on Line 1:** Docker CLI & Compose strip it; **Node `util.parseEnv`**, **`python-dotenv`**, and **Go `godotenv`** keep `\uFEFFDATABASE_URL`; **npm `dotenv`** silently drops line 1; **Bash** errors with `command not found`.
2. **Literal Quotes (`API_TOKEN="sk_live_..."`):** **Docker CLI (`docker run --env-file`)** passes the surrounding `"` characters verbatim into your container (triggering 401 auth failures), while all 6 other parsers strip them.
3. **`export` Prefix (`export NODE_ENV=production`):** **Docker CLI** injects an environment variable literally named `"export NODE_ENV"`, while all 6 other parsers set `"NODE_ENV"`.
4. **Bcrypt Hashes & `$` (`ADMIN_HASH=$2b$12$R9h...`):** **Docker Compose**, **Go `godotenv`**, and **Bash** silently eat `$2`/`$1`/`$R9h` into empty strings — corrupting bcrypt hashes and secrets with `$`!
5. **Inline `#` Passwords (`p@ss#word` vs `p@ss #word`):** **Node**, **npm `dotenv`**, and **Go `godotenv`** truncate `p@ss#word` → `p@ss`; **Compose**, **`python-dotenv`**, and **Bash** keep `p@ss#word` intact while truncating `p@ss #word`; **Docker CLI** keeps both verbatim.
6. **Space After `=` (`BASE= "https://..."`) & `\n` Escapes:** Space after `=` stays literal in Docker CLI and executes `"https://..."` as a command in Bash; double-quoted `\n` expands in Node/Compose/Python/Go but stays literal in Bash & Docker CLI.

---

## 1-Command Install (SHA-256 Verified) — Audit Real `.env` Locally

*Never paste production secrets into any website — run EnvClash locally or in CD preflight (values are redacted by default via per-run CSPRNG salted HMAC-SHA-256!):*

```sh
curl -fsSL https://raw.githubusercontent.com/krishna-bairagi/envclash/main/install.sh | sh

# Check a single hydrated .env file (redacted by default!)
envclash check .env

# CD Preflight: auto-discovers .env* AND compose.yaml env_file: targets
envclash preflight .

# Restrict to your exact runtime stack
envclash check .env --dialects docker_cli,docker_compose,node_native

# Built-in synthetic demo
envclash demo
```

---

## 7/7 Real Native Binary CI Oracles (Zero Spec-Only Filler)

Every single modeled parser in EnvClash v1.0 is cross-checked in GitHub Actions CI against the **actual pinned upstream binary/package**:

| Dialect ID | Runtime | Real Native Binary CI Oracle |
| :--- | :--- | :--- |
| `docker_cli` | `docker run --env-file` | Go `github.com/docker/cli/pkg/kvfile.Parse` |
| `docker_compose` | Docker Compose `.env` | Go `github.com/compose-spec/compose-go/v2/dotenv` |
| `node_native` | `node --env-file` / `util.parseEnv` | Real `node` (`node_dotenv.cc`) |
| `npm_dotenv` | `motdotla/dotenv` | Real `node` calling `dotenv.parse()` |
| `python_dotenv` | `python-dotenv` | Real `python3` calling `dotenv_values(interpolate=True)` |
| `go_godotenv` | `joho/godotenv` | Go `github.com/joho/godotenv.Unmarshal` |
| `bash_safe` | `set -a; source .env` | AST-whitelisted `env -i bash --noprofile --norc` *(CI only — CLI/browser NEVER executes bash!)* |

---

## Security, Redaction & Fail-Closed Scope Honesty

- **Per-Run CSPRNG Salted HMAC-SHA-256 Redaction:** Default CLI, JSON, SARIF, MCP, and browser outputs replace every value with a fresh-salt `hmac:<12-hex> (len=<N>)` digest (defeating offline dictionary reversal of low-entropy values like `true` or `5432`). Raw secret payloads never appear in warnings, advisories, SARIF, or MCP transcripts.
- **Fail-Closed Exit Code `3`:** Refuses symlinks (including intermediate parent-dir symlinks), `> 1 MiB` files, `> 2,000` keys, NUL bytes, invalid UTF-8 (`UNMODELED_ENCODING`), unclosed quotes, expansion-budget overflow, and ANY dynamic Bash construct (`$(...)`, backticks, `$'...'`, `$"..."`, `$((...))`, `${var:?}`/`${var:=}`/`${var:+}`/`${var@P}`, `$*`/`$$`, `~`, `+=`, arrays, redirections, `;`/`|`/`&&`).
- **Mathematical Honesty (`NO UNIVERSAL .env FORM`):** When a value containing `$` or `#` has no syntax that parses identically across `docker_cli` and `docker_compose`, EnvClash flags `impossibleUniversalDotenv: true` and recommends mounted secrets / JSON instead of emitting a broken rewrite.

---

## CI, SARIF 2.1.0, OTLP & Signed Receipts

```sh
envclash check .env --sarif > envclash.sarif
envclash check .env --otlp > trace.json
envclash check .env --receipt > envclash.receipt.json
envclash mcp
```

---

## Verification & Pre-GA Staff Security Red-Team Audit

- **14/14 tests (`35,185+` assertions, `0` failures)** in `< 0.5s`
- **7/7 Real Native Binary CI Oracles** (`docker/cli kvfile`, `compose-go`, `godotenv`, `node util.parseEnv`, `motdotla/dotenv`, `python-dotenv`, AST-whitelisted `env -i bash`) with **0 mismatches**
- **105/105 Universal Clean `.env` Corpus:** **0.0% False Positive Rate**
- **12/12 Adversarial Cross-Parser Traps:** **100% Recall**
- **5,000-case deterministic grammar-mutated property fuzzer** (`48 ms`, `0` crashes)
- **12/12 Pre-GA Staff Security & Parser-Differential Red-Team findings closed (`RT-01..RT-12`)** — including stateful multiline Bash AST gate defeating `'$(...)'` inside double quotes, zero raw secret leaks in redacted diagnostics/SARIF/MCP, exact `python-dotenv 1.2.1` & `node util.parseEnv` & `motdotla/dotenv` parity, independent `impossibleUniversalDotenv` classification, quote/block-scalar-aware `compose.yaml` parser, intermediate parent-dir symlink refusal, strict calendar receipt validation, and playground async race-guard.
- **Zero-dependency `@envclash/core`**, **`45.0 KB` zero-`Buffer` offline browser bundle**, and **SLSA Build Provenance** releases.

---

## License

MIT © 2026 Krishna Bairagi
