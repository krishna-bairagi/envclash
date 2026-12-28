/**
 * EnvClash Offline Browser Playground Controller
 * Zero innerHTML (strict DOM textContent/createElement), zero Buffer, zero network calls.
 */

import {
  DIALECT_SPECS,
  ENVCLASH_PRESETS,
  auditEnvClash,
  buildSarifReport,
  signEnvClashReceipt,
  verifyEnvClashReceipt,
  type EnvClashReport,
} from "@envclash/core";

const $ = <T extends HTMLElement>(id: string): T => {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing #${id}`);
  return el as T;
};

const presetsBar = $<HTMLDivElement>("presets-bar");
const summaryStrip = $<HTMLDivElement>("summary-strip");
const edDotenv = $<HTMLTextAreaElement>("ed-dotenv");
const chkBom = $<HTMLInputElement>("chk-bom");
const chkReveal = $<HTMLInputElement>("chk-reveal");
const findingsContainer = $<HTMLDivElement>("findings-container");
const elapsedPill = $<HTMLSpanElement>("elapsed-pill");
const rewriteCode = $<HTMLPreElement>("rewrite-code");
const exportCard = $<HTMLElement>("export-card");
const exportTitle = $<HTMLHeadingElement>("export-title");
const exportCode = $<HTMLPreElement>("export-code");

let lastReport: EnvClashReport | null = null;
let debounceTimer: ReturnType<typeof setTimeout> | null = null;
// RT-12: Monotonic sequence token preventing async HMAC race conditions!
let auditSeq = 0;

function clearNode(node: HTMLElement): void {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function makeEl<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (text !== undefined) el.textContent = text;
  return el;
}

function getEffectiveInput(): string {
  const raw = edDotenv.value.replace(/^\uFEFF/, "");
  return chkBom.checked ? `\uFEFF${raw}` : raw;
}

function renderSummary(report: EnvClashReport): void {
  clearNode(summaryStrip);
  const stats: Array<{ val: string; lbl: string; tone?: "danger" | "ok" }> = [
    {
      val: report.status,
      lbl: `${report.dialectsAnalyzed.length} Native Parsers Diffed`,
      tone: report.status === "CLEAN" ? "ok" : "danger",
    },
    {
      val: String(report.clashesCount),
      lbl: "Cross-Parser Clashes",
      tone: report.clashesCount > 0 ? "danger" : "ok",
    },
    {
      val: report.hasUtf8Bom ? "BOM PRESENT" : "NO BOM",
      lbl: "Leading EF BB BF Bytes",
      tone: report.hasUtf8Bom ? "danger" : "ok",
    },
    {
      val: report.redacted ? "SALTED HMAC" : "REVEALED",
      lbl: "Per-Run CSPRNG Redaction",
    },
  ];
  for (const s of stats) {
    const box = makeEl("div", `stat-box${s.tone ? ` ${s.tone}` : ""}`);
    box.appendChild(makeEl("div", "stat-val", s.val));
    box.appendChild(makeEl("div", "stat-lbl", s.lbl));
    summaryStrip.appendChild(box);
  }
}

function renderFindings(report: EnvClashReport): void {
  clearNode(findingsContainer);
  elapsedPill.textContent = `${report.elapsedMs.toFixed(2)} ms · ${report.totalKeys} keys`;

  if (report.status === "UNSUPPORTED_OR_BUDGET") {
    const row = makeEl("div", "finding-row CRITICAL");
    row.appendChild(makeEl("div", "finding-title", "Fail-Closed: Unsupported Construct or Encoding (CLI Exit 3)"));
    for (const r of report.unsupportedReasons) row.appendChild(makeEl("div", "finding-exp", r));
    findingsContainer.appendChild(row);
    rewriteCode.textContent = "# Fix unsupported shell syntax / encoding and re-run.";
    return;
  }

  if (report.findings.length === 0) {
    findingsContainer.appendChild(
      makeEl(
        "div",
        "clean-banner",
        "CLEAN — All 7 .env parsers (Docker CLI, Compose, Node, npm dotenv, python-dotenv, godotenv, Bash) agree byte-for-byte!",
      ),
    );
    rewriteCode.textContent =
      "# Already universal across all 7 parsers!\n# Scan your local repo offline:\ncurl -fsSL https://raw.githubusercontent.com/krishna-bairagi/envclash/main/install.sh | sh && envclash preflight .";
    return;
  }

  for (const f of report.findings) {
    const row = makeEl("div", `finding-row ${f.severity}`);
    const top = makeEl("div", "finding-top");
    top.appendChild(makeEl("span", "finding-key", `Line ${f.lineNumber} · ${f.logicalKey}`));
    const pills = makeEl("div");
    pills.appendChild(
      makeEl("span", `pill ${f.severity === "CRITICAL" || f.severity === "HIGH" ? "pill-danger" : "pill-warn"}`, `${f.severity} · ${f.kind}`),
    );
    if (f.impossibleUniversalDotenv) {
      const imp = makeEl("span", "pill pill-danger", "NO UNIVERSAL .env FORM");
      imp.style.marginLeft = "6px";
      pills.appendChild(imp);
    }
    top.appendChild(pills);
    row.appendChild(top);
    row.appendChild(makeEl("div", "finding-title", f.title));

    // Find majority digest to highlight divergent cells
    const digestCounts = new Map<string, number>();
    for (const d of report.dialectsAnalyzed) {
      const c = f.perDialect[d];
      const tag = !c?.present ? "ABSENT" : c.isNull ? "NULL" : `${c.saltedDigest}:${c.length}`;
      digestCounts.set(tag, (digestCounts.get(tag) ?? 0) + 1);
    }
    let majorityTag = "";
    let bestCount = -1;
    for (const [k, v] of digestCounts.entries()) {
      if (v > bestCount) {
        bestCount = v;
        majorityTag = k;
      }
    }

    const grid = makeEl("div", "matrix-grid");
    for (const d of report.dialectsAnalyzed) {
      const c = f.perDialect[d];
      const tag = !c?.present ? "ABSENT" : c.isNull ? "NULL" : `${c.saltedDigest}:${c.length}`;
      const cell = makeEl("div", `cell${tag !== majorityTag ? " divergent" : ""}`);
      cell.appendChild(makeEl("div", "cell-head", DIALECT_SPECS[d].shortLabel));
      let valText = "ABSENT";
      if (c?.present) {
        if (c.isNull) valText = "NULL / INHERIT";
        else if (!report.redacted && c.revealedValue !== undefined) valText = JSON.stringify(c.revealedValue);
        else valText = `${c.saltedDigest} (len=${c.length})`;
      }
      cell.appendChild(makeEl("div", "cell-val", valText));
      grid.appendChild(cell);
    }
    row.appendChild(grid);
    row.appendChild(makeEl("div", "finding-exp", f.explanation));
    row.appendChild(makeEl("div", "finding-fix", `Fix: ${f.remediation}`));
    findingsContainer.appendChild(row);
  }

  const rw = report.safeRewrite;
  rewriteCode.textContent = rw
    ? `${rw.rewrittenText}\n\n# Local CLI check (redacted by default):\n# curl -fsSL https://raw.githubusercontent.com/krishna-bairagi/envclash/main/install.sh | sh && envclash check .env`
    : "";
}

async function runAuditNow(): Promise<void> {
  const seq = ++auditSeq;
  const report = await auditEnvClash(getEffectiveInput(), { reveal: chkReveal.checked });
  // RT-12: Discard stale out-of-order async results!
  if (seq !== auditSeq) return;
  lastReport = report;
  renderSummary(report);
  renderFindings(report);
}

function scheduleAudit(): void {
  // RT-12: Preserve UTF-8 BOM on paste by flipping chkBom on before stripping!
  if (edDotenv.value.startsWith("\uFEFF")) {
    chkBom.checked = true;
    edDotenv.value = edDotenv.value.slice(1);
  }
  if (debounceTimer) clearTimeout(debounceTimer);
  debounceTimer = setTimeout(() => void runAuditNow(), 80);
}

function loadPreset(presetId: string): void {
  const preset = ENVCLASH_PRESETS.find((p) => p.id === presetId) ?? ENVCLASH_PRESETS[0]!;
  chkBom.checked = preset.content.startsWith("\uFEFF");
  edDotenv.value = preset.content.replace(/^\uFEFF/, "");
  for (const btn of presetsBar.querySelectorAll("button.preset-btn")) {
    btn.classList.toggle("active", btn.getAttribute("data-id") === preset.id);
  }
  void runAuditNow();
}

function initPresets(): void {
  clearNode(presetsBar);
  for (const p of ENVCLASH_PRESETS) {
    const btn = makeEl("button", "preset-btn", `${p.shortTag} — ${p.name}`);
    btn.type = "button";
    btn.setAttribute("data-id", p.id);
    btn.addEventListener("click", () => loadPreset(p.id));
    presetsBar.appendChild(btn);
  }
}

edDotenv.addEventListener("input", scheduleAudit);
chkBom.addEventListener("change", () => void runAuditNow());
chkReveal.addEventListener("change", () => void runAuditNow());

$<HTMLButtonElement>("btn-copy-rewrite").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(rewriteCode.textContent ?? "");
    $<HTMLButtonElement>("btn-copy-rewrite").textContent = "Copied!";
    setTimeout(() => {
      $<HTMLButtonElement>("btn-copy-rewrite").textContent = "Copy Safe Rewrite";
    }, 1400);
  } catch {
    // Headless fallback
  }
});

$<HTMLButtonElement>("btn-export-sarif").addEventListener("click", async () => {
  // RT-12: Always cancel pending debounce and audit fresh redacted state!
  if (debounceTimer) {
    clearTimeout(debounceTimer);
    debounceTimer = null;
  }
  const redactedReport = await auditEnvClash(getEffectiveInput(), { reveal: false });
  exportTitle.textContent = "Redacted OASIS SARIF 2.1.0 Report";
  exportCode.textContent = JSON.stringify(buildSarifReport(redactedReport, ".env"), null, 2);
  exportCard.classList.remove("hidden");
});

$<HTMLButtonElement>("btn-sign-receipt").addEventListener("click", async () => {
  // RT-12: Always cancel pending debounce and sign fresh redacted state!
  if (debounceTimer) {
    clearTimeout(debounceTimer);
    debounceTimer = null;
  }
  const redactedReport = await auditEnvClash(getEffectiveInput(), { reveal: false });
  const receipt = await signEnvClashReceipt(redactedReport);
  const check = await verifyEnvClashReceipt(receipt, receipt.keyFingerprint, redactedReport);
  exportTitle.textContent = `WebCrypto Ed25519 Receipt (verified=${String(check.valid)})`;
  exportCode.textContent = JSON.stringify({ verified: check.valid, receipt }, null, 2);
  exportCard.classList.remove("hidden");
});

$<HTMLButtonElement>("btn-close-export").addEventListener("click", () => exportCard.classList.add("hidden"));

initPresets();
loadPreset(ENVCLASH_PRESETS[0]!.id);
