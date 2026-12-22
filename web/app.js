/* Client UI controller for multichain-claim-evidence (safe DOM APIs, zero innerHTML interpolation). */
"use strict";

const state = {
  worker: null,
  reqId: 0,
  pending: new Map(),
  csvFiles: [],
  verifyBundleText: "",
  verifyBundleName: "",
  verifyFixtureText: "",
  lastBundle: null,
  explorers: {},
  pdfUrls: { build: null, demo: null },
};

const $ = (id) => document.getElementById(id);

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "className") node.className = v;
    else if (k === "textContent") node.textContent = v;
    else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v === true ? "" : String(v));
  }
  for (const c of Array.isArray(children) ? children : [children]) {
    if (c === null || c === undefined || c === false) continue;
    node.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
  }
  return node;
}

function setStatus(message, phase = "idle") {
  const bar = $("status-bar");
  const spinner = $("status-spinner");
  $("status-text").textContent = message;
  bar.classList.remove("ready", "error", "running");
  if (phase === "ready") {
    bar.classList.add("ready");
    $("btn-warmup").classList.add("hidden");
  }
  if (phase === "error") bar.classList.add("error");
  if (phase === "loading" || phase === "running") {
    bar.classList.add("running");
    spinner.classList.remove("hidden");
  } else {
    spinner.classList.add("hidden");
  }
}

function ensureWorker() {
  if (state.worker) return state.worker;
  const worker = new Worker("worker.js");
  worker.onmessage = (event) => {
    const data = event.data || {};
    if (data.type === "status") {
      setStatus(data.message, data.phase);
      return;
    }
    const entry = state.pending.get(data.id);
    if (!entry) return;
    state.pending.delete(data.id);
    if (data.ok) entry.resolve(data.result);
    else entry.reject(new Error(data.error || "Worker error"));
  };
  worker.onerror = (err) => {
    setStatus(`Worker error: ${err.message || "unexpected failure"}`, "error");
    for (const entry of state.pending.values()) entry.reject(new Error("Worker crashed."));
    state.pending.clear();
  };
  state.worker = worker;
  return worker;
}

function callWorker(action, payload = null) {
  const worker = ensureWorker();
  const id = ++state.reqId;
  return new Promise((resolve, reject) => {
    state.pending.set(id, { resolve, reject });
    worker.postMessage({ id, action, payload });
  });
}

function linesOf(id) {
  return $(id).value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
}

function normalizeTxSpecs(rawLines, chains, label, allowAutoPrefix = true) {
  const out = [];
  for (const raw of rawLines) {
    if (/^0x[0-9a-fA-F]{64}$/.test(raw)) {
      if (allowAutoPrefix && chains.length === 1) {
        out.push(`${chains[0]}:${raw}`);
        continue;
      }
      throw new Error(`${label}: prefix tx hash with chain (e.g. fantom:0x... or ethereum:0x...).`);
    }
    const m = /^([a-zA-Z0-9_-]+):(0x[0-9a-fA-F]{64})$/.exec(raw);
    if (!m) {
      throw new Error(`${label}: invalid transaction format "${raw.slice(0, 24)}". Use chain:0x<64-hex> (e.g. fantom:0x...).`);
    }
    out.push(`${m[1].toLowerCase()}:${m[2]}`);
  }
  return out;
}

function selectedChains(name) {
  return Array.from(document.querySelectorAll(`input[name="${name}"]:checked`)).map((i) => i.value);
}

function setBusy(busy) {
  for (const id of ["btn-build", "btn-run-demo", "btn-run-verify", "btn-run-doctor", "btn-warmup"]) {
    const btn = $(id);
    if (btn) btn.disabled = busy;
  }
}

function downloadBlob(content, mime, filename) {
  const blob = content instanceof Blob ? content : new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function copyText(text, btn) {
  navigator.clipboard.writeText(text).then(() => {
    const orig = btn.textContent;
    btn.textContent = "Copied";
    setTimeout(() => { btn.textContent = orig; }, 1200);
  }).catch(() => {
    btn.textContent = "Select & copy";
  });
}

function switchTab(tab) {
  document.querySelectorAll(".tab").forEach((b) => {
    const active = b.dataset.tab === tab;
    b.classList.toggle("active", active);
    b.setAttribute("aria-selected", active ? "true" : "false");
  });
  document.querySelectorAll(".view").forEach((v) => {
    v.classList.toggle("active", v.id === `view-${tab}`);
  });
}

function statusBadgeClass(text) {
  const t = String(text || "");
  if (t.startsWith("READ/") || t === "SIG_VALID" || t === "PASS") return "badge-ok";
  if (t.includes("UNREAD_ARCHIVE") || t === "NOT_PROVIDED" || t.includes("EXCEEDS") || t.includes("DEST_UNVERIFIED")) return "badge-warn";
  if (t.includes("ERROR") || t.includes("MISMATCH") || t === "SIG_INVALID" || t === "FAIL") return "badge-err";
  return "badge-neutral";
}

function explorerLink(chain, kind, value) {
  const base = state.explorers[chain];
  if (!base || !value || !/^0x[0-9a-fA-F]+$/.test(value)) return null;
  return `${base}/${kind}/${value}`;
}

function renderBundle(targetId, slot, res) {
  if (res.explorers) state.explorers = res.explorers;
  const wrap = $(targetId);
  wrap.textContent = "";

  if (state.pdfUrls[slot]) {
    URL.revokeObjectURL(state.pdfUrls[slot]);
    state.pdfUrls[slot] = null;
  }
  const pdfBlob = new Blob([res.pdfBytes], { type: "application/pdf" });
  const pdfUrl = URL.createObjectURL(pdfBlob);
  state.pdfUrls[slot] = pdfUrl;

  const card = el("div", { className: "card" });

  // Header + downloads
  const dlRow = el("div", { className: "btn-row" }, [
    el("button", { className: "btn btn-sm btn-primary", type: "button", textContent: "claim_evidence.pdf", onclick: () => downloadBlob(pdfBlob, "application/pdf", "claim_evidence.pdf") }),
    el("a", { className: "btn btn-sm", href: pdfUrl, target: "_blank", rel: "noopener noreferrer", textContent: "Open PDF" }),
    el("button", { className: "btn btn-sm", type: "button", textContent: "claim_evidence.json", onclick: () => downloadBlob(res.jsonText, "application/json", "claim_evidence.json") }),
    el("button", { className: "btn btn-sm", type: "button", textContent: "claim_lines.csv", onclick: () => downloadBlob(res.csvText, "text/csv;charset=utf-8", "claim_lines.csv") }),
  ]);
  card.appendChild(el("div", { className: "card-header" }, [
    el("div", {}, [
      el("h2", { className: "panel-title", textContent: `Evidence Bundle Results · ${res.claimRef}` }),
      el("p", { className: "panel-desc mono", textContent: `Dataset: ${res.dataset} · Scope address: ${res.scope.address}` }),
    ]),
    dlRow,
  ]));

  // KPI cards (non-additive)
  const m1 = res.reconciliation.mode1_positions || [];
  const m2 = res.reconciliation.mode2_outbound || [];
  const m2Unv = res.reconciliation.mode2_unverified || [];
  const m1Text = m1.length ? m1.map((p) => `${p.reference_units} ${p.symbol} (${p.chain})`).join(" · ") : "None detected";
  const m2Text = m2.length ? m2.map((p) => `${p.units} ${p.symbol} (${p.chain})`).join(" · ") : "None verified in range";
  const m2Sub = m2Unv.length
    ? `Unverified (not summed): ${m2Unv.map((p) => `${p.units} ${p.symbol} (${p.chain})`).join(" · ")}`
    : "Non-additive · Verified in range · Never summed with Mode 1";
  const verdict = res.walletControl.verdict;
  const copyBtn = el("button", { className: "btn btn-sm", type: "button", textContent: "Copy", onclick: (e) => copyText(res.sha256, e.currentTarget) });

  card.appendChild(el("div", { className: "kpi-grid" }, [
    el("div", { className: "kpi" }, [
      el("div", { className: "kpi-label", textContent: "Mode 1 · Stranded Positions" }),
      el("div", { className: "kpi-value", textContent: m1Text }),
      el("div", { className: "kpi-sub", textContent: "Non-additive · WUO / Head snapshot" }),
    ]),
    el("div", { className: "kpi" }, [
      el("div", { className: "kpi-label", textContent: "Mode 2 · Unsettled Bridges" }),
      el("div", { className: "kpi-value", textContent: m2Text }),
      el("div", { className: "kpi-sub", textContent: m2Sub }),
    ]),
    el("div", { className: "kpi" }, [
      el("div", { className: "kpi-label", textContent: "Canonical SHA-256 Digest" }),
      el("div", { className: "kpi-value mono kpi-value-hash", textContent: `${res.sha256.slice(0, 16)}…${res.sha256.slice(-8)}`, title: res.sha256 }),
      el("div", { className: "kpi-sub" }, [copyBtn]),
    ]),
    el("div", { className: "kpi" }, [
      el("div", { className: "kpi-label", textContent: "EIP-191 Attestation" }),
      el("div", { className: "kpi-value" }, [el("span", { className: `badge ${statusBadgeClass(verdict)}`, textContent: verdict })]),
      el("div", { className: "kpi-sub", textContent: "EOA external personal_sign only" }),
    ]),
  ]));

  // Attestation message to sign externally
  if (verdict === "NOT_PROVIDED" && res.dataset === "rpc" && res.walletControl.message) {
    const copyMsgBtn = el("button", { className: "btn btn-sm", type: "button", textContent: "Copy message", onclick: (e) => copyText(res.walletControl.message, e.currentTarget) });
    card.appendChild(el("div", { className: "callout warn" }, [
      el("div", { className: "callout-row" }, [
        el("strong", { textContent: "Optional: sign this message externally in your wallet, then rebuild with --signed-attestation JSON" }),
        copyMsgBtn,
      ]),
      el("pre", { textContent: res.walletControl.message }),
    ]));
  }

  // Linked deduplication banner
  const links = res.reconciliation.linked_settlements || [];
  for (const lk of links) {
    card.appendChild(el("div", { className: "callout ok" }, [
      el("strong", { textContent: `Cross-mode deduped link: ${lk.source_line} → ${lk.linked_exposure}. ` }),
      `${lk.units} ${lk.symbol} from ${lk.source_chain} settled in representation token on ${lk.destination_chain} — counted once in ${lk.linked_exposure} (Mode 1), 0 in Mode 2.`,
    ]));
  }

  // Claim lines table
  card.appendChild(el("h3", { className: "sub-title", textContent: "Line Schedule (Exposures & Exclusions)" }));
  const tbody = el("tbody");
  if (!res.lines.length) {
    tbody.appendChild(el("tr", {}, [el("td", { colspan: "7", className: "table-empty-cell", textContent: "No qualifying exposure or excluded event detected in the supplied scope." })]));
  } else {
    for (const ln of res.lines) {
      const modeTxt = { 0: "Excluded", 1: "Mode 1", 2: "Mode 2" }[ln.mode] || String(ln.mode);
      const txUrl = explorerLink(ln.chain, "tx", ln.tx_hash);
      const detailNode = txUrl
        ? el("a", { href: txUrl, target: "_blank", rel: "noopener noreferrer", className: "mono", textContent: `${ln.tx_hash.slice(0, 8)}…${ln.tx_hash.slice(-4)}` })
        : el("span", { className: "mono", textContent: ln.snapshot || ln.proof || "-" });
      const provExtra = ln.linked_exposure ? ` (→ ${ln.linked_exposure})` : (ln.settled_sources && ln.settled_sources.length ? ` (← ${ln.settled_sources.join(", ")})` : "");
      tbody.appendChild(el("tr", {}, [
        el("td", { className: "mono", textContent: ln.id }),
        el("td", {}, [el("span", { className: `badge ${ln.mode === 0 ? "badge-neutral" : "badge-navy"}`, textContent: modeTxt })]),
        el("td", { textContent: ln.chain }),
        el("td", { className: "mono", textContent: `${ln.units} ${ln.symbol}` }),
        el("td", { textContent: `${ln.provenance}${provExtra}` }),
        el("td", {}, [el("span", { className: `badge ${statusBadgeClass(ln.status)}`, textContent: ln.status })]),
        el("td", {}, [detailNode]),
      ]));
    }
  }
  card.appendChild(el("div", { className: "table-wrap" }, [
    el("table", {}, [
      el("thead", {}, [el("tr", {}, ["ID", "Mode", "Chain", "Exact Units", "Provenance", "Status", "Ref / Explorer"].map((h) => el("th", { textContent: h })))]),
      tbody,
    ]),
  ]));

  // Coverage report
  const netSummaries = Object.entries(res.evidence.networks || {}).map(([name, info]) => {
    const blks = info.blocks || {};
    const parts = Object.entries(blks).map(([k, b]) => `${k}:${b.number}`).join(" · ");
    return `${name} (${info.status}, head=${info.head_tag}): ${parts || "none"}`;
  });
  const probCount = (res.problems || []).length;
  card.appendChild(el("h3", { className: "sub-title", textContent: "Coverage Report (Fail-Closed)" }));
  const covBox = el("div", { className: `callout ${probCount ? "warn" : ""}` }, [
    el("div", { textContent: `${(res.evidence.receipts || []).length} receipt(s) examined · ${(res.evidence.searches || []).length} range scan(s) · ${probCount} incomplete / unread item(s)` }),
    ...netSummaries.map((line) => el("div", { className: "mono cov-line", textContent: line })),
    ...(probCount ? (res.problems || []).map(([lbl, code]) => el("div", { className: "mono cov-line", textContent: `INCOMPLETE ${lbl}: ${code}` })) : []),
  ]);
  card.appendChild(covBox);

  // Embedded PDF preview (lazy-mounted on expand to avoid plugin GPU artifacts on tab switches)
  const pdfFrameHolder = el("div");
  const details = el("details", { className: "pdf-details" }, [
    el("summary", { textContent: "Preview PDF Annex Inline (A4 native PDF 1.4)" }),
    pdfFrameHolder,
  ]);
  details.addEventListener("toggle", () => {
    if (details.open && !pdfFrameHolder.firstChild) {
      pdfFrameHolder.appendChild(el("iframe", { className: "pdf-frame", src: pdfUrl, title: `PDF preview ${res.claimRef}` }));
    } else if (!details.open && pdfFrameHolder.firstChild) {
      pdfFrameHolder.textContent = "";
    }
  });
  card.appendChild(details);

  wrap.appendChild(card);
}

function renderCsvList() {
  const box = $("build-csv-list");
  box.textContent = "";
  state.csvFiles.forEach((f, idx) => {
    box.appendChild(el("span", { className: "file-chip" }, [
      `${f.chain || "auto"}:${f.name}`,
      el("button", { type: "button", textContent: "×", "aria-label": `Remove ${f.name}`, onclick: () => { state.csvFiles.splice(idx, 1); renderCsvList(); } }),
    ]));
  });
}

async function addCsvFiles(fileList) {
  const chain = $("build-csv-chain").value;
  for (const file of Array.from(fileList || [])) {
    const text = await file.text();
    state.csvFiles.push({ name: file.name, chain, text });
  }
  renderCsvList();
}

function bindDropzone(zoneId, inputId, handler) {
  const zone = $(zoneId);
  const input = $(inputId);
  zone.addEventListener("click", () => input.click());
  zone.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      input.click();
    }
  });
  zone.addEventListener("dragover", (e) => { e.preventDefault(); zone.classList.add("drag"); });
  zone.addEventListener("dragleave", () => zone.classList.remove("drag"));
  zone.addEventListener("drop", (e) => {
    e.preventDefault();
    zone.classList.remove("drag");
    handler(e.dataTransfer.files);
  });
  input.addEventListener("change", () => {
    handler(input.files);
    input.value = "";
  });
}

function resetVerifyResult() {
  const badge = $("verify-overall-badge");
  badge.className = "badge badge-neutral";
  badge.textContent = "—";
  const meta = $("verify-meta");
  meta.classList.add("hidden");
  meta.textContent = "";
  $("verify-checklist").textContent = "";
}

function rememberLastBundle(res) {
  state.lastBundle = res;
  $("btn-use-last").classList.remove("hidden");
}

function init() {
  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });
  $("btn-jump-demo").addEventListener("click", () => {
    switchTab("demo");
    $("btn-run-demo").click();
  });

  bindDropzone("build-csv-drop", "build-csv-input", addCsvFiles);
  bindDropzone("verify-drop", "verify-file-input", async (files) => {
    const file = files && files[0];
    if (!file) return;
    resetVerifyResult();
    state.verifyBundleText = await file.text();
    state.verifyBundleName = file.name;
    const chip = $("verify-file-chip");
    chip.textContent = "";
    chip.appendChild(el("span", { className: "file-chip", textContent: file.name }));
  });

  $("verify-fixture-input").addEventListener("change", async (e) => {
    const file = e.target.files && e.target.files[0];
    state.verifyFixtureText = file ? await file.text() : "";
  });

  document.querySelectorAll('input[name="verify-mode"]').forEach((r) => {
    r.addEventListener("change", () => {
      const offline = document.querySelector('input[name="verify-mode"]:checked').value === "offline";
      $("verify-rpc-box").classList.toggle("hidden", offline);
      $("verify-fixture-box").classList.toggle("hidden", !offline);
    });
  });

  $("btn-use-last").addEventListener("click", () => {
    if (!state.lastBundle) return;
    resetVerifyResult();
    state.verifyBundleText = state.lastBundle.jsonText;
    state.verifyBundleName = `${state.lastBundle.claimRef}.json`;
    const chip = $("verify-file-chip");
    chip.textContent = "";
    chip.appendChild(el("span", { className: "file-chip", textContent: state.verifyBundleName }));
    const mode = state.lastBundle.dataset === "demo" ? "offline" : "rpc";
    document.querySelector(`input[name="verify-mode"][value="${mode}"]`).checked = true;
    $("verify-rpc-box").classList.toggle("hidden", mode === "offline");
    $("verify-fixture-box").classList.toggle("hidden", mode !== "offline");
  });

  $("btn-warmup").addEventListener("click", async () => {
    setBusy(true);
    try {
      await callWorker("warmup");
      setStatus("Engine ready (read-only, zero connected wallet).", "ready");
    } catch (err) {
      setStatus(err.message, "error");
    } finally {
      setBusy(false);
    }
  });

  $("btn-run-demo").addEventListener("click", async () => {
    setBusy(true);
    try {
      const res = await callWorker("demo");
      rememberLastBundle(res);
      renderBundle("demo-results-wrap", "demo", res);
      setStatus(`Demo complete: ${res.claimRef} (SHA-256 ${res.sha256.slice(0, 12)}…)`, "ready");
    } catch (err) {
      setStatus(`Demo failed: ${err.message}`, "error");
    } finally {
      setBusy(false);
    }
  });

  $("build-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const address = $("build-address").value.trim();
    const chains = selectedChains("build-chain");
    if (!/^0x[0-9a-fA-F]{40}$/.test(address)) {
      setStatus("Enter a valid 42-character public EVM address (0x...).", "error");
      return;
    }
    if (!chains.length) {
      setStatus("Select at least one chain (Fantom or Ethereum).", "error");
      return;
    }
    let txs;
    let destTxs;
    try {
      txs = normalizeTxSpecs(linesOf("build-txs"), chains, "Transaction hashes", true);
      destTxs = normalizeTxSpecs(linesOf("build-dest-txs"), chains, "Destination tx hashes", false);
    } catch (err) {
      setStatus(err.message, "error");
      return;
    }
    setBusy(true);
    try {
      const res = await callWorker("build", {
        address,
        chains,
        txs,
        csvFiles: state.csvFiles,
        destTxs,
        destRanges: linesOf("build-dest-ranges"),
        extraTokens: linesOf("build-extra-tokens"),
        usdPrices: linesOf("build-usd-prices"),
        rpcs: linesOf("build-rpcs"),
        signedAttestation: $("build-attestation").value.trim(),
      });
      rememberLastBundle(res);
      renderBundle("build-results-wrap", "build", res);
      const incomplete = (res.problems || []).length;
      setStatus(
        incomplete
          ? `Build finished with ${incomplete} incomplete/unread item(s): ${res.claimRef}`
          : `Build complete: ${res.claimRef} (${res.lines.length} line(s), 0 unread items)`,
        incomplete ? "idle" : "ready"
      );
    } catch (err) {
      setStatus(`Build failed: ${err.message}`, "error");
    } finally {
      setBusy(false);
    }
  });

  $("btn-run-verify").addEventListener("click", async () => {
    if (!state.verifyBundleText) {
      setStatus("Choose a claim_evidence.json file first (or click Use Last Bundle).", "error");
      return;
    }
    resetVerifyResult();
    const offlineMode = document.querySelector('input[name="verify-mode"]:checked').value === "offline";
    setBusy(true);
    try {
      const res = await callWorker("verify", {
        bundleText: state.verifyBundleText,
        offlineMode,
        rpcs: linesOf("verify-rpcs"),
        fixtureText: state.verifyFixtureText,
      });
      const badge = $("verify-overall-badge");
      badge.className = `badge ${res.ok ? "badge-ok" : "badge-err"}`;
      badge.textContent = res.ok ? "PASS" : "FAIL";
      const meta = $("verify-meta");
      meta.classList.remove("hidden");
      meta.textContent = `${res.claimRef} · dataset: ${res.dataset} · SHA-256: ${res.sha256}`;
      const list = $("verify-checklist");
      list.textContent = "";
      for (const item of res.checks) {
        const pill = item.kind === "info"
          ? el("span", { className: "badge badge-navy", textContent: "INFO" })
          : el("span", { className: `badge ${item.ok ? "badge-ok" : "badge-err"}`, textContent: item.ok ? "PASS" : "FAIL" });
        list.appendChild(el("li", { className: "check-item" }, [
          el("span", { className: "label", textContent: item.label }),
          pill,
        ]));
      }
      setStatus(`Verification ${res.ok ? "PASSED" : "FAILED"} for ${res.claimRef || state.verifyBundleName}.`, res.ok ? "ready" : "error");
    } catch (err) {
      setStatus(`Verify failed: ${err.message}`, "error");
    } finally {
      setBusy(false);
    }
  });

  $("btn-run-doctor").addEventListener("click", async () => {
    const chains = selectedChains("doctor-chain");
    if (!chains.length) {
      setStatus("Select at least one chain to probe.", "error");
      return;
    }
    setBusy(true);
    try {
      const res = await callWorker("doctor", { chains, rpcs: linesOf("doctor-rpcs") });
      const tbody = $("doctor-tbody");
      tbody.textContent = "";
      for (const r of res.rows) {
        tbody.appendChild(el("tr", {}, [
          el("td", { textContent: r.chain }),
          el("td", { className: "mono", textContent: r.peer }),
          el("td", { className: "mono", textContent: r.chainId }),
          el("td", { className: "mono", textContent: r.head }),
          el("td", {}, [el("span", { className: `badge ${statusBadgeClass(r.archive)}`, textContent: r.archive })]),
          el("td", { className: "mono", textContent: `${r.ms} ms` }),
        ]));
      }
      setStatus(
        res.allHealthy ? "Doctor: at least one healthy archive RPC per selected chain." : "Doctor: one or more chains lack archive D1 access.",
        res.allHealthy ? "ready" : "error"
      );
    } catch (err) {
      setStatus(`Doctor failed: ${err.message}`, "error");
    } finally {
      setBusy(false);
    }
  });
}

init();
