/* Web Worker: runs the unmodified multichain_claim Python engine inside Pyodide (WASM). */
"use strict";

const PYODIDE_VERSION = "0.28.3";
const PYODIDE_INDEX = `https://cdn.jsdelivr.net/pyodide/v${PYODIDE_VERSION}/full/`;
const PYODIDE_JS_URL = `${PYODIDE_INDEX}pyodide.js`;
const PYODIDE_JS_SHA384 = "4X7gSPzQ4pHfjTE5aBEPJAQcHu55sciq+NWO3OUOZ3zHSJhn4te9CBjUyRSr+nei";

const ENGINE_FILES = [
  "multichain_claim/__init__.py",
  "multichain_claim/analyzer.py",
  "multichain_claim/bundle.py",
  "multichain_claim/cli.py",
  "multichain_claim/crypto.py",
  "multichain_claim/csv_writer.py",
  "multichain_claim/events.py",
  "multichain_claim/evidence.py",
  "multichain_claim/pdf_writer.py",
  "multichain_claim/registry.py",
  "multichain_claim/rpc.py",
  "multichain_claim/data/case.json",
  "multichain_claim/data/registry.json",
  "fixtures/demo_adversarial_cases.json",
];

const BRIDGE_PY = `
import csv
import io
import json
import sys
import time
from pathlib import Path
from js import XMLHttpRequest

if "/app" not in sys.path:
    sys.path.insert(0, "/app")

import multichain_claim.rpc as _rpc
import multichain_claim.cli as _cli
import multichain_claim.bundle as _bundle
from multichain_claim.csv_writer import write_csv
from multichain_claim.evidence import problems
from multichain_claim.pdf_writer import render_pdf
from multichain_claim.registry import CHAINS

class BrowserEndpoint(_rpc.Endpoint):
    def _post(self, payload, headers):
        xhr = XMLHttpRequest.new()
        xhr.open("POST", self._url, False)
        xhr.timeout = int(self.timeout * 1000)
        xhr.setRequestHeader("Content-Type", "application/json")
        xhr.setRequestHeader("Accept", "application/json")
        xhr.send(payload.decode("utf-8"))
        status = int(xhr.status)
        raw_hdrs = (xhr.getAllResponseHeaders() or "").lower()
        retry_after = xhr.getResponseHeader("Retry-After") if "retry-after:" in raw_hdrs else None
        raw = (xhr.responseText or "").encode("utf-8") if 200 <= status < 300 else b""
        return status, raw, retry_after

_rpc.Endpoint = BrowserEndpoint
_cli.Endpoint = BrowserEndpoint

def _pack_bundle(bundle):
    doc = bundle["manifest"]
    pdf_bytes = render_pdf(bundle)
    csv_path = Path("/tmp/claim_lines.csv")
    write_csv(csv_path, bundle)
    csv_text = csv_path.read_text("utf-8")
    json_text = _bundle.canonical(bundle).decode("utf-8")
    return {
        "claimRef": doc["claim_ref"],
        "dataset": doc["dataset"],
        "sha256": bundle["sha256"],
        "walletControl": doc["wallet_control"],
        "scope": doc["scope"],
        "lines": doc["lines"],
        "reconciliation": doc["reconciliation"],
        "evidence": doc["evidence"],
        "explorers": {n: cfg["explorer"] for n, cfg in CHAINS.items()},
        "problems": [[a, b] for a, b in problems(doc["evidence"], doc["lines"])],
        "jsonText": json_text,
        "csvText": csv_text,
        "pdfBytes": pdf_bytes,
    }

def _parse_rpc_lines(rpc_lines):
    specs = []
    for line in (rpc_lines or []):
        s = line.strip()
        if s:
            specs.append(s)
    return _cli.overrides(specs)

def run_demo():
    return _pack_bundle(_bundle.demo())

def run_build(payload_json):
    req = json.loads(payload_json)
    argv = ["build", "--address", req["address"].strip()]
    chains = [c for c in req.get("chains", []) if c]
    if chains:
        argv += ["--chains", *chains]
    for spec in req.get("txs", []):
        s = spec.strip()
        if s:
            argv += ["--tx", s]
    for spec in req.get("destTxs", []):
        s = spec.strip()
        if s:
            argv += ["--dest-tx", s]
    for spec in req.get("destRanges", []):
        s = spec.strip()
        if s:
            argv += ["--dest-range", s]
    for spec in req.get("extraTokens", []):
        s = spec.strip()
        if s:
            argv += ["--extra-token", s]
    for spec in req.get("usdPrices", []):
        s = spec.strip()
        if s:
            argv += ["--usd-price", s]
    csv_files = req.get("csvFiles", [])
    for idx, f in enumerate(csv_files):
        p = Path(f"/tmp/explorer_{idx}.csv")
        p.write_text(f["text"], encoding="utf-8")
        chain = (f.get("chain") or "").strip()
        argv += ["--explorer-csv", f"{chain}:{p}" if chain else str(p)]
    args = _cli.parser().parse_args(argv)
    scope = _cli.inputs(args)
    urls = _parse_rpc_lines(req.get("rpcs", []))
    signed = None
    att_text = (req.get("signedAttestation") or "").strip()
    if att_text:
        parsed = json.loads(att_text, object_pairs_hook=_bundle._unique)
        signed = parsed if isinstance(parsed, dict) else {}
    bundle = _bundle.build(scope, urls, None, signed, "rpc")
    return _pack_bundle(bundle)

def run_verify(payload_json):
    req = json.loads(payload_json)
    raw = json.loads(req["bundleText"], object_pairs_hook=_bundle._unique)
    urls = _parse_rpc_lines(req.get("rpcs", []))
    fixture_path = None
    if req.get("offlineMode"):
        fx_text = (req.get("fixtureText") or "").strip()
        if fx_text:
            fp = Path("/tmp/offline_fixture.json")
            fp.write_text(fx_text, encoding="utf-8")
            fixture_path = fp
        elif raw.get("manifest", {}).get("dataset") != "demo":
            raise ValueError("Offline replay requires an offline transcript fixture JSON (except for demo bundles).")
    checks = []
    def record(msg):
        if msg.startswith("PASS "):
            checks.append({"ok": True, "label": msg[5:], "kind": "check"})
        elif msg.startswith("FAIL "):
            checks.append({"ok": False, "label": msg[5:], "kind": "check"})
        else:
            checks.append({"ok": True, "label": msg, "kind": "info"})
    ok = _bundle.verify(raw, urls, fixture_path, report=record)
    return {
        "ok": bool(ok),
        "claimRef": raw.get("manifest", {}).get("claim_ref", ""),
        "dataset": raw.get("manifest", {}).get("dataset", ""),
        "sha256": raw.get("sha256", ""),
        "checks": checks,
    }

def run_doctor(payload_json):
    req = json.loads(payload_json)
    urls = _parse_rpc_lines(req.get("rpcs", []))
    chains = sorted({_cli.network(c) for c in (req.get("chains") or list(CHAINS))})
    rows = [
        _cli.probe_endpoint(name, url)
        for name in chains
        for url in urls.get(name, CHAINS[name]["rpc"])
    ]
    return {"rows": rows, "allHealthy": all(any(r["ok"] for r in rows if r["chain"] == n) for n in chains)}
`;

let pyodideReady = null;

function status(message, phase = "loading") {
  self.postMessage({ type: "status", phase, message });
}

async function verifyAndEvalPyodide() {
  const res = await fetch(PYODIDE_JS_URL, { credentials: "omit", cache: "force-cache" });
  if (!res.ok) throw new Error(`Failed to fetch Pyodide bootstrap (${res.status}).`);
  const bytes = await res.arrayBuffer();
  const digestBuf = await crypto.subtle.digest("SHA-384", bytes);
  const hashB64 = btoa(String.fromCharCode(...new Uint8Array(digestBuf)));
  if (hashB64 !== PYODIDE_JS_SHA384) {
    throw new Error("Pyodide bootstrap integrity check (SHA-384) failed.");
  }
  const source = new TextDecoder("utf-8").decode(bytes);
  // Evaluates strictly the SHA-384-verified Pyodide loader inside this Worker.
  (0, eval)(source);
}

async function initPyodide() {
  if (pyodideReady) return pyodideReady;
  pyodideReady = (async () => {
    status(`Loading Pyodide v${PYODIDE_VERSION} (first visit ~8-10 MB, cached locally)...`);
    await verifyAndEvalPyodide();
    const pyodide = await self.loadPyodide({ indexURL: PYODIDE_INDEX });
    status("Loading multichain_claim Python modules...");
    const baseUrl = new URL("./", self.location.href);
    pyodide.FS.mkdirTree("/app/multichain_claim/data");
    pyodide.FS.mkdirTree("/app/fixtures");
    await Promise.all(
      ENGINE_FILES.map(async (rel) => {
        const res = await fetch(new URL(rel, baseUrl), { cache: "no-cache" });
        if (!res.ok) throw new Error(`Missing engine file: ${rel} (${res.status})`);
        const content = await res.text();
        pyodide.FS.writeFile(`/app/${rel}`, content, { encoding: "utf8" });
      })
    );
    await pyodide.runPythonAsync(BRIDGE_PY);
    status("Engine ready (read-only, zero connected wallet).", "ready");
    return pyodide;
  })();
  pyodideReady.catch(() => {
    pyodideReady = null;
  });
  return pyodideReady;
}

function toPlainBundle(pyResult) {
  const obj = pyResult.toJs({ dict_converter: Object.fromEntries });
  pyResult.destroy();
  if (obj.pdfBytes instanceof Uint8Array) {
    // Copy to detached ArrayBuffer so transfer does not affect WASM heap.
    obj.pdfBytes = obj.pdfBytes.slice().buffer;
  }
  return obj;
}

function toPlain(pyResult) {
  const obj = pyResult.toJs({ dict_converter: Object.fromEntries });
  pyResult.destroy();
  return obj;
}

self.onmessage = async (event) => {
  const { id, action, payload } = event.data || {};
  try {
    const pyodide = await initPyodide();
    if (action === "warmup") {
      self.postMessage({ id, ok: true, result: { ready: true } });
      return;
    }
    if (action === "demo") {
      status("Running offline adversarial demo (E-001 to E-006)...", "running");
      const res = toPlainBundle(pyodide.globals.get("run_demo")());
      self.postMessage({ id, ok: true, result: res }, [res.pdfBytes]);
      return;
    }
    if (action === "build") {
      status("Querying RPC endpoints and verifying blocks/receipts...", "running");
      const res = toPlainBundle(pyodide.globals.get("run_build")(JSON.stringify(payload)));
      self.postMessage({ id, ok: true, result: res }, [res.pdfBytes]);
      return;
    }
    if (action === "verify") {
      status("Re-verifying bundle SHA-256, rules, and replay...", "running");
      const res = toPlain(pyodide.globals.get("run_verify")(JSON.stringify(payload)));
      self.postMessage({ id, ok: true, result: res });
      return;
    }
    if (action === "doctor") {
      status("Probing RPC endpoints and D1 archive access...", "running");
      const res = toPlain(pyodide.globals.get("run_doctor")(JSON.stringify(payload)));
      self.postMessage({ id, ok: true, result: res });
      return;
    }
    throw new Error(`Unknown worker action: ${action}`);
  } catch (err) {
    let msg = err && err.message ? String(err.message) : String(err);
    if (msg.includes("Traceback (most recent call last):")) {
      const lastLine = msg.trim().split(/\r?\n/).map((s) => s.trim()).filter(Boolean).pop();
      if (lastLine) msg = lastLine;
    }
    // Keep error output free of sensitive custom RPC query strings/paths.
    const clean = msg.replace(/https?:\/\/[^\s"'<>]+/gi, (m) => {
      try {
        const u = new URL(m);
        return `${u.protocol}//${u.host}`;
      } catch {
        return "[redacted-url]";
      }
    });
    self.postMessage({ id, ok: false, error: clean });
  }
};
