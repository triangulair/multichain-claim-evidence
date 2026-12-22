"""Byte-deterministic A4 PDF 1.4 compositor with proportional Helvetica metrics and isolated Courier links.

Every dynamic string is serialized as strict cp1252 hex <...> so text can never
inject PDF operators. Every 42-char address and 66-char hash is rendered on its
own dedicated Courier line with a clickable /Link /URI annotation where applicable.
Each xref entry is exactly 20 bytes ("%010d %05d n\\r\\n").
"""
from datetime import datetime, timezone

from .analyzer import SNAPSHOTS, units, utc
from .crypto import checksum_address
from .evidence import HEAD_KEY, problems
from .registry import CHAINS, ZERO

W, H = 595.28, 841.89
LEFT, RIGHT = 36.0, W - 36.0
CONTENT_W = RIGHT - LEFT
LIMIT = 774.0

NAVY = "0.055 0.145 0.22"
TEAL = "0 0.38 0.36"
INK = "0.09 0.17 0.24"
MUTED = "0.28 0.36 0.43"
PALE = "0.92 0.96 0.96"
WHITE = "1 1 1"
WARN = "0.66 0.18 0.06"

_HELV = (
    "278 278 355 556 556 889 667 191 333 333 389 584 278 333 278 278 "
    + "556 " * 10
    + "278 278 584 584 584 556 1015 667 667 722 722 667 611 778 722 278 500 667 556 833 722 778 667 778 722 "
    "667 611 722 667 944 667 667 611 278 278 278 469 556 333 556 556 500 556 556 278 556 556 222 222 500 "
    "222 833 556 556 556 556 333 500 278 556 500 722 500 500 500 334 260 334 584"
)
_HELV_B = (
    "278 333 474 556 556 889 722 238 333 333 389 584 278 333 278 278 "
    + "556 " * 10
    + "333 333 584 584 584 611 975 722 722 722 722 667 611 778 722 278 556 722 611 833 722 778 667 778 722 "
    "667 611 722 667 944 667 667 611 333 278 333 584 556 333 556 611 556 611 556 333 611 611 278 278 556 "
    "278 889 611 611 611 611 389 556 333 611 556 778 556 556 500 389 280 389 584"
)
_WIDTHS = {"R": [int(w) for w in _HELV.split()], "B": [int(w) for w in _HELV_B.split()]}
_EXTRA_WIDTHS = {0x96: 556, 0x97: 1000, 0xB7: 278}

EXCLUSION_NOTES = {
    "LOCAL_UNWRAP_NOT_BRIDGE": (
        "Excluded: burn of a registered bridge token to 0x0 with a matching return of the underlying asset "
        "in the same transaction. Local withdraw(), not a bridge claim."
    ),
    "BURN_UNRESOLVED": (
        "Excluded pending manual review: burn of a bridge token to 0x0 with no matching router swap log "
        "and no observed return of the underlying asset in the same transaction."
    ),
    "EXCEEDS_REFERENCE_BALANCE": (
        "Excluded from Mode 1 total: incoming lots or earlier snapshots exceed the reference snapshot balance "
        "(disposals or outbound bridges omitted); Mode 1 is capped at the reference balance."
    ),
    "POST_REF_LOT": (
        "Excluded from Mode 1 total: acquisition or snapshot observed after the reference snapshot block (WUO)."
    ),
    "MPC_TRANSFER_ONLY": (
        "Excluded pending corroboration: direct ERC-20 transfer to a registered MPC vault without an accompanying router swap event."
    ),
    "SETTLED_ANYTOKEN": (
        "Excluded from Mode 2 to prevent double counting: this outbound bridge settled on the destination chain in a "
        "Multichain representation token and is linked to the Mode 1 holding line."
    ),
    "SETTLED_UNREGISTERED_TOKEN": (
        "Incomplete: this outbound bridge minted an unregistered destination token to the claimant wallet. "
        "Re-run with --extra-token to include the destination representation token in Mode 1."
    ),
    "SETTLED_EVENT": (
        "Excluded from Mode 2: a matching destination LogSwapin/LogAnySwapIn settlement event was verified on-chain."
    ),
    "AMBIGUOUS_SOURCE_KEY": (
        "Excluded pending manual review: multiple outbound events share the same lookup key in the supplied scope."
    ),
    "AMBIGUOUS_DESTINATION": (
        "Excluded pending manual review: multiple destination settlement logs matched the lookup key."
    ),
}


def _cp1252_bytes(text) -> bytes:
    return str(text).encode("cp1252", "replace")


def encoded(text) -> str:
    return "<" + _cp1252_bytes(text).hex().upper() + ">"


def text_width(text, font: str, size: float) -> float:
    raw = _cp1252_bytes(text)
    if font == "M":
        return 0.6 * size * len(raw)
    table = _WIDTHS[font]
    total = sum(table[b - 32] if 32 <= b < 127 else _EXTRA_WIDTHS.get(b, 556) for b in raw)
    return total * size / 1000.0


def wrap_lines(text, font: str, size: float, max_width: float) -> list:
    words = str(text).split(" ")
    out = []
    line = ""
    for word in words:
        candidate = word if not line else line + " " + word
        if text_width(candidate, font, size) <= max_width:
            line = candidate
            continue
        if line:
            out.append(line)
        while text_width(word, font, size) > max_width:
            cut = len(word)
            while cut > 1 and text_width(word[:cut], font, size) > max_width:
                cut -= 1
            out.append(word[:cut])
            word = word[cut:]
        line = word
    if line or not out:
        out.append(line)
    return out


def _display_addr(value: str) -> str:
    if isinstance(value, str) and len(value) == 42 and value.startswith("0x"):
        try:
            return checksum_address(value)
        except ValueError:
            return value
    return value


class Page:
    def __init__(self):
        self.ops = []
        self.links = []

    def rect(self, x: float, top: float, width: float, height: float, color: str, stroke=False):
        op = "S" if stroke else "f"
        channel = "RG" if stroke else "rg"
        lw = "0.7 w " if stroke else ""
        self.ops.append(f"{lw}{color} {channel} {x:.2f} {H - top - height:.2f} {width:.2f} {height:.2f} re {op}")

    def text(self, x: float, top: float, text, size=9.0, font="R", color=INK):
        self.ops.append(f"BT /{font} {size:.2f} Tf {color} rg {x:.2f} {H - top:.2f} Td {encoded(text)} Tj ET")


class Layout:
    def __init__(self, doc: dict):
        self.pages = []
        self.doc = doc
        self.case = doc["case"]
        self.new_page("Claim Reconciliation Schedule", cover=True)

    def new_page(self, heading: str, cover=False):
        self.page = p = Page()
        self.pages.append(p)
        p.rect(0, 0, W, 74, NAVY)
        p.rect(0, 0, 7, 74, "0.14 0.73 0.61")
        p.text(LEFT, 20, f"{self.case['case_number']}   /   Form CWU-1", 9.5, "B", WHITE)
        badge = {
            "demo": "SYNTHETIC DEMO - NOT FOR FILING",
            "fixture": "OFFLINE FIXTURE",
            "rpc": "TECHNICAL EVIDENCE ANNEX",
        }[self.doc["dataset"]]
        bw = text_width(badge, "B", 8.5)
        p.text(RIGHT - bw, 20, badge, 8.5, "B", "1 0.82 0.45" if self.doc["dataset"] == "demo" else WHITE)
        p.text(LEFT, 35, self.case["company"], 9.0, "R", "0.80 0.88 0.90")
        p.text(LEFT, 57, heading, 17.0, "B", WHITE)
        self.y = 90.0
        if cover:
            if self.doc["dataset"] == "demo":
                p.rect(LEFT, self.y - 10, CONTENT_W, 18, WARN, stroke=True)
                p.text(
                    LEFT + 6,
                    self.y + 2,
                    "SYNTHETIC DEMO BUNDLE: synthetic addresses, balances, and receipts for verification testing only.",
                    8.0,
                    "B",
                    WARN,
                )
                self.y += 16.0
            notice = (
                "Read-only supporting technical annex. Neither legal advice nor a substitute for statutory Form CWU-1 (Reg. 8). "
                "Claims are stated in exact token units per asset. Admissibility (including post-incident acquisitions), valuation "
                "date, any residual value deduction for de-pegged tokens (Fantom Foundation Ltd v Multichain Foundation Ltd "
                "[2024] SGHC 173), and official SGD conversion are determined exclusively by the Joint and Several Liquidators."
            )
            self.paragraph(notice, size=7.8, font="R", color=MUTED)
            self.y += 3.0

    def room(self, height: float, heading="Evidence Details   /   continued"):
        if self.y + height > LIMIT:
            self.new_page(heading)

    def write(self, text, size=8.8, font="R", color=INK, indent=0.0):
        self.room(size + 3.5)
        self.page.text(LEFT + indent, self.y, text, size, font, color)
        self.y += size + 3.5

    def paragraph(self, text, size=8.5, font="R", color=INK, indent=0.0):
        for line in wrap_lines(text, font, size, CONTENT_W - indent):
            self.write(line, size=size, font=font, color=color, indent=indent)

    def section(self, text: str):
        self.room(34.0)
        self.page.rect(LEFT, self.y - 8, CONTENT_W, 19, PALE)
        self.page.text(LEFT + 7, self.y + 5, text, 10.0, "B", TEAL)
        self.y += 22.0

    def field(self, label: str, value):
        self.room(24.0)
        self.write(label, 7.6, "B", MUTED)
        self.paragraph(str(value), size=8.8, font="R", color=INK, indent=6.0)
        self.y += 1.5

    def mono_line(self, label: str, value: str):
        """Render a full hexadecimal identifier on its own Courier line without explorer link."""
        self.room(25.0)
        self.write(label, 7.6, "B", MUTED)
        if text_width(value, "M", 9.0) > CONTENT_W - 6.0:
            raise ValueError("Identifier overflows single Courier line")
        self.write(value, 9.0, "M", INK, indent=6.0)
        self.y += 1.5

    def identifier(self, label: str, value: str, chain: str, kind="address", display_chain=None):
        """Render a 42-char address or 66-char hash on its own clickable Courier line."""
        shown = _display_addr(value) if kind == "address" else value
        self.room(26.0)
        self.write(f"{label}   /   {display_chain or chain}", 7.6, "B", MUTED)
        y = self.y
        if text_width(shown, "M", 9.2) > CONTENT_W - 6.0:
            raise ValueError("Identifier overflows single Courier line")
        self.write(shown, 9.2, "M", TEAL, indent=6.0)
        url = CHAINS[chain]["explorer"] + "/" + kind + "/" + shown
        w = text_width(shown, "M", 9.2)
        self.page.links.append((LEFT + 6.0, H - y - 2.5, LEFT + 6.0 + w, H - y + 9.5, url))
        self.y += 1.5

    def snap_label(self, chain: str, key: str) -> str:
        if key == HEAD_KEY:
            tag = self.doc["evidence"]["networks"][chain].get("head_tag", "head")
            return f"HEAD ({tag})"
        return key

    def cover(self):
        evidence = self.doc["evidence"]
        lines = self.doc["lines"]
        rec = self.doc["reconciliation"]

        self.identifier(
            "Claimant wallet (EIP-55)",
            self.doc["scope"]["address"],
            self.doc["scope"]["chains"][0],
            display_chain=", ".join(self.doc["scope"]["chains"]),
        )

        self.section("Reconciliation Summary by Mode (Non-Additive)")
        self.paragraph(
            "Mode 1 (held Multichain representation tokens) and Mode 2 (unsettled outbound bridge transactions) "
            "are reported separately and never added together. Snapshots across dates are never summed.",
            size=8.0,
            color=MUTED,
        )
        self.y += 2.0
        self.write("Mode 1 positions at WUO / Head:", 8.6, "B", NAVY)
        if not rec["mode1_positions"]:
            self.write("None detected in the queried scope.", 8.2, "R", MUTED, indent=8.0)
        for p in rec["mode1_positions"]:
            cats = ", ".join(f"{k}: {v}" for k, v in p["by_provenance"].items()) or "no supplied receipts"
            utag = " (user-supplied)" if p.get("user_token") else ""
            self.paragraph(
                f"{p['symbol']}{utag} on {p['chain']}: {p['reference_units']} {p['symbol']} at {p['reference_snapshot']}  "
                f"[{cats}]  |  D1 check: {p['d1_check']}  |  {p['reference_snapshot']} check: {p['reference_check']}  "
                f"|  reserve: {p['redemption']}",
                size=8.0,
                font="R",
                indent=8.0,
            )

        self.y += 1.5
        self.write("Mode 2 unsettled outbound bridges (verified in range):", 8.6, "B", NAVY)
        if not rec["mode2_outbound"]:
            self.write("None counted.", 8.2, "R", MUTED, indent=8.0)
        for m2 in rec["mode2_outbound"]:
            st = ", ".join(f"{k}: {v}" for k, v in m2["by_status"].items())
            self.paragraph(
                f"{m2['symbol']} from {m2['chain']}: {m2['units']} {m2['symbol']}  [{st}]",
                size=8.0,
                font="R",
                indent=8.0,
            )
        if rec.get("mode2_unverified"):
            self.y += 1.0
            self.write("Mode 2 destination-unverified bridges (excluded from unsettled total):", 8.2, "B", WARN)
            for u2 in rec["mode2_unverified"]:
                self.paragraph(
                    f"{u2['symbol']} from {u2['chain']}: {u2['units']} {u2['symbol']}  [DEST_UNVERIFIED]",
                    size=8.0,
                    font="R",
                    color=WARN,
                    indent=8.0,
                )

        for lk in rec["linked_settlements"]:
            self.paragraph(
                f"Cross-mode deduped link: {lk['source_line']} ({lk['units']} {lk['symbol']} from {lk['source_chain']}) "
                f"settled in representation token on {lk['destination_chain']} -> counted once in {lk['linked_exposure']} (Mode 1), 0 in Mode 2.",
                size=8.0,
                font="B",
                color=TEAL,
                indent=8.0,
            )

        self.y += 3.0
        self.section("Line Schedule (Exposures and Exclusions)")
        if not lines:
            self.write("No qualifying exposure or excluded event detected in the supplied scope.", 8.8, "B", WARN)
        for line in lines:
            mode = {0: "Excluded", 1: "Mode 1", 2: "Mode 2"}[line["mode"]]
            linked = f"  -> linked {line['linked_exposure']}" if line.get("linked_exposure") else ""
            sources = f"  <- settled from {', '.join(line['settled_sources'])}" if line.get("settled_sources") else ""
            self.room(22.0, "Claim Reconciliation Schedule   /   continued")
            row = (
                f"{line['id']} | {mode} | {line['chain']} | {line['units']} {line['symbol']} | "
                f"{line['provenance']} | {line['status']} | {line['proof']}{linked}{sources}"
            )
            self.paragraph(
                row,
                size=7.6 if len(row) > 105 else 8.1,
                font="B" if line["mode"] in (1, 2) else "R",
                color=NAVY if line["mode"] in (1, 2) else MUTED,
            )

        if any("declared_usd" in p for p in rec["mode1_positions"] + rec["mode2_outbound"]):
            self.y += 2.0
            self.section("User-Declared USD Reference Rates (Optional, Separate from Unit Claim)")
            for p in rec["mode1_positions"]:
                if "declared_usd" in p:
                    u = p["declared_usd"]
                    self.paragraph(
                        f"Mode 1 ({p['reference_snapshot']}) {p['symbol']} on {p['chain']}: {p['reference_units']} x "
                        f"{u['rate']} USD ({u['source']}) = {u['value']} USD",
                        size=8.0,
                        indent=8.0,
                    )
            for m2 in rec["mode2_outbound"]:
                if "declared_usd" in m2:
                    u = m2["declared_usd"]
                    self.paragraph(
                        f"Mode 2 {m2['symbol']} from {m2['chain']}: {m2['units']} x "
                        f"{u['rate']} USD ({u['source']}) = {u['value']} USD",
                        size=8.0,
                        indent=8.0,
                    )
            self.paragraph(
                "Mode 1 and Mode 2 USD declarations are never summed. Applicable rates, valuation dates, and any residual "
                "value deduction under [2024] SGHC 173 rest solely with the Liquidators.",
                size=7.6,
                color=MUTED,
                indent=8.0,
            )

        self.y += 2.0
        self.section("Coverage Report and Wallet Control (EIP-191)")
        for name, net in sorted(evidence["networks"].items()):
            rows = [r for r in evidence["positions"] if r["chain"] == name]
            reg_count = sum(not r.get("user_token") for r in rows)
            user_count = sum(bool(r.get("user_token")) for r in rows)
            tok_desc = f"{reg_count} registered bridge tokens" + (
                f", {user_count} user-supplied" if user_count else ""
            )
            total_slots = len(rows) * len(net["blocks"])
            read = sum(v.isdecimal() for r in rows for v in r["balances"].values())
            tag_used = net.get("head_tag", "finalized")
            labels = [
                f"{k if k != HEAD_KEY else tag_used}:{net['blocks'][k].get('number', 'UNREAD')}"
                for k in SNAPSHOTS
                if k in net["blocks"]
            ]
            self.paragraph(
                f"{name} (chain {net['chain_id']}, status {net['status']}, head tag '{tag_used}'): "
                f"{tok_desc}, {read}/{total_slots} balance reads  |  "
                + "  /  ".join(labels),
                size=8.0,
                font="R",
            )
        issues = list(problems(evidence, lines))
        archive = sum(code == "UNREAD_ARCHIVE_STATE" for _, code in issues)
        self.write(
            f"{len(evidence['receipts'])} receipts examined  |  {len(evidence['searches'])} destination range scans  "
            f"|  {len(issues)} read errors  |  UNREAD_ARCHIVE_STATE: {archive}",
            8.2,
            "B",
            WARN if issues else TEAL,
        )
        self.paragraph(
            "Absence of detection does not imply absence of a claim (absence de detection != absence de creance). "
            "Unread states are reported explicitly and are never converted to 0.",
            size=7.9,
            font="B" if issues else "R",
            color=WARN if issues else MUTED,
        )
        self.y += 2.0
        control = self.doc["wallet_control"]
        verdict = control["verdict"]
        self.write(
            f"Evidence of Current Wallet Control (EIP-191 personal_sign): {verdict}",
            8.8,
            "B",
            TEAL if verdict == "SIG_VALID" else WARN,
        )
        self.paragraph(
            "Sign wallet_control.message externally in your own wallet and pass --signed-attestation. "
            "EOA signatures only (ERC-1271 smart-contract wallets are out of scope in V1). Current control does not prove historical custody.",
            size=7.8,
            color=MUTED,
        )

    def cards(self):
        if not self.doc["lines"]:
            return
        self.new_page("Individual Evidence Sheets")
        for idx, line in enumerate(self.doc["lines"]):
            if idx > 0:
                self.room(210.0, "Individual Evidence Sheets   /   continued")
                self.y += 4.0
            name = line["chain"]
            mode = {0: "Excluded", 1: "Mode 1", 2: "Mode 2"}[line["mode"]]
            self.section(f"{line['id']}   /   {mode}   /   {line['symbol']} on {name} (chain {line['chain_id']})")
            self.field(
                "Asset, exact units, and base units",
                f"{line['units']} {line['symbol']}   (raw uint256: {line['amount_raw']}, decimals: {line['decimals']})",
            )
            window = line.get("period") or (self.snap_label(name, line["snapshot"]) if line.get("snapshot") else "")
            self.field(
                "Classification, status, and proof",
                "  /  ".join(x for x in (line["provenance"], line["status"], line["proof"], window) if x),
            )
            if line["mode"] == 0 and line["status"] in EXCLUSION_NOTES:
                self.paragraph(EXCLUSION_NOTES[line["status"]], size=8.0, color=MUTED, indent=6.0)
            if line["proof"] == "UNATTRIBUTED_MINIMUM":
                self.paragraph(
                    "Snapshot balance minus documented incoming receipts up to that block height. Minimum unexplained balance.",
                    size=8.0,
                    color=MUTED,
                    indent=6.0,
                )
            if line.get("extra_token_hint"):
                self.field("Suggested --extra-token flag", line["extra_token_hint"])
            if line.get("linked_exposure"):
                self.field("Cross-mode deduplication link", f"Counted once in {line['linked_exposure']} (Mode 1); excluded from Mode 2.")
            if line.get("settled_sources"):
                self.field("Settled outbound bridge reference", ", ".join(line["settled_sources"]))

            self.identifier("Token contract" + (" (user-supplied)" if line["user_token"] else ""), line["token"], name)
            if "tx_hash" in line:
                self.field(
                    "Receipt timestamp, block number, and log index",
                    f"{line['timestamp_utc']}   /   block {line['block']['number']}   /   logIndex {line['log_index']}",
                )
                self.identifier("Transaction hash", line["tx_hash"], name, "tx")
                self.identifier("Block hash", line["block"]["hash"], name, "block")
                self.identifier("Log emitter", line["emitter"], name)
                self.identifier("Sender", line["sender"], name)
                if line["receiver"].startswith("0x") and len(line["receiver"]) == 42:
                    self.identifier("Receiver", line["receiver"], name)
                else:
                    self.field("Receiver (non-address string)", line["receiver"])
            if "balances" in line:
                parts = []
                for key in SNAPSHOTS:
                    if key in line["balances"]:
                        val = line["balances"][key]
                        fmt = units(val, line["decimals"]) if val.isdecimal() else val
                        parts.append(f"{self.snap_label(name, key)}: {fmt}")
                self.field("Non-additive position snapshots", "   |   ".join(parts))
            if "destination_chain_id" in line:
                self.field("Destination chain ID", line["destination_chain_id"])
            if line.get("lookup_key") and line["lookup_key"] != line.get("tx_hash"):
                self.mono_line("V7 swapoutID lookup key", line["lookup_key"])
            if "destination_tx" in line:
                dest = line["destination_chain"]
                self.identifier("Destination settlement transaction", line["destination_tx"], dest, "tx")
                self.identifier("Destination token contract", line["destination_token"], dest)
                self.field("Destination received base units", line["received_raw"])
            if "declared_usd" in line:
                pr = line["declared_usd"]
                self.field(
                    "Optional user-declared USD valuation ([2024] SGHC 173 reservation applies)",
                    f"{pr['value']} USD   (rate {pr['rate']} USD per {line['symbol']}, source: {pr['source']})",
                )

    def coverage_and_method(self):
        ev = self.doc["evidence"]
        ts = self.case["timestamps"]
        self.new_page("Coverage Detail and Statutory Reference Points")
        self.field("Court and proceeding", f"{self.case['court']}   /   {self.case['case_number']}")
        self.field("Statutory form", self.case["statutory_form"])
        self.field("Joint and Several Liquidators", self.case["liquidators"])
        self.field(
            "Statutory and technical cutoffs (UTC)",
            f"D0 disruption start: {ts['bridge_disruption_start_utc']}   |   "
            f"D1 Fantom MPC drain: {ts['fantom_mpc_drain_utc']}   |   "
            f"Winding-up commencement (IRDA s. 126(2)): {ts['winding_up_commencement_utc']}   |   "
            f"Winding-up order (WUO): {ts['winding_up_order_utc']}",
        )
        if "ethereum" in CHAINS:
            self.identifier(
                f"Fantom MPC drain reference tx (Ethereum block {self.case['drain_reference']['block']})",
                self.case["drain_reference"]["tx_hash"],
                "ethereum",
                "tx",
            )

        for name, net in sorted(ev["networks"].items()):
            tag_used = net.get("head_tag", "finalized")
            self.section(f"{name}   /   chain {net['chain_id']}   /   {net['status']}   /   head tag '{tag_used}'")
            for key in SNAPSHOTS:
                if key not in net["blocks"]:
                    continue
                block = net["blocks"][key]
                lbl = self.snap_label(name, key)
                if "error" in block:
                    self.field(lbl, block["error"])
                else:
                    self.identifier(
                        f"{lbl}   /   block {block['number']}   /   {utc(block['timestamp'])}",
                        block["hash"],
                        name,
                        "block",
                    )
            for pos in ev["positions"]:
                if pos["chain"] != name:
                    continue
                self.identifier(f"{pos['symbol']}   /   reserve {pos['redemption']}", pos["token"], name)
                snaps = []
                for key in SNAPSHOTS:
                    if key in pos["balances"]:
                        raw = pos["balances"][key]
                        val = units(raw, pos["decimals"]) if raw.isdecimal() else raw
                        snaps.append(f"{self.snap_label(name, key)}: {val}")
                self.paragraph("   |   ".join(snaps), size=8.0, font="R", color=MUTED, indent=6.0)
                if pos.get("underlying", ZERO) != ZERO:
                    self.identifier(f"Underlying contract (reserve raw: {pos.get('reserve_raw', 'n/a')})", pos["underlying"], name)

        if ev["receipts"] or ev["searches"]:
            self.section("Examined Receipts and Indexed Destination Scans")
            for row in ev["receipts"]:
                self.identifier(f"Receipt   /   {row['status']}", row["tx_hash"], row["chain"], "tx")
            for s in ev["searches"]:
                self.mono_line(
                    f"eth_getLogs {s['chain']} blocks {s['start']}..{s['end']}   /   {s['status']}   /   key",
                    s["key"],
                )

    def render(self, sha: str) -> list:
        self.cover()
        self.cards()
        self.coverage_and_method()
        total = len(self.pages)
        for number, p in enumerate(self.pages, 1):
            p.rect(LEFT, 788, CONTENT_W, 0.8, PALE)
            left_tag = self.doc["claim_ref"]
            if self.doc["dataset"] == "demo":
                left_tag += "   |   SYNTHETIC DEMO - NOT FOR FILING"
            p.text(LEFT, 803, left_tag, 8.2, "B", WARN if self.doc["dataset"] == "demo" else TEAL)
            pg = f"Page {number} of {total}"
            p.text(RIGHT - text_width(pg, "B", 8.2), 803, pg, 8.2, "B", MUTED)
            p.text(LEFT, 817, "Manifest SHA-256  " + sha, 7.8, "M", MUTED)
        return self.pages


def render_pdf(bundle: dict) -> bytes:
    doc, sha = bundle["manifest"], bundle["sha256"]
    pages = Layout(doc).render(sha)
    objects = [b"<< /Type /Catalog /Pages 2 0 R >>", b""]

    def add(data) -> int:
        objects.append(data.encode("ascii") if isinstance(data, str) else data)
        return len(objects)

    fonts = []
    for alias, face in (("R", "Helvetica"), ("B", "Helvetica-Bold"), ("M", "Courier")):
        obj = add(f"<< /Type /Font /Subtype /Type1 /BaseFont /{face} /Encoding /WinAnsiEncoding >>")
        fonts.append(f"/{alias} {obj} 0 R")

    kids = []
    for page in pages:
        annotations = []
        for x1, y1, x2, y2, url in page.links:
            obj = add(
                f"<< /Type /Annot /Subtype /Link /Rect [{x1:.2f} {y1:.2f} {x2:.2f} {y2:.2f}] "
                f"/Border [0 0 0] /A << /Type /Action /S /URI /URI {encoded(url)} >> >>"
            )
            annotations.append(f"{obj} 0 R")
        stream = ("\n".join(page.ops) + "\n").encode("ascii")
        content = add(f"<< /Length {len(stream)} >>\nstream\n".encode("ascii") + stream + b"endstream")
        annots_entry = f" /Annots [{' '.join(annotations)}]" if annotations else ""
        page_id = add(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {W:.2f} {H:.2f}] "
            f"/Resources << /Font << {' '.join(fonts)} >> >> /Contents {content} 0 R{annots_entry} >>"
        )
        kids.append(f"{page_id} 0 R")

    objects[1] = f"<< /Type /Pages /Count {len(kids)} /Kids [{' '.join(kids)}] >>".encode("ascii")
    timestamp = max(
        (
            b.get("timestamp", 0)
            for n in doc["evidence"]["networks"].values()
            for b in n["blocks"].values()
            if isinstance(b, dict)
        ),
        default=0,
    )
    date = datetime.fromtimestamp(timestamp, timezone.utc).strftime("D:%Y%m%d%H%M%SZ")
    title = f"Technical Evidence Annex {doc['case']['case_number']} {doc['claim_ref']}"
    info = add(
        f"<< /Title {encoded(title)} /Producer {encoded('multichain-claim-evidence')} "
        f"/CreationDate {encoded(date)} /ModDate {encoded(date)} >>"
    )

    data = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    refs = ["0000000000 65535 f\r\n"]
    for number, obj in enumerate(objects, 1):
        refs.append(f"{len(data):010d} 00000 n\r\n")
        data.extend(f"{number} 0 obj\n".encode("ascii") + obj + b"\nendobj\n")
    start = len(data)
    ident = sha[:32].upper()
    data.extend(
        (
            f"xref\n0 {len(refs)}\n"
            + "".join(refs)
            + f"trailer\n<< /Size {len(refs)} /Root 1 0 R /Info {info} 0 R "
            f"/ID [<{ident}> <{ident}>] >>\nstartxref\n{start}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(data)
