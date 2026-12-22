"""Reconcile individual on-chain observations without FIFO assumptions or cross-mode double counting."""
from datetime import datetime, timezone
import re

from .evidence import HEAD_KEY
from .registry import BY_ID, CASE, CHAINS, SYMBOL, ZERO
from .rpc import origin

SNAPSHOTS = ("D1", "COMMENCEMENT", "WUO", HEAD_KEY)


def epoch(key: str) -> int:
    return int(datetime.fromisoformat(CASE["timestamps"][key].replace("Z", "+00:00")).timestamp())


D0 = epoch("bridge_disruption_start_utc")
D1 = epoch("fantom_mpc_drain_utc")


def utc(ts: int) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def units(raw, decimals: int) -> str:
    whole, part = divmod(int(raw), 10**decimals)
    if not part:
        return str(whole)
    return f"{whole}.{part:0{decimals}d}".rstrip("0")


def prices(specs) -> dict:
    result = {}
    for spec in specs:
        if "=" not in spec:
            raise ValueError("Invalid USD rate specification")
        symbol, value = spec.split("=", 1)
        rate, mark, source = value.partition("@")
        if "://" in source:
            source = origin(source)
        if (
            not re.fullmatch(SYMBOL, symbol)
            or symbol in result
            or not re.fullmatch(r"[0-9]{1,60}(?:\.[0-9]{1,60})?", rate)
            or (
                mark
                and "://" not in source
                and not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}", source)
            )
        ):
            raise ValueError("Invalid or duplicate USD rate")
        result[symbol] = dict(rate=rate, source=source or "user")
    return result


def value_usd(raw, decimals: int, price: dict) -> str:
    rate = price["rate"]
    scale = len(rate.partition(".")[2])
    return units(int(raw) * int(rate.replace(".", "")), decimals + scale)


def provenance(event: dict, timestamp: int):
    if timestamp >= D1:
        return "POST_INCIDENT_ACQUISITION", "AT_OR_AFTER_D1"
    kind = "BRIDGE_MINT" if event["sender"] == ZERO else "TRANSFER_IN"
    return "PRE_INCIDENT_" + kind, "BEFORE_D0" if timestamp < D0 else "D0_TO_D1"


def _outgoing(receipt: dict, wallet: str, registry, positions: dict):
    """Pair burns and router events individually so a local unwrap never suppresses a distinct bridge."""
    name = receipt["chain"]
    cid = CHAINS[name]["chain_id"]
    events = receipt["events"]
    outgoing = [
        e
        for e in events
        if e["kind"] in ("v4", "v6", "v7") and e["sender"] == wallet and int(e["amount"])
    ]
    burns = [
        e
        for e in events
        if e["kind"] == "transfer"
        and e["sender"] == wallet
        and e["receiver"] == ZERO
        and int(e["amount"])
        and (name, e["token"]) in positions
    ]
    suppressed_outgoing_ids = set()
    paired_outgoing_ids = set()

    total_burns_by_token = {}
    for b in burns:
        total_burns_by_token[b["token"]] = total_burns_by_token.get(b["token"], 0) + 1
    total_out_by_token = {}
    for o in outgoing:
        total_out_by_token[o["token"]] = total_out_by_token.get(o["token"], 0) + 1

    refunded_count_by_token = {}
    for burn in burns:
        tok = burn["token"]
        if burn.get("underlying_return", False):
            refunded_count_by_token[tok] = refunded_count_by_token.get(tok, 0) + 1
            remaining_unrefunded_burns = total_burns_by_token[tok] - refunded_count_by_token[tok]
            active_out = [
                o
                for o in outgoing
                if o["token"] == tok and id(o) not in suppressed_outgoing_ids
            ]
            if len(active_out) > remaining_unrefunded_burns:
                match = next(
                    (o for o in active_out if o["amount"] == burn["amount"]),
                    active_out[0],
                )
                suppressed_outgoing_ids.add(id(match))
            yield burn, "LOCAL_UNWRAP_NOT_BRIDGE"

    for burn in burns:
        if burn.get("underlying_return", False):
            continue
        tok = burn["token"]
        candidates = [
            o
            for o in outgoing
            if o["token"] == tok
            and id(o) not in suppressed_outgoing_ids
            and id(o) not in paired_outgoing_ids
        ]
        exact = next((o for o in candidates if o["amount"] == burn["amount"]), None)
        chosen = exact or (candidates[0] if candidates else None)
        if chosen is not None:
            paired_outgoing_ids.add(id(chosen))
        else:
            yield burn, "BURN_UNRESOLVED"

    active_outgoing = [o for o in outgoing if id(o) not in suppressed_outgoing_ids]
    paired_vault_out = set()
    for event in events:
        if event["kind"] != "transfer" or event["sender"] != wallet or not int(event["amount"]):
            continue
        if registry.get(cid, event["receiver"]).get("role") == "mpc_vault":
            match = next(
                (
                    o
                    for o in active_outgoing
                    if o["token"] == event["token"]
                    and o["amount"] == event["amount"]
                    and id(o) not in paired_vault_out
                ),
                None,
            )
            if match is not None:
                paired_vault_out.add(id(match))
            elif not any(o["token"] == event["token"] for o in active_outgoing):
                yield event, "MPC_TRANSFER_ONLY"

    for event in active_outgoing:
        yield event, "BRIDGE_OUT"


def destination(receipt: dict, event: dict, evidence: dict, candidates: set, ambiguous: bool):
    name = receipt["chain"]
    key = event.get("key", receipt["tx_hash"])
    dest = BY_ID.get(int(event.get("destination", "0")))
    if "destination" in event and not dest:
        return "DEST_UNVERIFIED", None

    def relevant(row):
        return row["chain"] != name and (not dest or row["chain"] == dest)

    searches = [s for s in evidence["searches"] if s["key"] == key and relevant(s)]
    matches = []
    for row in evidence["receipts"]:
        if not relevant(row) or row.get("status") != "SUCCESS":
            continue
        direct = (row["chain"], row["tx_hash"]) in candidates
        if not direct and not any(
            s["chain"] == row["chain"]
            and s["start"] <= row.get("block", {}).get("number", -1) <= s["end"]
            for s in searches
        ):
            continue
        for match in row["events"]:
            if (
                match["kind"] == "in"
                and match["key"] == key
                and match["source"] in (None, str(CHAINS[name]["chain_id"]))
                and match["receiver"] == event["receiver"]
                and int(match["amount"])
            ):
                matches.append((row, match))
    if matches and ambiguous:
        return "AMBIGUOUS_SOURCE_KEY", None
    if len(matches) == 1:
        return "SETTLED_EVENT", matches[0]
    if len(matches) > 1:
        return "AMBIGUOUS_DESTINATION", None
    if (
        dest
        and searches
        and all(s["status"] == "READ" for s in searches)
        and any(
            s.get("start_timestamp") is not None
            and s["start_timestamp"] <= receipt["block"]["timestamp"]
            for s in searches
        )
    ):
        return "NO_SETTLEMENT_IN_RANGE", None
    return "DEST_UNVERIFIED", None


def analyze(scope: dict, evidence: dict, registry):
    wallet = scope["address"]
    positions = {(p["chain"], p["token"]): p for p in evidence["positions"]}
    sources = {tuple(item) for item in scope["sources"]}
    candidates = sources | {tuple(item) for item in scope["destinations"]}
    rates = prices(scope["prices"])
    lines = []
    tx_lots = {}
    outgoing = []

    def make_line(name, token, amount, mode, category, status, proof, receipt=None, event=None):
        cid = CHAINS[name]["chain_id"]
        meta = registry.get(cid, token)
        decimals = meta.get("decimals")
        symbol = meta.get("symbol", "BASE_UNITS")
        underlying_sym = meta.get("underlying", symbol)
        line = dict(
            id=f"E-{len(lines) + 1:03d}",
            mode=mode,
            chain=name,
            chain_id=cid,
            token=token,
            symbol=symbol,
            underlying_symbol=underlying_sym,
            decimals=decimals,
            amount_raw=str(amount),
            units=units(amount, decimals or 0),
            provenance=category,
            status=status,
            proof=proof,
            user_token=meta.get("user_supplied", False),
        )
        if receipt:
            line.update(
                tx_hash=receipt["tx_hash"],
                block=receipt["block"],
                timestamp_utc=utc(receipt["block"]["timestamp"]),
                log_index=event["log_index"],
                emitter=event["emitter"],
                receiver=event["receiver"],
                sender=event["sender"],
            )
        if (mode == 1 or (mode == 2 and status == "NO_SETTLEMENT_IN_RANGE")) and symbol in rates and decimals is not None:
            price = rates[symbol]
            line["declared_usd"] = dict(price, value=value_usd(amount, decimals, price))
        lines.append(line)
        return line

    for receipt in evidence["receipts"]:
        name = receipt["chain"]
        if (name, receipt["tx_hash"]) in sources:
            outgoing.extend(
                (receipt, e, kind) for e, kind in _outgoing(receipt, wallet, registry, positions)
            )
        for event in receipt["events"]:
            key = (name, event["token"])
            if (
                key not in positions
                or event["kind"] != "transfer"
                or not int(event["amount"])
                or event["receiver"] != wallet
                or event["sender"] == wallet
            ):
                continue
            category, period = provenance(event, receipt["block"]["timestamp"])
            position = positions[key]
            line = make_line(
                *key,
                event["amount"],
                1,
                category,
                position["redemption"],
                "TRANSFER_RECEIPT",
                receipt,
                event,
            )
            line.update(period=period, balances=position["balances"])
            tx_lots.setdefault(key, []).append(line)

    # Check every snapshot chronologically without summing across snapshots:
    # later purchases cannot explain an earlier D1 balance, and an explained D1
    # balance cannot hide a later unexplained increase at COMMENCEMENT or WUO.
    for key, position in positions.items():
        balances = position["balances"]
        net_blocks = evidence["networks"][key[0]]["blocks"]
        unattributed_so_far = 0
        pos_m1 = list(tx_lots.get(key, []))
        for label in SNAPSHOTS:
            raw = balances.get(label, "")
            blk = net_blocks.get(label, {})
            if raw.isdecimal() and int(raw) > 0 and "number" in blk:
                height = blk["number"]
                documented = (
                    sum(
                        int(lot["amount_raw"])
                        for lot in tx_lots.get(key, [])
                        if lot["block"]["number"] <= height
                    )
                    + unattributed_so_far
                )
                if int(raw) > documented:
                    delta = int(raw) - documented
                    proof = "UNATTRIBUTED_MINIMUM" if documented else "BALANCE_ONLY"
                    line = make_line(
                        *key,
                        delta,
                        1,
                        "PROVENANCE_UNPROVEN_BY_TX",
                        position["redemption"],
                        proof,
                    )
                    line.update(balances=balances, snapshot=label)
                    pos_m1.append(line)
                    unattributed_so_far += delta

        # Cap Mode 1 lines at the reference snapshot balance (WUO if pinned, else head)
        # and exclude post-WUO lots so disposed or bridged funds are never double-counted.
        ref = "WUO" if "WUO" in balances else HEAD_KEY
        ref_val = balances.get(ref, "")
        ref_num = net_blocks.get(ref, {}).get("number")
        active_m1 = []
        for lot in pos_m1:
            is_post_ref = (
                ("block" in lot and ref_num is not None and lot["block"]["number"] > ref_num)
                or (lot.get("snapshot") == HEAD_KEY and ref == "WUO")
            )
            if is_post_ref:
                lot["mode"] = 0
                lot["status"] = "POST_REF_LOT"
                lot.pop("declared_usd", None)
            else:
                active_m1.append(lot)
        if ref_val.isdecimal() and active_m1:
            ref_int = int(ref_val)
            if sum(int(lot["amount_raw"]) for lot in active_m1) > ref_int:
                for lot in active_m1:
                    lot["mode"] = 0
                    lot["status"] = "EXCEEDS_REFERENCE_BALANCE"
                    lot.pop("declared_usd", None)
                if ref_int > 0:
                    cap_line = make_line(
                        *key,
                        ref_int,
                        1,
                        "PROVENANCE_UNPROVEN_BY_TX",
                        position["redemption"],
                        "REFERENCE_BALANCE_CAP",
                    )
                    cap_line.update(balances=balances, snapshot=ref)

    counts = {}
    for receipt, event, kind in outgoing:
        if kind == "BRIDGE_OUT":
            key = (receipt["chain"], event.get("key", receipt["tx_hash"]))
            counts[key] = counts.get(key, 0) + 1
    for receipt, event, kind in outgoing:
        name = receipt["chain"]
        key = event.get("key", receipt["tx_hash"])
        match = None
        mode, status, proof = 0, kind, "TRANSFER_ONLY"
        if kind == "BRIDGE_OUT":
            status, match = destination(
                receipt, event, evidence, candidates, counts[name, key] > 1
            )
            proof = event.get("variant", event["kind"]).upper() + "_RECEIPT"
            if not match and not status.startswith("AMBIGUOUS"):
                mode = 2
        line = make_line(
            name, event["token"], event["amount"], mode, kind, status, proof, receipt, event
        )
        if "destination" in event:
            line["destination_chain_id"] = event["destination"]
        if kind == "BRIDGE_OUT":
            line["lookup_key"] = key
        if match:
            dest, incoming = match
            line.update(
                destination_chain=dest["chain"],
                destination_tx=dest["tx_hash"],
                destination_log_index=incoming["log_index"],
                destination_token=incoming["token"],
                received_raw=incoming["amount"],
            )
            credits = [
                lot
                for lot in tx_lots.get((dest["chain"], incoming["token"]), [])
                if lot["mode"] == 1
                and lot.get("tx_hash") == dest["tx_hash"]
                and lot["amount_raw"] == incoming["amount"]
            ]
            if len(credits) == 1 and incoming["receiver"] == wallet:
                line.update(status="SETTLED_ANYTOKEN", linked_exposure=credits[0]["id"])
                credits[0].setdefault("settled_sources", []).append(line["id"])
            elif incoming["receiver"] == wallet and (dest["chain"], incoming["token"]) not in positions:
                minted = any(
                    ev["kind"] == "transfer"
                    and ev["token"] == incoming["token"]
                    and ev["sender"] == ZERO
                    and ev["receiver"] == wallet
                    and int(ev["amount"]) > 0
                    for ev in dest["events"]
                )
                if minted:
                    line.update(
                        status="SETTLED_UNREGISTERED_TOKEN",
                        extra_token_hint=f"{dest['chain']}:{incoming['token']}:SYMBOL:DECIMALS",
                    )
    return lines


def summarize_reconciliation(lines: list, evidence: dict, prices_input=()) -> dict:
    """Build non-additive Mode 1 / Mode 2 reconciliation totals and D1/WUO checks for analysts."""
    rates = prices(prices_input)
    lots_by_pos = {}
    all_pos_lots = {}
    for ln in lines:
        if ln["mode"] == 1:
            lots_by_pos.setdefault((ln["chain"], ln["token"]), []).append(ln)
            all_pos_lots.setdefault((ln["chain"], ln["token"]), []).append(ln)
        elif ln["status"] in ("EXCEEDS_REFERENCE_BALANCE", "POST_REF_LOT"):
            all_pos_lots.setdefault((ln["chain"], ln["token"]), []).append(ln)

    mode1 = []
    for pos in evidence["positions"]:
        key = (pos["chain"], pos["token"])
        pos_lines = lots_by_pos.get(key, [])
        raw_lots = all_pos_lots.get(key, [])
        bals = pos["balances"]
        has_nonzero = any(v.isdecimal() and int(v) > 0 for v in bals.values())
        has_unread = any(not v.isdecimal() for v in bals.values())
        if not pos_lines and not raw_lots and not has_nonzero and not has_unread:
            continue
        ref = "WUO" if "WUO" in bals else HEAD_KEY
        ref_val = bals.get(ref, "UNREAD_RPC_ERROR")
        dec = pos["decimals"]
        net_blocks = evidence["networks"][pos["chain"]]["blocks"]
        d1_val = bals.get("D1")
        d1_num = net_blocks.get("D1", {}).get("number")
        wuo_num = net_blocks.get(ref, {}).get("number")

        pre_d1_tx = sum(
            int(ln["amount_raw"])
            for ln in raw_lots
            if "block" in ln and d1_num is not None and ln["block"]["number"] <= d1_num
        )
        if d1_val is None:
            d1_check = "NO_D1_PIN"
        elif not d1_val.isdecimal():
            d1_check = d1_val
        elif pre_d1_tx == int(d1_val):
            d1_check = "CONSISTENT"
        elif pre_d1_tx < int(d1_val):
            d1_check = "UNATTRIBUTED_AT_D1"
        else:
            d1_check = "LOTS_EXCEED_D1_DISPOSALS_OMITTED"

        pre_ref_total = sum(
            int(ln["amount_raw"])
            for ln in raw_lots
            if ln["proof"] != "REFERENCE_BALANCE_CAP"
            and (
                ("block" in ln and (wuo_num is None or ln["block"]["number"] <= wuo_num))
                or ("block" not in ln and (ln.get("snapshot") != HEAD_KEY or ref == HEAD_KEY))
            )
        )
        if not ref_val.isdecimal():
            ref_check = ref_val
        elif pre_ref_total <= int(ref_val):
            ref_check = "CONSISTENT"
        else:
            ref_check = "LOTS_EXCEED_REF_DISPOSALS_OMITTED"

        by_cat = {}
        for ln in pos_lines:
            by_cat[ln["provenance"]] = by_cat.get(ln["provenance"], 0) + int(ln["amount_raw"])

        entry = dict(
            chain=pos["chain"],
            chain_id=CHAINS[pos["chain"]]["chain_id"],
            token=pos["token"],
            symbol=pos["symbol"],
            underlying_symbol=pos.get("underlying_symbol", pos["symbol"]),
            user_token=bool(pos.get("user_token", False)),
            decimals=dec,
            reference_snapshot=ref,
            reference_raw=ref_val if ref_val.isdecimal() else None,
            reference_units=units(ref_val, dec) if ref_val.isdecimal() else ref_val,
            balances={
                k: (units(v, dec) if v.isdecimal() else v)
                for k, v in bals.items()
            },
            balances_raw=dict(bals),
            by_provenance={k: units(v, dec) for k, v in sorted(by_cat.items())},
            d1_check=d1_check,
            reference_check=ref_check,
            redemption=pos["redemption"],
        )
        if pos["symbol"] in rates and ref_val.isdecimal():
            pr = rates[pos["symbol"]]
            entry["declared_usd"] = dict(pr, value=value_usd(ref_val, dec, pr))
        mode1.append(entry)

    def _agg_mode2(target_status: str, include_usd: bool) -> list:
        agg = {}
        for ln in lines:
            if ln["mode"] != 2 or ln["status"] != target_status:
                continue
            k = (ln["chain"], ln["token"])
            row = agg.setdefault(
                k,
                dict(
                    chain=ln["chain"],
                    chain_id=ln["chain_id"],
                    token=ln["token"],
                    symbol=ln["symbol"],
                    decimals=ln["decimals"],
                    amount_raw=0,
                    by_status={},
                ),
            )
            amt = int(ln["amount_raw"])
            row["amount_raw"] += amt
            row["by_status"][ln["status"]] = row["by_status"].get(ln["status"], 0) + amt
        items = []
        for k in sorted(agg):
            row = agg[k]
            dec = row["decimals"] or 0
            raw_str = str(row["amount_raw"])
            out = dict(
                chain=row["chain"],
                chain_id=row["chain_id"],
                token=row["token"],
                symbol=row["symbol"],
                decimals=row["decimals"],
                amount_raw=raw_str,
                units=units(raw_str, dec),
                by_status={st: units(v, dec) for st, v in sorted(row["by_status"].items())},
            )
            if include_usd and row["symbol"] in rates and row["decimals"] is not None:
                pr = rates[row["symbol"]]
                out["declared_usd"] = dict(pr, value=value_usd(raw_str, row["decimals"], pr))
            items.append(out)
        return items

    mode2 = _agg_mode2("NO_SETTLEMENT_IN_RANGE", include_usd=True)
    mode2_unverified = _agg_mode2("DEST_UNVERIFIED", include_usd=False)

    linked = [
        dict(
            source_line=ln["id"],
            linked_exposure=ln["linked_exposure"],
            source_chain=ln["chain"],
            destination_chain=ln["destination_chain"],
            symbol=ln["symbol"],
            units=ln["units"],
        )
        for ln in lines
        if ln.get("status") == "SETTLED_ANYTOKEN" and ln.get("linked_exposure")
    ]
    return dict(
        mode1_positions=mode1,
        mode2_outbound=mode2,
        mode2_unverified=mode2_unverified,
        linked_settlements=linked,
    )
