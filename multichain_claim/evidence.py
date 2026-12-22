"""Collect normalized, reproducible on-chain observations without making claim decisions."""
import hashlib
import json

from .events import INCOMING, decode_log
from .registry import BY_ID, CHAINS, ZERO, hash32
from .rpc import MISMATCH, REVERT, RPC_ERROR, RpcError, quantity

HEAD_KEY = "head"


def balance_call(owner: str) -> str:
    return "0x70a08231" + owner[2:].rjust(64, "0")


def snapshot(pool, token: dict, owner: str, blocks: dict) -> dict:
    row = dict(
        chain=pool.name,
        token=token["address"],
        symbol=token["symbol"],
        decimals=token["decimals"],
        underlying_symbol=token.get("underlying", token["symbol"]),
        user_token=bool(token.get("user_supplied", False)),
        balances={},
        redemption="UNREAD_RPC_ERROR",
        decimals_check="UNREAD_RPC_ERROR",
    )
    for label, block in blocks.items():
        try:
            if "error" in block:
                raise RpcError(block["error"])
            raw = pool.call(token["address"], balance_call(owner), block)
            row["balances"][label] = str(raw)
        except RpcError as exc:
            row["balances"][label] = exc.code

    block = blocks[HEAD_KEY]
    if "error" in block:
        row["redemption"] = block["error"]
        row["decimals_check"] = block["error"]
        return row
    try:
        dec = pool.call(token["address"], "0x313ce567", block)
        if dec > 255:
            raise RpcError()
        row["decimals_onchain"] = dec
        row["decimals_check"] = "MATCH" if dec == token["decimals"] else "UNREAD_DECIMALS_MISMATCH"
    except RpcError as exc:
        row["decimals_check"] = "UNREAD_RPC_ERROR" if exc.code == REVERT else exc.code
    try:
        try:
            value = pool.call(token["address"], "0x6f307dc3", block)
        except RpcError as exc:
            if exc.code != REVERT:
                raise
            row["redemption"] = "UNDERLYING_NOT_EXPOSED"
            return row
        if value >= 1 << 160:
            raise RpcError()
        row["underlying"] = f"0x{value:040x}"
        if not value:
            row["redemption"] = "NO_UNDERLYING"
        else:
            amount = pool.call(row["underlying"], balance_call(token["address"]), block)
            row["reserve_raw"] = str(amount)
            row["redemption"] = "POTENTIALLY_REDEEMABLE" if amount else "NO_RESERVE_OBSERVED"
    except RpcError as exc:
        row["redemption"] = "UNREAD_RPC_ERROR" if exc.code == REVERT else exc.code
    return row


def _check_returns(pool, block: dict, events: list):
    """Resolve whether individual burns returned the token's actual underlying asset."""
    burns_by_pair = {}
    for ev in events:
        if ev["kind"] == "transfer" and ev["receiver"] == ZERO and int(ev["amount"]):
            burns_by_pair.setdefault((ev["token"], ev["sender"]), []).append(ev)
    for (token, sender), burns in burns_by_pair.items():
        candidates = [
            e
            for e in events
            if e["kind"] == "transfer"
            and e["sender"] == token
            and e["receiver"] == sender
            and e["token"] != token
            and int(e["amount"])
        ]
        if not candidates:
            continue
        has_bridge = any(
            e["kind"] in ("v4", "v6", "v7") and e["token"] == token and e["sender"] == sender
            for e in events
        )
        underlying_addr = None
        if has_bridge:
            try:
                raw = pool.call(token, "0x6f307dc3", block)
            except RpcError as exc:
                if exc.code != REVERT:
                    raise
                raw = 0
            if raw >= 1 << 160:
                raise RpcError()
            underlying_addr = f"0x{raw:040x}" if raw else None
        pool_returns = [
            e["amount"]
            for e in candidates
            if not has_bridge or (underlying_addr and e["token"] == underlying_addr)
        ]
        for burn in burns:
            if burn["amount"] in pool_returns:
                pool_returns.remove(burn["amount"])
                burn["underlying_return"] = True
            elif pool_returns and not has_bridge:
                pool_returns.pop(0)
                burn["underlying_return"] = True


def read_receipt(pool, tx: str, registry) -> dict:
    row = dict(chain=pool.name, tx_hash=tx, events=[])
    try:
        block, success, logs = pool.receipt(tx)
        row.update(block=block, status="SUCCESS" if success else "REVERTED")
        if success:
            payloads = [
                (
                    quantity(lg["logIndex"]),
                    lg["address"].lower(),
                    [t.lower() for t in lg["topics"]],
                    lg["data"].lower(),
                )
                for lg in logs
            ]
            binary = json.dumps(sorted(payloads), separators=(",", ":")).encode("utf-8")
            row["logs_sha256"] = hashlib.sha256(binary).hexdigest()
            events = [decode_log(log, pool.cid, registry) for log in logs]
            events = sorted(filter(None, events), key=lambda e: e["log_index"])
            _check_returns(pool, block, events)
            row["events"] = events
    except RpcError as exc:
        row["status"] = RPC_ERROR if exc.code == REVERT else exc.code
    except (ValueError, KeyError, TypeError, AttributeError):
        row["status"] = "UNREAD_MALFORMED_LOG"
    return row


def _scan(pool, registry, key: str, start: int, end: int, receipts: dict):
    emitters = [c["address"] for c in registry.contracts(pool.name) if c["role"] != "mpc_vault"]
    for lo in range(start, end + 1, 2000):
        hi = min(end, lo + 1999)
        filters = dict(
            fromBlock=hex(lo),
            toBlock=hex(hi),
            address=emitters,
            topics=[list(INCOMING), key],
        )
        for log in pool.logs(filters):
            tx = hash32(log["transactionHash"])
            idx = quantity(log["logIndex"])
            identity = (pool.name, tx)
            if identity not in receipts:
                receipts[identity] = read_receipt(pool, tx, registry)
            receipt = receipts[identity]
            if receipt["status"] != "SUCCESS":
                raise RpcError()
            block = receipt["block"]
            if (
                not lo <= block["number"] <= hi
                or log.get("removed")
                or hash32(log["blockHash"]) != block["hash"]
                or quantity(log["blockNumber"]) != block["number"]
                or not any(
                    e["log_index"] == idx and e["kind"] == "in" and e["key"] == key
                    for e in receipt["events"]
                )
            ):
                raise RpcError(MISMATCH)


def collect(scope: dict, pools: dict, registry, frozen=None) -> dict:
    evidence = dict(networks={}, positions=[], receipts=[], searches=[])
    for name in scope["chains"]:
        pool = pools[name]
        head_tag = CHAINS[name]["head_tag"]
        blocks = {}
        chain = dict(chain_id=pool.cid, head_tag=head_tag, blocks=blocks)
        evidence["networks"][name] = chain
        try:
            pool.check()
            chain["status"] = "READ"
        except RpcError as exc:
            chain["status"] = exc.code
        pins = dict(CHAINS[name]["blocks"])
        pins[HEAD_KEY] = None
        if frozen is not None:
            saved = frozen[name]["blocks"][HEAD_KEY]
            if "error" not in saved:
                pins[HEAD_KEY] = saved
        for label, expected in pins.items():
            try:
                if label == HEAD_KEY and expected:
                    if (
                        type(expected["number"]) is not int
                        or expected["number"] > pool.block(head_tag)["number"]
                    ):
                        raise RpcError(MISMATCH)
                target = expected["number"] if expected else head_tag
                blocks[label] = pool.block(target, expected)
            except RpcError as exc:
                blocks[label] = {"error": exc.code}
        for token in sorted(registry.contracts(name, "bridge_token"), key=lambda t: t["address"]):
            evidence["positions"].append(snapshot(pool, token, scope["address"], blocks))

    receipts = {}
    for name, tx in scope["sources"] + scope["destinations"]:
        if (name, tx) not in receipts:
            receipts[name, tx] = read_receipt(pools[name], tx, registry)

    searches = set()
    for name, tx in scope["sources"]:
        for event in receipts[name, tx]["events"]:
            if event["kind"] not in ("v4", "v6", "v7") or event["sender"] != scope["address"]:
                continue
            for dest, start, end in scope["ranges"]:
                if dest == name or (
                    "destination" in event and BY_ID.get(int(event["destination"])) != dest
                ):
                    continue
                searches.add((dest, start, end, event.get("key", tx)))
    for dest, start, end, key in sorted(searches):
        search = dict(chain=dest, start=start, end=end, key=key, status="READ")
        try:
            head_block = evidence["networks"][dest]["blocks"][HEAD_KEY]
            if end > head_block.get("number", -1) and end > pools[dest].block("latest")["number"]:
                raise RpcError("UNREAD_FUTURE_RANGE")
            search["start_timestamp"] = pools[dest].block(start)["timestamp"]
            _scan(pools[dest], registry, key, start, end, receipts)
        except RpcError as exc:
            search["status"] = exc.code
        except (ValueError, KeyError, TypeError, AttributeError):
            search["status"] = RPC_ERROR
        evidence["searches"].append(search)
    evidence["receipts"] = [receipts[k] for k in sorted(receipts)]
    return evidence


def problems(evidence: dict, lines=()):
    for name, chain in evidence["networks"].items():
        if chain["status"] != "READ":
            yield name, chain["status"]
        for label, block in chain["blocks"].items():
            if "error" in block:
                yield f"{name} {label}", block["error"]
    for row in evidence["positions"]:
        for label, value in row["balances"].items():
            if not value.isdecimal():
                yield f"{row['chain']} {row['symbol']} {label}", value
        if row["redemption"].startswith("UNREAD"):
            yield f"{row['chain']} {row['symbol']} reserve", row["redemption"]
        if row.get("decimals_check", "MATCH") != "MATCH":
            yield f"{row['chain']} {row['symbol']} decimals", row["decimals_check"]
    for item in evidence["receipts"] + evidence["searches"]:
        if item["status"].startswith("UNREAD"):
            yield item["chain"] + " " + item.get("tx_hash", item.get("key", "")), item["status"]
    for line in lines:
        if line.get("status") == "SETTLED_UNREGISTERED_TOKEN":
            yield f"{line['id']} {line.get('destination_chain', '')} {line.get('destination_token', '')}", line["status"]
