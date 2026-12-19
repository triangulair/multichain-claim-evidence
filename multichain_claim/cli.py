"""Command line interface (demo, build, verify, doctor) with strict credential scrubbing."""
import argparse
import csv
from pathlib import Path
import re
import sys
import time

from .analyzer import D1
from .bundle import build, canonical, demo, load, normalize_scope, verify
from .crypto import keccak256
from .csv_writer import write_csv
from .evidence import balance_call, problems
from .pdf_writer import render_pdf
from .registry import CHAINS, Registry, ZERO, network, transaction
from .rpc import Endpoint, Pool, RpcError, origin


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # Never echo credential-bearing URLs or malformed secrets on CLI errors.
        self.print_usage(sys.stderr)
        self.exit(2, "Invalid command or arguments. See --help.\n")


def parser() -> Parser:
    top = Parser(
        prog="multichain_claim.py",
        allow_abbrev=False,
        description=(
            "Read-only blockchain evidence annex builder and verifier for Form CWU-1, "
            "HC/CWU 134/2025 (Multichain Foundation Ltd., In Compulsory Liquidation)."
        ),
    )
    commands = top.add_subparsers(dest="command", required=True, parser_class=Parser)
    example = commands.add_parser("demo", help="run five synthetic adversarial cases offline")
    create = commands.add_parser("build", help="collect on-chain evidence for a public EVM address")
    check = commands.add_parser("verify", help="re-verify a canonical claim_evidence.json bundle")
    probe = commands.add_parser("doctor", help="probe each RPC endpoint separately")
    example.add_argument("--out", default=Path("./out"), type=Path)
    create.add_argument("--out", default=Path("./out"), type=Path)
    for cmd in (create, check, probe):
        cmd.add_argument("--rpc", action="append", default=[], metavar="CHAIN=URL")
    for cmd in (create, probe):
        cmd.add_argument("--chains", nargs="+", help="chain names or IDs, space or comma separated")
    for cmd in (create, check):
        cmd.add_argument("--offline-fixtures", type=Path, help="independent RPC transcript (no network)")
    check.add_argument("bundle", type=Path)
    create.add_argument("--address", required=True)
    create.add_argument("--signed-attestation", type=Path)
    create.add_argument("--tx", action="append", default=[], metavar="CHAIN:0xHASH")
    create.add_argument("--tx-file", action="append", default=[], type=Path)
    create.add_argument("--explorer-csv", action="append", default=[], metavar="[CHAIN:]FILE")
    create.add_argument("--dest-tx", "--destination-tx", action="append", default=[], metavar="CHAIN:0xHASH")
    create.add_argument(
        "--dest-range",
        "--destination-range",
        action="append",
        default=[],
        metavar="CHAIN:START:END",
    )
    create.add_argument("--extra-token", action="append", default=[], metavar="CHAIN:ADDR:SYMBOL:DECIMALS")
    create.add_argument("--usd-price", action="append", default=[], metavar="SYMBOL=PRICE[@SOURCE]")
    return top


def overrides(specs) -> dict:
    urls = {}
    for spec in specs:
        if "=" not in spec:
            raise ValueError("Invalid --rpc specification")
        name, url = spec.split("=", 1)
        origin(url)
        urls.setdefault(network(name), []).append(url)
    return urls


def selected(args, default) -> list:
    return sorted({network(n) for item in (args.chains or default) for n in item.split(",") if n.strip()})


def explorer(spec: str, chains: list):
    prefix, sep, path = spec.partition(":")
    name = network(prefix) if sep else chains[0] if len(chains) == 1 else ""
    with Path(path if sep else spec).open(encoding="utf-8-sig", newline="") as stream:
        for record in csv.DictReader(stream):
            row = {
                re.sub(r"[^a-z0-9]", "", key.lower()): (value or "").strip()
                for key, value in record.items()
                if key
            }
            tx = next(row[k] for k in ("txhash", "transactionhash", "hash", "txnhash") if k in row)
            chain = network(row.get("chain") or row.get("chainid") or row.get("network") or name)
            if sep and chain != name:
                raise ValueError("CSV chain mismatch")
            yield transaction(chain + ":" + tx)


def _parse_range(spec: str) -> tuple:
    """Accept both CHAIN:START:END and CHAIN:START-END."""
    parts = spec.split(":")
    if len(parts) == 3:
        name, start, end = parts
    elif len(parts) == 2 and "-" in parts[1]:
        name = parts[0]
        start, end = parts[1].split("-", 1)
    else:
        raise ValueError("Invalid --dest-range")
    return name, int(start, 0), int(end, 0)


def _parse_dest_tx(spec: str) -> list:
    """Accept CHAIN:0xDEST or 0xSOURCE=CHAIN:0xDEST."""
    if "=" in spec:
        _src, rest = spec.split("=", 1)
        return transaction(rest)
    return transaction(spec)


def inputs(args) -> dict:
    chains = selected(args, ["fantom", "ethereum"])
    txs = [transaction(spec) for spec in args.tx]
    for path in args.tx_file:
        for row in path.read_text("utf-8-sig").splitlines():
            item = row.partition("#")[0].strip()
            if item:
                txs.append(transaction(item))
    for spec in args.explorer_csv:
        txs.extend(explorer(spec, chains))
    ranges = [_parse_range(spec) for spec in args.dest_range]
    dests = [_parse_dest_tx(spec) for spec in args.dest_tx]
    return normalize_scope(
        args.address,
        chains,
        txs,
        dests,
        ranges,
        args.extra_token,
        args.usd_price,
    )


def export(folder: Path, bundle: dict):
    doc = bundle["manifest"]
    pdf = render_pdf(bundle)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "claim_evidence.json").write_bytes(canonical(bundle))
    (folder / "claim_evidence.pdf").write_bytes(pdf)
    write_csv(folder / "claim_lines.csv", bundle)
    print(doc["dataset"], doc["claim_ref"], "SHA-256", bundle["sha256"])
    for line in doc["lines"]:
        print(
            line["id"],
            "excluded" if not line["mode"] else "M" + str(line["mode"]),
            line["units"],
            line["symbol"],
            line["provenance"],
            line["status"],
        )
    print("EIP-191", doc["wallet_control"]["verdict"])
    if doc["wallet_control"]["verdict"] == "NOT_PROVIDED" and doc["dataset"] == "rpc":
        print("ATTESTATION_MESSAGE", doc["wallet_control"]["message"])
    for label, code in problems(doc["evidence"]):
        print("INCOMPLETE", label, code)


def before_drain(pool: Pool, head: dict) -> dict:
    pin = CHAINS[pool.name]["blocks"].get("D1")
    if pin:
        return pool.block(pin["number"], pin)
    if head["timestamp"] < D1:
        raise RpcError()
    low, high = 0, head["number"]
    while high - low > 1:
        mid = (low + high) // 2
        if pool.block(mid)["timestamp"] < D1:
            low = mid
        else:
            high = mid
    block = pool.block(low)
    if block["timestamp"] >= D1:
        raise RpcError()
    return block


def diagnose(name: str, url: str) -> bool:
    start = time.monotonic()
    pool = Pool(name, peers=[Endpoint(url)])
    head_tag = CHAINS[name]["head_tag"]
    cid, head, archive = "-", "-", "-"
    ok = False
    try:
        cid = str(pool.check())
        block = pool.block(head_tag)
        head = f"{head_tag}/{block['number']}"
        anchor = before_drain(pool, block)
        registry = Registry()
        tokens = registry.contracts(name, "bridge_token")
        if tokens:
            pool.call(tokens[0]["address"], balance_call(ZERO), anchor)
        else:
            router = registry.contracts(name, "router_v7")[0]["address"]
            pool.call(router, "0x" + keccak256(b"wNATIVE()")[:4].hex(), anchor)
        archive = f"READ/{anchor['number']}"
        ok = True
    except RpcError as exc:
        if cid == "-":
            cid = exc.code
        elif head == "-":
            head = exc.code
        else:
            archive = exc.code
    ms = round((time.monotonic() - start) * 1000)
    print(name, origin(url), cid, head, archive, ms, sep="\t")
    return ok


def main(argv=None) -> int:
    args = parser().parse_args(argv)
    try:
        if args.command == "demo":
            bundle = demo()
            export(args.out, bundle)
            return int(
                bundle["manifest"]["wallet_control"]["verdict"] == "SIG_INVALID"
                or bool(list(problems(bundle["manifest"]["evidence"])))
            )
        urls = overrides(args.rpc)
        if args.command == "doctor":
            print("chain\tpeer\tchainId\thead\tD1_eth_call\tms")
            healthy = {
                n: any([diagnose(n, u) for u in urls.get(n, CHAINS[n]["rpc"])])
                for n in selected(args, list(CHAINS))
            }
            return int(not all(healthy.values()))
        if args.command == "verify":
            return int(not verify(load(args.bundle), urls, args.offline_fixtures))
        scope = inputs(args)
        fixture = load(args.offline_fixtures) if args.offline_fixtures else None
        signed = load(args.signed_attestation) if args.signed_attestation else None
        if args.signed_attestation and not isinstance(signed, dict):
            signed = {}
        bundle = build(
            scope,
            urls,
            fixture,
            signed,
            "fixture" if args.offline_fixtures else "rpc",
        )
        export(args.out, bundle)
        return int(
            bundle["manifest"]["wallet_control"]["verdict"] == "SIG_INVALID"
            or bool(list(problems(bundle["manifest"]["evidence"])))
        )
    except (
        ValueError,
        KeyError,
        TypeError,
        IndexError,
        AttributeError,
        OSError,
        StopIteration,
        OverflowError,
        csv.Error,
        RpcError,
        RecursionError,
    ):
        print("FAIL Invalid input, evidence or file. Check --help and file formats.", file=sys.stderr)
        return 2
