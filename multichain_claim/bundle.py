"""Canonical manifest envelope, deterministic replay, and independent RPC verification."""
import hashlib
import json
from pathlib import Path
import re

from . import __version__
from .analyzer import analyze, prices, summarize_reconciliation
from .crypto import check_attestation, normalize_address
from .evidence import collect, problems
from .registry import CASE, REGISTRY_SHA256, Registry, ZERO, hash32, network
from .rpc import Pool, fixture_pools

DEMO = Path(__file__).resolve().parents[1] / "fixtures" / "demo_adversarial_cases.json"


def _unique(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("Duplicate JSON member")
        result[key] = value
    return result


def load(path):
    return json.loads(Path(path).read_text("utf-8"), object_pairs_hook=_unique)


def canonical(obj) -> bytes:
    return json.dumps(
        obj,
        sort_keys=True,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
    ).encode("utf-8")


def digest(obj) -> str:
    return hashlib.sha256(canonical(obj)).hexdigest()


def normalize_scope(
    address,
    chains,
    sources=(),
    destinations=(),
    ranges=(),
    extras=(),
    prices_input=(),
) -> dict:
    address = normalize_address(address)
    if address == ZERO:
        raise ValueError("Null claimant")
    names = {network(n) for n in chains}

    def pairs(items):
        return [list(i) for i in sorted({(network(n), hash32(h)) for n, h in items})]

    src, dest = pairs(sources), pairs(destinations)
    names.update(n for n, _ in src + dest)
    windows = set()
    for name, lo, hi in ranges:
        if type(lo) is not int or type(hi) is not int or not 0 <= lo <= hi < 2**64:
            raise ValueError("Invalid destination block range")
        windows.add((network(name), lo, hi))
        names.add(network(name))
    Registry(extras)
    for spec in extras:
        names.add(network(spec.split(":")[0]))
    declared = prices(prices_input)
    quotes = [f"{symbol}={p['rate']}@{p['source']}" for symbol, p in declared.items()]
    if not names:
        raise ValueError("No chains")
    return dict(
        address=address,
        chains=sorted(names),
        sources=src,
        destinations=dest,
        ranges=[list(w) for w in sorted(windows)],
        extras=sorted(extras),
        prices=sorted(quotes),
    )


def scope_from(data: dict) -> dict:
    return normalize_scope(
        data["address"],
        data["chains"],
        data["sources"],
        data["destinations"],
        data["ranges"],
        data["extras"],
        data["prices"],
    )


def attestation_text(address: str, ref: str) -> str:
    return (
        f"I control {address} for {CASE['case_number']}, reference {ref}. "
        "This statement authorizes no transaction."
    )


def assemble(scope: dict, evidence: dict, dataset: str, signed=None) -> dict:
    registry = Registry(scope["extras"])
    ref = "MC-" + digest([CASE, dataset, scope])[:20].upper()
    message = attestation_text(scope["address"], ref)
    verdict = check_attestation(scope["address"], message, signed)
    control = dict(message=message, verdict=verdict)
    if signed is not None:
        # Never serialize arbitrary untrusted strings or URLs into the manifest.
        control["signed"] = {}
        if (
            isinstance(signed, dict)
            and signed.get("message") == message
            and re.fullmatch(r"0x[0-9a-fA-F]{130}", str(signed.get("signature")))
        ):
            control["signed"] = dict(message=message, signature=signed["signature"])
    lines = analyze(scope, evidence, registry)
    reconciliation = summarize_reconciliation(lines, evidence, scope["prices"])
    return dict(
        version=1,
        tool_version=__version__,
        registry_sha256=REGISTRY_SHA256,
        dataset=dataset,
        case=CASE,
        claim_ref=ref,
        scope=scope,
        wallet_control=control,
        evidence=evidence,
        lines=lines,
        reconciliation=reconciliation,
        contracts={n: registry.contracts(n) for n in scope["chains"]},
    )


def envelope(manifest: dict) -> dict:
    return dict(manifest=manifest, sha256=digest(manifest))


def readers(scope: dict, urls: dict, fixture):
    if fixture is not None:
        return fixture_pools(fixture, scope["chains"])
    return {n: Pool(n, urls.get(n)) for n in scope["chains"]}


def build(scope: dict, urls: dict, fixture=None, signed=None, dataset="rpc") -> dict:
    pools = readers(scope, urls, fixture)
    evidence = collect(scope, pools, Registry(scope["extras"]))
    return envelope(assemble(scope, evidence, dataset, signed))


def demo() -> dict:
    fixture = load(DEMO)
    return build(
        scope_from(fixture["scope"]),
        {},
        fixture,
        signed=fixture.get("signed"),
        dataset="demo",
    )


def verify(bundle: dict, urls: dict, fixture_path=None, report=print) -> bool:
    def result(ok, label):
        report(("PASS " if ok else "FAIL ") + label)
        return ok

    manifest = bundle["manifest"]
    if not result(
        set(bundle) == {"manifest", "sha256"} and digest(manifest) == bundle["sha256"],
        "SHA-256",
    ):
        return False
    if not result(manifest.get("registry_sha256") == REGISTRY_SHA256, "registry SHA-256"):
        return False
    scope = scope_from(manifest["scope"])
    dataset = manifest["dataset"]
    if dataset not in ("demo", "rpc", "fixture"):
        return result(False, "dataset")
    if dataset == "demo":
        demo_data = load(DEMO)
        if scope != scope_from(demo_data["scope"]):
            return result(False, "demo scope")
    signed = manifest["wallet_control"].get("signed")
    evidence = manifest["evidence"]
    expected = assemble(scope, evidence, dataset, signed)
    if not result(canonical(expected) == canonical(manifest), "deterministic rules"):
        return False
    verdict = expected["wallet_control"]["verdict"]
    if not result(verdict != "SIG_INVALID", "EIP-191 " + verdict):
        return False
    fixture = None
    if fixture_path is not None:
        fixture = load(fixture_path)
    elif dataset == "demo":
        fixture = demo_data
    elif dataset == "fixture":
        return result(False, "supply --offline-fixtures")
    report("Replay source: " + ("offline transcript" if fixture is not None else "verifier RPC"))
    pools = readers(scope, urls, fixture)
    fresh = collect(scope, pools, Registry(scope["extras"]), frozen=evidence["networks"])
    actual = analyze(scope, fresh, Registry(scope["extras"]))
    ok = True
    ok &= result(set(fresh) == set(evidence), "evidence keys")
    for group, rows in fresh.items():
        ok &= result(group in evidence and canonical(rows) == canonical(evidence[group]), group)
    for index in range(max(len(actual), len(expected["lines"]))):
        ok &= result(actual[index:index + 1] == expected["lines"][index:index + 1], f"E-{index + 1:03d}")
    for label, code in problems(fresh, actual):
        ok &= result(False, label + " " + code)
    return result(bool(ok), "complete replay")
