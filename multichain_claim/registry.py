"""Trusted data-driven contract registry keyed by (chain_id, lowercase_address)."""
import hashlib
import json
from pathlib import Path
import re

from .crypto import normalize_address, strict_checksum_address

DATA = Path(__file__).parent / "data"
CASE = json.loads((DATA / "case.json").read_text("utf-8"))
CHAINS = json.loads((DATA / "registry.json").read_text("utf-8"))
REGISTRY_SHA256 = hashlib.sha256(
    json.dumps(CHAINS, sort_keys=True, separators=(",", ":")).encode("utf-8")
).hexdigest()
BY_ID = {v["chain_id"]: k for k, v in CHAINS.items()}
ZERO = "0x" + "0" * 40
SYMBOL = r"[A-Za-z][A-Za-z0-9._-]{0,23}"
HEAD_TAGS = ("finalized", "latest")

for _name, _cfg in CHAINS.items():
    if _cfg.get("head_tag") not in HEAD_TAGS:
        raise ValueError("Invalid head_tag on %s" % _name)


def network(value) -> str:
    name = str(value).strip().lower()
    if name in CHAINS:
        return name
    if name.isdecimal() and int(name) in BY_ID:
        return BY_ID[int(name)]
    raise ValueError("Unknown chain")


def hash32(value) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"0x[0-9A-Fa-f]{64}", value):
        raise ValueError("Expected 32-byte transaction or block hash")
    return value.lower()


def transaction(text: str) -> list:
    name, h = text.split(":")
    return [network(name), hash32(h)]


class Registry:
    def __init__(self, extras=()):
        self.index = {}
        for name, config in CHAINS.items():
            for contract in config["contracts"]:
                self._register(name, contract, strict=True)
        for extra in extras:
            name, address, symbol, decimals = extra.split(":")
            if not (
                re.fullmatch(SYMBOL, symbol)
                and re.fullmatch(r"[0-9]{1,3}", decimals)
                and 0 <= int(decimals) <= 36
            ):
                raise ValueError("Invalid extra token symbol or decimals")
            self._register(
                network(name),
                dict(
                    address=address,
                    role="bridge_token",
                    symbol=symbol,
                    decimals=int(decimals),
                    underlying=symbol,
                    user_supplied=True,
                ),
                strict=False,
            )

    def _register(self, name: str, contract: dict, strict: bool):
        addr = (
            strict_checksum_address(contract["address"])
            if strict
            else normalize_address(contract["address"])
        )
        key = (CHAINS[name]["chain_id"], addr)
        if key in self.index or key[1] == ZERO:
            raise ValueError("Duplicate or null contract")
        self.index[key] = dict(contract, address=key[1])

    def get(self, chain_id: int, address: str) -> dict:
        return self.index.get((chain_id, address.lower()), {})

    def contracts(self, name: str, role=None) -> list:
        cid = CHAINS[name]["chain_id"]
        return [
            v
            for (c_id, _), v in self.index.items()
            if c_id == cid and (not role or v["role"] == role)
        ]
