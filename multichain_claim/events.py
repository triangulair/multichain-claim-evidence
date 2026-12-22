"""Strict bounded decoding of Multichain V4/V6/V7 and ERC-20 indexed event layouts."""
import re

from .crypto import keccak256
from .registry import ZERO, hash32
from .rpc import quantity


def topic(signature: str) -> str:
    return "0x" + keccak256(signature.encode("ascii")).hex()


TRANSFER = topic("Transfer(address,address,uint256)")
V4 = topic("LogSwapout(address,address,uint256)")
V6 = topic("LogAnySwapOut(address,address,address,uint256,uint256,uint256)")
V6_TEXT = topic("LogAnySwapOut(address,address,string,uint256,uint256,uint256)")
V7 = topic("LogAnySwapOut(bytes32,address,address,string,uint256,uint256,uint256)")
V7_SHORT = topic("LogAnySwapOut(bytes32,address,address,string,uint256,uint256)")
IN4 = topic("LogSwapin(bytes32,address,uint256)")
IN6 = topic("LogAnySwapIn(bytes32,address,address,uint256,uint256,uint256)")
IN7 = topic("LogAnySwapIn(string,bytes32,address,address,uint256,uint256)")
INCOMING = (IN4, IN6, IN7)
ROLES = {
    V4: "router_v4",
    IN4: "router_v4",
    V6: "router_v6",
    V6_TEXT: "router_v6",
    IN6: "router_v6",
    V7: "router_v7",
    V7_SHORT: "router_v7",
    IN7: "router_v7",
}


def address_word(word: str) -> str:
    if not word.startswith("0x" + "0" * 24):
        raise ValueError("Non-canonical indexed address")
    return "0x" + word[-40:]


def _words(raw, count: int, dynamic: bool):
    if not isinstance(raw, str) or len(raw) > 2 + 64 * (count + 1 + 128):
        raise ValueError("Excessive event data")
    if not re.fullmatch(r"0x(?:[a-fA-F0-9]{64})*", raw):
        raise ValueError("Misaligned event data")
    data = bytes.fromhex(raw[2:])
    head = count * 32
    if len(data) < head or (not dynamic and len(data) != head):
        raise ValueError("Invalid event size")
    words = [int.from_bytes(data[i:i + 32], "big") for i in range(0, head, 32)]
    if not dynamic:
        return words, None
    if words[0] != head or len(data) < head + 32:
        raise ValueError("Invalid ABI offset")
    length = int.from_bytes(data[head:head + 32], "big")
    tail = data[head + 32:]
    if length > 4096 or len(tail) != ((length + 31) // 32) * 32 or any(tail[length:]):
        raise ValueError("Invalid ABI string length or padding")
    value = tail[:length].decode("utf-8")
    if re.fullmatch(r"0x[0-9a-fA-F]{40}", value):
        value = value.lower()
    elif not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.:_-]{0,127}", value):
        value = "REDACTED_RECEIVER"
    return words[1:], value


def decode_log(log: dict, chain_id: int, registry):
    if log.get("removed") or not log.get("topics"):
        return None
    emitter = log["address"].lower()
    if not re.fullmatch(r"0x[0-9a-f]{40}", emitter):
        raise ValueError("Invalid emitter")
    sig = log["topics"][0].lower()
    role = registry.get(chain_id, emitter).get("role")
    if sig == TRANSFER and role != "bridge_token":
        if len(log["topics"]) != 3:
            return None
        sender, receiver = [address_word(hash32(t)) for t in log["topics"][1:]]
        if (
            sender != ZERO
            and registry.get(chain_id, receiver).get("role") != "mpc_vault"
            and registry.get(chain_id, sender).get("role") != "bridge_token"
        ):
            return None
    if sig != TRANSFER and (sig not in ROLES or role not in ("bridge_token", ROLES[sig])):
        return None
    args = [hash32(t) for t in log["topics"][1:]]
    if len(args) != (2 if sig in (TRANSFER, V4, V6_TEXT, IN4) else 3):
        raise ValueError("Invalid topic count")
    count = {
        TRANSFER: 1,
        V4: 1,
        IN4: 1,
        V6: 3,
        V6_TEXT: 4,
        V7: 4,
        V7_SHORT: 3,
        IN6: 3,
        IN7: 3,
    }[sig]
    words, text = _words(log["data"], count, sig in (V6_TEXT, V7, V7_SHORT, IN7))
    base = dict(log_index=quantity(log["logIndex"]), emitter=emitter, amount=str(words[0]))
    if sig in (TRANSFER, V4):
        return dict(
            base,
            kind="transfer" if sig == TRANSFER else "v4",
            token=emitter,
            sender=address_word(args[0]),
            receiver=address_word(args[1]),
        )
    if sig in INCOMING:
        if sig == IN6 and words[2] != chain_id:
            raise ValueError("Wrong destination chain")
        return dict(
            base,
            kind="in",
            key=args[0],
            receiver=address_word(args[-1]),
            token=emitter if sig == IN4 else address_word(args[1]),
            source=None if sig == IN4 else str(words[1]),
        )
    if sig != V7_SHORT and words[1] != chain_id:
        raise ValueError("Wrong source chain")
    if not words[-1] or words[-1] == chain_id:
        raise ValueError("Invalid destination chain")
    if sig in (V7, V7_SHORT):
        return dict(
            base,
            kind="v7",
            variant="v7_short" if sig == V7_SHORT else "v7",
            key=args[0],
            token=address_word(args[1]),
            sender=address_word(args[2]),
            receiver=text,
            destination=str(words[-1]),
        )
    return dict(
        base,
        kind="v6",
        token=address_word(args[0]),
        sender=address_word(args[1]),
        receiver=text if sig == V6_TEXT else address_word(args[2]),
        destination=str(words[-1]),
    )
