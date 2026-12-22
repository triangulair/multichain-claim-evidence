"""Read-only JSON-RPC transport with per-peer chain/block binding and URL redaction."""
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from http.client import HTTPException
import json
import re
import time
from urllib import error, parse, request

from .registry import CHAINS, hash32

USER_AGENT = "multichain-claim-evidence/1.0 (+https://github.com/triangulair/multichain-claim-evidence)"
ARCHIVE = "UNREAD_ARCHIVE_STATE"
RPC_ERROR = "UNREAD_RPC_ERROR"
MISMATCH = "UNREAD_BLOCK_MISMATCH"
REVERT = "CALL_REVERTED"
METHODS = {
    "eth_chainId",
    "eth_getBlockByNumber",
    "eth_call",
    "eth_getTransactionReceipt",
    "eth_getLogs",
}
MAX_BYTES = 16 * 1024**2


class RpcError(Exception):
    def __init__(self, code=RPC_ERROR):
        self.code = code
        super().__init__(code)


def origin(url: str) -> str:
    try:
        parts = parse.urlsplit(url)
        host = parts.hostname
        if parts.scheme in ("http", "https") and host and re.fullmatch(r"[a-zA-Z0-9.:-]+", host):
            port = f":{parts.port}" if parts.port else ""
            formatted = f"[{host}]" if ":" in host else host
            return f"{parts.scheme}://{formatted}{port}"
    except ValueError:
        pass
    raise ValueError("Invalid RPC URL")


def classify_error(message) -> str:
    msg = str(message).lower()
    if re.search(
        r"missing trie|historical state|state (?:is )?(?:not available|unavailable)|"
        r"prun(?:ed|ing)|archive (?:node|state|data)|old state|no state available|"
        r"state .*not available|required historical|state data unavailable",
        msg,
    ):
        return ARCHIVE
    if "revert" in msg:
        return REVERT
    return RPC_ERROR


def retry_delay(value, attempt: int) -> float:
    if value:
        try:
            if value.strip().isdigit():
                return int(value)
            dt = parsedate_to_datetime(value)
            return max(0.0, (dt - datetime.now(timezone.utc)).total_seconds())
        except (ValueError, TypeError, OverflowError):
            pass
    return 0.4 * (2**attempt)


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class Endpoint:
    def __init__(self, url: str, min_interval: float = 0.22, timeout: float = 12.0):
        self.label = origin(url)
        self._url = url
        self.min_interval = min_interval
        self.timeout = timeout
        self.opener = request.build_opener(NoRedirect)
        self.next_request = 0.0

    def _post(self, payload: bytes, headers: dict):
        req = request.Request(self._url, payload, headers)
        try:
            with self.opener.open(req, timeout=self.timeout) as response:
                raw = response.read(MAX_BYTES + 1)
            return 200, raw, None
        except error.HTTPError as exc:
            code = exc.code
            retry_after = (exc.headers or {}).get("Retry-After")
            exc.close()
            return code, b"", retry_after

    def __call__(self, method: str, params: list):
        if method not in METHODS:
            raise RpcError()
        payload = json.dumps(dict(id=1, jsonrpc="2.0", method=method, params=params)).encode("utf-8")
        headers = {"User-Agent": USER_AGENT, "Content-Type": "application/json", "Accept": "application/json"}
        for attempt in range(3):
            time.sleep(max(0.0, self.next_request - time.monotonic()))
            self.next_request = time.monotonic() + self.min_interval
            try:
                status, raw, retry_after = self._post(payload, headers)
                if status == 429 or 500 <= status < 600:
                    if attempt < 2:
                        delay = retry_delay(retry_after, attempt)
                        self.next_request = time.monotonic() + delay
                        if delay <= 30:
                            continue
                    raise RpcError()
                if status < 200 or status >= 300:
                    raise RpcError()
                if len(raw) > MAX_BYTES:
                    raise RpcError()
                data = json.loads(raw)
                if not isinstance(data, dict) or data.get("id") != 1 or data.get("jsonrpc") != "2.0":
                    raise RpcError()
                if "error" in data and data["error"] is not None:
                    err_text = str(data["error"]).lower()
                    if attempt < 2 and any(k in err_text for k in ("rate limit", "too many requests")):
                        self.next_request = time.monotonic() + retry_delay(None, attempt)
                        continue
                    raise RpcError(classify_error(data["error"]))
                return data["result"]
            except RpcError:
                raise
            except (OSError, HTTPException, ValueError, TypeError, KeyError, RecursionError):
                raise RpcError() from None
        raise RpcError()


def quantity(value) -> int:
    if not isinstance(value, str) or not re.fullmatch(r"0x[0-9a-fA-F]{1,64}", value):
        raise RpcError()
    return int(value, 16)


def header(value) -> dict:
    try:
        block = dict(
            number=quantity(value["number"]),
            hash=hash32(value["hash"]),
            timestamp=quantity(value["timestamp"]),
        )
        if block["number"] >= 2**64 or block["timestamp"] > 253402300799:
            raise RpcError()
        return block
    except (ValueError, KeyError, TypeError):
        raise RpcError() from None


class Pool:
    """Bind eth_chainId and every pinned block hash to each individual RPC peer."""

    def __init__(self, name: str, urls=None, peers=None):
        self.name = name
        self.cid = CHAINS[name]["chain_id"]
        self.peers = peers if peers is not None else [Endpoint(u) for u in (urls or CHAINS[name]["rpc"])]
        self.checked = set()
        self.blocks = {}
        self.failed = {}

    def _bind(self, peer):
        if peer not in self.checked:
            if quantity(peer("eth_chainId", [])) != self.cid:
                raise RpcError("UNREAD_CHAIN_MISMATCH")
            self.checked.add(peer)

    def _block(self, peer, tag: str, expected=None) -> dict:
        key = (peer, tag)
        if key not in self.blocks:
            value = header(peer("eth_getBlockByNumber", [tag, False]))
            if tag.startswith("0x") and value["number"] != int(tag, 16):
                raise RpcError(MISMATCH)
            self.blocks[key] = value
        block = self.blocks[key]
        pin = next(
            (p for p in CHAINS[self.name]["blocks"].values() if p["number"] == block["number"]),
            None,
        )
        if (pin and block != pin) or (expected and block != expected):
            raise RpcError(MISMATCH)
        return block

    def _try(self, operation):
        codes = set()
        for peer in list(self.peers):
            if peer in self.failed:
                codes.add(self.failed[peer])
                continue
            try:
                self._bind(peer)
                result = operation(peer)
                self.peers.remove(peer)
                self.peers.insert(0, peer)
                return result
            except RpcError as exc:
                if exc.code == REVERT:
                    raise
                codes.add(exc.code)
                if peer not in self.checked:
                    self.failed[peer] = exc.code
        for code in (MISMATCH, ARCHIVE, "UNREAD_CHAIN_MISMATCH", RPC_ERROR, REVERT):
            if code in codes:
                raise RpcError(code)
        raise RpcError()

    def check(self) -> int:
        return self._try(lambda peer: self.cid)

    def block(self, tag, expected=None) -> dict:
        if type(tag) is int:
            tag = hex(tag)
        if tag not in ("latest", "finalized") and not re.fullmatch(r"0x[0-9a-f]{1,16}", tag):
            raise RpcError()
        return self._try(lambda peer: self._block(peer, tag, expected))

    def call(self, to: str, data: str, block: dict) -> int:
        tag = hex(block["number"])

        def read(peer):
            self._block(peer, tag, block)
            value = peer("eth_call", [dict(to=to, data=data), tag])
            if value == "0x" and data == "0x6f307dc3":
                raise RpcError(REVERT)
            if not isinstance(value, str) or not re.fullmatch(r"0x[0-9A-Fa-f]{64}", value):
                raise RpcError()
            return int(value, 16)

        return self._try(read)

    def receipt(self, tx_hash: str):
        def read(peer):
            receipt = peer("eth_getTransactionReceipt", [tx_hash])
            try:
                if hash32(receipt["transactionHash"]) != tx_hash or not isinstance(receipt["logs"], list):
                    raise RpcError()
                block = self._block(peer, hex(quantity(receipt["blockNumber"])))
                if block["hash"] != hash32(receipt["blockHash"]):
                    raise RpcError(MISMATCH)
                status = quantity(receipt["status"])
                if status not in (0, 1):
                    raise RpcError()
                seen = set()
                for log in receipt["logs"]:
                    index = quantity(log["logIndex"])
                    if (
                        index in seen
                        or log.get("removed", False)
                        or hash32(log["transactionHash"]) != tx_hash
                        or hash32(log["blockHash"]) != block["hash"]
                        or quantity(log["blockNumber"]) != block["number"]
                    ):
                        raise RpcError(MISMATCH)
                    seen.add(index)
                return block, status, receipt["logs"]
            except (TypeError, KeyError, ValueError):
                raise RpcError() from None

        return self._try(read)

    def logs(self, filters: dict) -> list:
        def read(peer):
            result = peer("eth_getLogs", [filters])
            if not isinstance(result, list):
                raise RpcError()
            return result

        return self._try(read)


def fixture_pools(fixture: dict, names) -> dict:
    """Offline verifier transcript keyed by (chain, method, sorted_params). Fails closed on missing keys."""
    records = {}
    for item in fixture["responses"]:
        key = (item["chain"], item["method"], json.dumps(item["params"], sort_keys=True))
        if key in records:
            raise ValueError("Duplicate fixture key")
        records[key] = item

    def reader(name):
        def read(method, params):
            item = records.get((name, method, json.dumps(params, sort_keys=True)))
            if not item or "result" not in item:
                raise RpcError(classify_error(item and item.get("error")))
            return item["result"]

        return read

    return {name: Pool(name, peers=[reader(name)]) for name in names}
