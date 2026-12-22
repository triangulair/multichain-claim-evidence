"""Offline regression suite covering Keccak-256, secp256k1, V4/V6/V7 logs, reconciliation, PDF 1.4, and CLI."""
import ast
import csv
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from multichain_claim import analyzer, bundle, cli, crypto, events, rpc
from multichain_claim.evidence import HEAD_KEY, balance_call
from multichain_claim.pdf_writer import encoded, render_pdf
from multichain_claim.registry import CHAINS, Registry, ZERO

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "multichain_claim.py"
WALLET = "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"
REG = Registry()
FT = REG.contracts("fantom", "bridge_token")[0]["address"]
V6 = REG.contracts("fantom", "router_v6")[0]["address"]
V7 = REG.contracts("fantom", "router_v7")[0]["address"]


def word(value) -> str:
    return f"0x{value:064x}" if isinstance(value, int) else "0x" + value[2:].zfill(64)


def data(*values) -> str:
    return "0x" + "".join(word(v)[2:] for v in values)


def log(emitter, topic, args, payload, log_index="0xa") -> dict:
    return dict(
        address=emitter,
        topics=[topic] + [word(v) for v in args],
        data=payload,
        logIndex=log_index,
    )


def run_cli(*args):
    return subprocess.run(
        [sys.executable, "-B", str(SCRIPT), *(str(a) for a in args)],
        cwd=ROOT,
        timeout=10,
        text=True,
        capture_output=True,
    )


def fixture_item(fixture, name, method, params):
    return next(
        i
        for i in fixture["responses"]
        if i["chain"] == name and i["method"] == method and i["params"] == params
    )


class CryptoTests(unittest.TestCase):
    def test_keccak_vectors_and_not_fips_sha3(self):
        for msg, digest in [
            (b"", "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"),
            (b"abc", "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"),
        ]:
            self.assertEqual(crypto.keccak256(msg).hex(), digest)
            self.assertNotEqual(crypto.keccak256(msg), hashlib.sha3_256(msg).digest())
        self.assertEqual(crypto.keccak256(b"balanceOf(address)")[:4].hex(), "70a08231")
        self.assertEqual(crypto.keccak256(b"underlying()")[:4].hex(), "6f307dc3")

    def test_sponge_matches_stdlib_sha3_across_rate_boundary(self):
        for n in range(0, 300):
            sample = bytes((i * 31 + 7) & 0xFF for i in range(n))
            self.assertEqual(crypto.sha3_256_sponge(sample), hashlib.sha3_256(sample).digest(), n)

    def test_eip55_and_registry_checksums(self):
        for value in (
            "0x52908400098527886E0F7030069857D2E4169EE7",
            "0xde709f2102306220921060314715629080e2fb77",
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
        ):
            self.assertEqual(crypto.checksum_address(value.lower()), value)
            self.assertEqual(crypto.normalize_address(value), value.lower())
        for bad in (value[:-1], value + "0", value.replace("B", "b"), "0x" + "Z" * 40):
            with self.assertRaises(ValueError):
                crypto.normalize_address(bad)
        raw_reg = json.loads((ROOT / "multichain_claim" / "data" / "registry.json").read_text("utf-8"))
        for cfg in raw_reg.values():
            for contract in cfg["contracts"]:
                self.assertEqual(crypto.checksum_address(contract["address"]), contract["address"])

    def test_eip191_public_vector_and_zero_signing_code(self):
        # eth-account documentation vector, UTF-8 byte length 6.
        address = "0x5ce9454909639D2D17A3F753ce7d93fa0b9aB12E"
        signature = (
            "0xe6ca9bba58c88611fad66a6ce8f996908195593807c4b38bd528d2cff09d4eb3"
            "3e5bfbbf4d3e39b1a2fd816a7680c19ebebaf3a141b239934ad43cb33fcec8ce1c"
        )
        msg = "I\u2665SF"
        signed = dict(message=msg, signature=signature)
        self.assertEqual(crypto.ecrecover(crypto.personal_hash(msg), signature), address.lower())
        self.assertEqual(crypto.check_attestation(address, msg, signed), "SIG_VALID")
        self.assertEqual(crypto.check_attestation(address, msg, None), "NOT_PROVIDED")
        for bad in [
            dict(signed, message=msg + "!"),
            dict(signed, signature=signature[:-2] + "1d"),
            dict(signed, signature=signature[:-2] + "1b"),
            {},
            dict(signed, signature="0x" + "00" * 65),
        ]:
            self.assertEqual(crypto.check_attestation(address, msg, bad), "SIG_INVALID")
        self.assertEqual(crypto.check_attestation(WALLET, msg, signed), "SIG_INVALID")
        self.assertFalse(any("sign" in attr and attr != "check_attestation" for attr in dir(crypto)))


class DecoderTests(unittest.TestCase):
    def test_v4_and_v6(self):
        swap = log(FT, events.V4, [WALLET, FT], data(999))
        self.assertEqual(events.decode_log(swap, 250, REG)["amount"], "999")
        incoming = log(FT, events.IN4, [123, WALLET], data(999))
        self.assertEqual(events.decode_log(incoming, 250, REG)["key"], word(123))
        swap = log(V6, events.V6, [FT, WALLET, WALLET], data(9, 250, 1))
        self.assertEqual(events.decode_log(swap, 250, REG)["destination"], "1")
        incoming = log(V6, events.IN6, [123, FT, WALLET], data(9, 1, 250))
        self.assertEqual(events.decode_log(incoming, 250, REG)["source"], "1")
        with self.assertRaises(ValueError):
            events.decode_log(dict(swap, data=data(9, 1, 250)), 250, REG)

    def test_dynamic_strings_v6_v7_and_v7_short(self):
        tail = b"recipient".hex().ljust(64, "0")
        for emitter, topic, args, header, expected_variant in (
            (V6, events.V6_TEXT, [FT, WALLET], [128, 7, 250, 1], None),
            (V7, events.V7, [123, FT, WALLET], [128, 7, 250, 1], "v7"),
            (V7, events.V7_SHORT, [123, FT, WALLET], [96, 7, 1], "v7_short"),
        ):
            valid = log(emitter, topic, args, data(*header, 9) + tail)
            result = events.decode_log(valid, 250, REG)
            self.assertEqual(result["receiver"], "recipient")
            self.assertEqual(result["amount"], "7")
            if expected_variant:
                self.assertEqual(result["variant"], expected_variant)
            for invalid in [
                data(1, *header[1:], 9) + tail,
                data(*header, 2**256 - 1) + tail,
                data(*header, 9),
                valid["data"][:-1] + "1",
                valid["data"] + "00",
                data(*header, 1) + "ff".ljust(64, "0"),
            ]:
                with self.assertRaises(ValueError):
                    events.decode_log(dict(valid, data=invalid), 250, REG)

    def test_registry_and_spoofing(self):
        valid = log(V6, events.V6, [FT, WALLET, WALLET], data(9, 250, 1))
        self.assertIsNone(events.decode_log(dict(valid, address=WALLET), 250, REG))
        self.assertIsNone(events.decode_log(dict(valid, address=V7), 250, REG))
        self.assertIsNone(events.decode_log(valid, 1, REG))
        self.assertIsNone(events.decode_log(dict(valid, removed=True), 250, REG))
        with self.assertRaises(ValueError):
            Registry(["fantom:" + V6 + ":anyCoin:18"])
        self.assertEqual(REG.get(1, FT), {})
        self.assertEqual(REG.get(250, FT)["symbol"], "USDC")

    def test_unrelated_nft_and_mpc_transfer(self):
        unknown = "0x" + "66" * 20
        nft = log(unknown, events.TRANSFER, [WALLET, ZERO, 456], "0x")
        self.assertIsNone(events.decode_log(nft, 250, REG))
        vault = REG.contracts("fantom", "mpc_vault")[0]["address"]
        deposit = log(unknown, events.TRANSFER, [WALLET, vault], data(123))
        self.assertEqual(events.decode_log(deposit, 250, REG)["receiver"], vault)


class RpcTests(unittest.TestCase):
    def test_rpc_redaction_and_retry(self):
        url = "https://name:password@example.org/private-token?key=secret"
        peer = rpc.Endpoint(url, min_interval=0)
        self.assertEqual(peer.label, "https://example.org")
        response = io.BytesIO(b'{"jsonrpc":"2.0","id":1,"result":"0xfa"}')
        with patch.object(
            peer.opener,
            "open",
            side_effect=[
                HTTPError(url, 429, "rate", {"Retry-After": "1"}, None),
                HTTPError(url, 503, "unavailable", {}, None),
                response,
            ],
        ) as opened, patch("multichain_claim.rpc.time.sleep") as delay:
            self.assertEqual(peer("eth_chainId", []), "0xfa")
            self.assertEqual(opened.call_count, 3)
            self.assertGreater(delay.call_args_list[1].args[0], 0.9)
            self.assertEqual(opened.call_args.args[0].get_header("User-agent"), rpc.USER_AGENT)
        for err in [HTTPError(url, 403, "denied", {}, None), TimeoutError(url)]:
            with patch.object(peer.opener, "open", side_effect=err), patch("time.sleep"):
                with self.assertRaisesRegex(rpc.RpcError, "^UNREAD_RPC_ERROR$"):
                    peer("eth_chainId", [])
        with self.assertRaises(rpc.RpcError):
            peer("eth_sendTransaction", [])

    def test_fallback_rechecks_chain_and_pin(self):
        pin = CHAINS["fantom"]["blocks"]["D1"]
        calls = []

        def peer(n):
            def read(method, params):
                calls.append((n, method))
                if method == "eth_chainId":
                    return "0x1" if n == 1 else "0xfa"
                if method == "eth_getBlockByNumber":
                    return dict(
                        number=hex(pin["number"]),
                        timestamp=hex(pin["timestamp"]),
                        hash=word(123) if n == 2 else pin["hash"],
                    )
                if n == 3:
                    raise rpc.RpcError()
                return word(8)

            return read

        pool = rpc.Pool("fantom", peers=[peer(i) for i in range(1, 5)])
        self.assertEqual(pool.call(FT, balance_call(WALLET), pin), 8)
        self.assertNotIn((1, "eth_getBlockByNumber"), calls)
        self.assertNotIn((2, "eth_call"), calls)
        self.assertIn((4, "eth_getBlockByNumber"), calls)
        with self.assertRaisesRegex(rpc.RpcError, "MISMATCH"):
            rpc.Pool("fantom", peers=[peer(2)]).call(FT, balance_call(WALLET), pin)

    def test_archive_classification(self):
        for text in ["missing trie node", "historical state 0x9 not available", "pruned state"]:
            self.assertEqual(rpc.classify_error(text), rpc.ARCHIVE)
        self.assertEqual(rpc.classify_error("transport timeout"), rpc.RPC_ERROR)

    def test_doctor_uses_chain_head_tag_policy(self):
        self.assertEqual(CHAINS["fantom"]["head_tag"], "latest")
        self.assertEqual(CHAINS["ethereum"]["head_tag"], "finalized")
        fixture = bundle.load(bundle.DEMO)
        fixture["responses"].append(
            dict(
                chain="fantom",
                method="eth_call",
                result=word(0),
                params=[
                    dict(to=FT, data=balance_call(ZERO)),
                    hex(CHAINS["fantom"]["blocks"]["D1"]["number"]),
                ],
            )
        )
        peer = rpc.fixture_pools(fixture, ["fantom"])["fantom"].peers[0]
        with patch.object(cli, "Endpoint", return_value=peer), patch(
            "sys.stdout", new=io.StringIO()
        ) as out:
            self.assertTrue(cli.diagnose("fantom", "https://example.org/path?hidden"))
            self.assertIn("latest/", out.getvalue())
            self.assertNotIn("hidden", out.getvalue())


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.fixture = bundle.load(bundle.DEMO)
        self.scope = bundle.scope_from(self.fixture["scope"])

    def build(self):
        return bundle.build(
            self.scope,
            {},
            self.fixture,
            signed=self.fixture.get("signed"),
            dataset="demo",
        )["manifest"]

    def test_demo_cases_sig_valid_and_no_double_count_10k_to_20k(self):
        doc = self.build()
        self.assertEqual(doc["wallet_control"]["verdict"], "SIG_VALID")
        self.assertEqual(len(doc["lines"]), 6)
        for case in self.fixture["cases"]:
            (line,) = [ln for ln in doc["lines"] if ln["tx_hash"] == case["source"]]
            self.assertIn(case["expected"], (line["status"], line["provenance"]))
        pre, post = doc["lines"][:2]
        self.assertEqual(pre["balances"]["D1"], "2500000000")
        self.assertEqual(post["units"], "100")
        self.assertEqual(post["timestamp_utc"], "2023-07-06T22:00:00Z")
        self.assertFalse(any("declared_usd" in ln for ln in doc["lines"]))
        (settled,) = [ln for ln in doc["lines"] if ln["status"] == "SETTLED_ANYTOKEN"]
        self.assertEqual(settled["mode"], 0)
        (credit,) = [ln for ln in doc["lines"] if ln["symbol"] == "DAI" and ln["mode"] == 1]
        self.assertEqual((credit["id"], credit["units"]), (settled["linked_exposure"], "10000"))
        # Explicit numerical proof that 10,000 DAI is counted once (never 20,000 across modes)
        rec = doc["reconciliation"]
        m1_dai = sum(int(p["reference_units"]) for p in rec["mode1_positions"] if p["symbol"] == "DAI")
        m2_dai = sum(int(p["units"]) for p in rec["mode2_outbound"] if p["symbol"] == "DAI")
        self.assertEqual((m1_dai, m2_dai, m1_dai + m2_dai), (10000, 0, 10000))
        (btc,) = [ln for ln in doc["lines"] if ln["symbol"] == "BTC"]
        self.assertEqual(btc["mode"], 0)
        self.assertIn("POTENTIALLY_REDEEMABLE", [r["redemption"] for r in doc["evidence"]["positions"]])

    def test_uint256_and_explicit_prices(self):
        n = 2**256 - 1
        self.assertEqual(analyzer.units(n, 18).replace(".", ""), str(n))
        self.assertEqual(analyzer.units(1, 6), "0.000001")
        self.scope["prices"] = ["USDC=1.000000000000000000000001@declared"]
        self.assertEqual(self.build()["lines"][1]["declared_usd"]["value"], "100.0000000000000000000001")
        with self.assertRaises(ValueError):
            analyzer.prices(["USDC=1e6"])

    def test_unread_never_zero(self):
        pin = CHAINS["fantom"]["blocks"]["D1"]
        item = fixture_item(
            self.fixture,
            "fantom",
            "eth_call",
            [dict(to=FT, data=balance_call(WALLET)), hex(pin["number"])],
        )
        del item["result"]
        item["error"] = "missing trie node"
        doc = self.build()
        self.assertEqual(doc["lines"][0]["balances"]["D1"], rpc.ARCHIVE)
        self.assertNotEqual(doc["lines"][0]["balances"]["D1"], "0")
        self.assertIn(rpc.ARCHIVE.encode("ascii").hex().upper().encode("ascii"), render_pdf(bundle.envelope(doc)))

    def test_no_destination_scope_and_no_provenance(self):
        self.scope.update(sources=[self.scope["sources"][0]], destinations=[], ranges=[])
        doc = self.build()
        self.assertIn("DEST_UNVERIFIED", [ln["status"] for ln in doc["lines"]])
        self.assertTrue(
            all(ln["provenance"] == "PROVENANCE_UNPROVEN_BY_TX" for ln in doc["lines"] if ln["mode"] == 1)
        )

    def test_timing_boundaries(self):
        event = dict(sender=WALLET)
        self.assertEqual(analyzer.provenance(event, analyzer.D0 - 1)[1], "BEFORE_D0")
        self.assertEqual(analyzer.provenance(event, analyzer.D0)[1], "D0_TO_D1")
        self.assertEqual(analyzer.provenance(event, analyzer.D1 - 1)[0], "PRE_INCIDENT_TRANSFER_IN")
        self.assertEqual(analyzer.provenance(event, analyzer.D1)[0], "POST_INCIDENT_ACQUISITION")

    def test_post_drain_lot_cannot_explain_earlier_balance(self):
        tx = self.fixture["cases"][1]["source"]
        self.scope["sources"] = [["fantom", tx]]
        lines = [ln for ln in self.build()["lines"] if ln["symbol"] == "USDC"]
        self.assertEqual(
            [(ln["provenance"], ln["units"]) for ln in lines],
            [("POST_INCIDENT_ACQUISITION", "100"), ("PROVENANCE_UNPROVEN_BY_TX", "2500")],
        )
        self.assertEqual(lines[-1]["snapshot"], "D1")

    def test_explained_d1_does_not_hide_later_unexplained_wuo_increase(self):
        wuo_hex = hex(CHAINS["fantom"]["blocks"]["WUO"]["number"])
        item = fixture_item(
            self.fixture,
            "fantom",
            "eth_call",
            [dict(to=FT, data=balance_call(WALLET)), wuo_hex],
        )
        # D1=2500 (explained by pre-D1 lot), post-D1 lot=100 -> 2600 documented, but WUO balance is 7600 (+5000 unexplained)
        item["result"] = word(7600 * 10**6)
        usdc_lines = [ln for ln in self.build()["lines"] if ln["symbol"] == "USDC"]
        self.assertIn(
            ("PROVENANCE_UNPROVEN_BY_TX", "5000", "WUO"),
            [(ln["provenance"], ln["units"], ln.get("snapshot")) for ln in usdc_lines],
        )

    def test_self_transfer_is_never_counted_as_acquisition_lot(self):
        tx = self.fixture["cases"][0]["source"]
        receipt = fixture_item(self.fixture, "fantom", "eth_getTransactionReceipt", [tx])["result"]
        receipt["logs"].append(
            dict(
                log(FT, events.TRANSFER, [WALLET, WALLET], data(999 * 10**6), log_index="0xf"),
                transactionHash=tx,
                blockHash=receipt["blockHash"],
                blockNumber=receipt["blockNumber"],
            )
        )
        usdc_lots = [
            ln
            for ln in self.build()["lines"]
            if ln["symbol"] == "USDC" and ln["proof"] == "TRANSFER_RECEIPT"
        ]
        self.assertEqual([ln["units"] for ln in usdc_lots], ["2500", "100"])

    def test_partial_pre_drain_lot(self):
        tx = self.fixture["cases"][0]["source"]
        receipt = fixture_item(self.fixture, "fantom", "eth_getTransactionReceipt", [tx])["result"]
        receipt["logs"][0]["data"] = word(1200 * 10**6)
        (minimum,) = [ln for ln in self.build()["lines"] if ln["proof"] == "UNATTRIBUTED_MINIMUM"]
        self.assertEqual(minimum["units"], "1300")

    def test_distinct_indices_and_unknown_destination(self):
        tx = self.fixture["cases"][2]["source"]
        logs = fixture_item(self.fixture, "fantom", "eth_getTransactionReceipt", [tx])["result"]["logs"]
        logs.append(dict(logs[0], logIndex="0xb"))
        self.scope["ranges"] = []
        found = [ln for ln in self.build()["lines"] if ln.get("tx_hash") == tx]
        self.assertEqual([ln["log_index"] for ln in found], [7, 11])
        self.assertTrue(all(ln["status"] == "DEST_UNVERIFIED" for ln in found))

    def test_future_range_cannot_attest_absence(self):
        self.scope["ranges"] = [["ethereum", 23000000, 23000005]]
        head = fixture_item(self.fixture, "ethereum", "eth_getBlockByNumber", ["finalized", False])
        self.fixture["responses"].append(dict(head, params=["latest", False]))
        doc = self.build()
        self.assertEqual(doc["evidence"]["searches"][0]["status"], "UNREAD_FUTURE_RANGE")
        self.assertNotIn("NO_SETTLEMENT_IN_RANGE", [ln["status"] for ln in doc["lines"]])

    def test_wrong_log_identity_and_spoofed_destination(self):
        name, tx = self.scope["destinations"][0]
        logs = fixture_item(self.fixture, name, "eth_getTransactionReceipt", [tx])["result"]["logs"]
        logs[-1]["address"] = WALLET
        self.assertNotIn("SETTLED_ANYTOKEN", [ln["status"] for ln in self.build()["lines"]])
        logs[-1]["logIndex"] = logs[0]["logIndex"]
        self.assertIn(rpc.MISMATCH, [r["status"] for r in self.build()["evidence"]["receipts"]])

    def test_withdraw_with_same_transaction_return_and_composite_bridge(self):
        tx = self.fixture["cases"][3]["source"]
        receipt = fixture_item(self.fixture, "fantom", "eth_getTransactionReceipt", [tx])["result"]
        logs = receipt["logs"]
        btc_addr = logs[0]["address"]
        wbtc_addr = logs[1]["address"]
        self.fixture["responses"].append(
            dict(
                chain="fantom",
                method="eth_call",
                params=[dict(to=btc_addr, data="0x6f307dc3"), receipt["blockNumber"]],
                result=word(wbtc_addr),
            )
        )
        # Single refunded burn (0.5 BTC) + bogus conflicting V4 swapout (0.5 BTC) -> still excluded
        logs.append(
            dict(
                logs[0],
                topics=[events.V4, word(WALLET), word(FT)],
                logIndex="0x9",
            )
        )
        matching = [ln for ln in self.build()["lines"] if ln.get("tx_hash") == tx]
        self.assertEqual([ln["status"] for ln in matching], ["LOCAL_UNWRAP_NOT_BRIDGE"])

        # Composite transaction: refunded burn (0.5 BTC) PLUS a distinct genuine V6 bridge burn + log (1.25 BTC)
        logs.pop()
        amt_bridge = 125000000
        meta = dict(
            transactionHash=tx,
            blockHash=receipt["blockHash"],
            blockNumber=receipt["blockNumber"],
        )
        logs.append(
            dict(
                log(btc_addr, events.TRANSFER, [WALLET, ZERO], data(amt_bridge), log_index="0x9"),
                **meta,
            )
        )
        logs.append(
            dict(
                log(V6, events.V6, [btc_addr, WALLET, WALLET], data(amt_bridge, 250, 1), log_index="0xa"),
                **meta,
            )
        )
        composite = [ln for ln in self.build()["lines"] if ln.get("tx_hash") == tx]
        self.assertEqual(
            [(ln["mode"], ln["provenance"], ln["units"]) for ln in composite],
            [(0, "LOCAL_UNWRAP_NOT_BRIDGE", "0.5"), (2, "BRIDGE_OUT", "1.25")],
        )

    def test_settlement_discovered_by_range(self):
        name, tx = self.scope["destinations"].pop()
        receipt = fixture_item(self.fixture, name, "eth_getTransactionReceipt", [tx])["result"]
        incoming = receipt["logs"][-1]
        height = int(receipt["blockNumber"], 16)
        self.scope["ranges"].append([name, height, height])
        self.fixture["responses"].append(
            dict(
                chain=name,
                method="eth_getLogs",
                params=[
                    dict(
                        fromBlock=hex(height),
                        toBlock=hex(height),
                        topics=[list(events.INCOMING), incoming["topics"][1]],
                        address=[c["address"] for c in REG.contracts(name) if c["role"] != "mpc_vault"],
                    )
                ],
                result=[incoming],
            )
        )
        self.assertIn("SETTLED_ANYTOKEN", [ln["status"] for ln in self.build()["lines"]])

    def test_mode1_capped_at_reference_balance_and_no_double_count(self):
        # Case A: 2500 at D1, 0 at WUO -> Mode 1 lot reclassified EXCEEDS_REFERENCE_BALANCE, WUO check flags omission
        wuo_hex = hex(CHAINS["fantom"]["blocks"]["WUO"]["number"])
        item = fixture_item(
            self.fixture,
            "fantom",
            "eth_call",
            [dict(to=FT, data=balance_call(WALLET)), wuo_hex],
        )
        item["result"] = word(0)
        doc = self.build()
        usdc_lines = [ln for ln in doc["lines"] if ln["symbol"] == "USDC"]
        self.assertTrue(all(ln["mode"] == 0 and ln["status"] == "EXCEEDS_REFERENCE_BALANCE" for ln in usdc_lines))
        (usdc_rec,) = [p for p in doc["reconciliation"]["mode1_positions"] if p["symbol"] == "USDC"]
        self.assertEqual(usdc_rec["reference_units"], "0")
        self.assertEqual(usdc_rec["reference_check"], "LOTS_EXCEED_REF_DISPOSALS_OMITTED")

        # Partial disposal: 2600 incoming lots, 1000 left at WUO -> 1 capped Mode 1 line of 1000
        item["result"] = word(1000 * 10**6)
        doc2 = self.build()
        usdc_m1 = [ln for ln in doc2["lines"] if ln["symbol"] == "USDC" and ln["mode"] == 1]
        self.assertEqual([(ln["units"], ln["proof"]) for ln in usdc_m1], [("1000", "REFERENCE_BALANCE_CAP")])

    def test_decimals_mismatch_flagged_as_problem(self):
        head_hex = "0x68e7780"
        dec_item = fixture_item(
            self.fixture,
            "fantom",
            "eth_call",
            [dict(to=FT, data="0x313ce567"), head_hex],
        )
        dec_item["result"] = word(18)
        doc = self.build()
        probs = list(bundle.problems(doc["evidence"], doc["lines"]))
        self.assertIn(("fantom USDC decimals", "UNREAD_DECIMALS_MISMATCH"), probs)

    def test_unregistered_anytoken_settlement_flagged_incomplete(self):
        # Remove DAI position by replacing destination token with an unregistered token minted to wallet
        unreg = "0x7ea2be2df7ba6e54b1a9c70676f668455e329d29"
        dest_chain, dest_tx = self.scope["destinations"][0]
        receipt = fixture_item(self.fixture, dest_chain, "eth_getTransactionReceipt", [dest_tx])["result"]
        for lg in receipt["logs"]:
            if lg["topics"][0] == events.TRANSFER:
                lg["address"] = unreg
            elif lg["topics"][0] in events.INCOMING:
                lg["topics"][2] = word(unreg)
        doc = self.build()
        (flagged,) = [ln for ln in doc["lines"] if ln["status"] == "SETTLED_UNREGISTERED_TOKEN"]
        self.assertEqual(flagged["mode"], 0)
        self.assertIn(unreg, flagged["extra_token_hint"])
        probs = list(bundle.problems(doc["evidence"], doc["lines"]))
        self.assertTrue(any(code == "SETTLED_UNREGISTERED_TOKEN" for _, code in probs))

    def test_dest_unverified_excluded_from_mode2_total_and_late_range_rejected(self):
        # Range starting after source tx timestamp cannot attest NO_SETTLEMENT_IN_RANGE
        start_blk = fixture_item(self.fixture, "ethereum", "eth_getBlockByNumber", ["0x10d1c8b", False])
        start_blk["result"]["timestamp"] = hex(1688667500)
        doc = self.build()
        (weth,) = [ln for ln in doc["lines"] if ln["symbol"] == "WETH"]
        self.assertEqual(weth["status"], "DEST_UNVERIFIED")
        self.assertEqual(doc["reconciliation"]["mode2_outbound"], [])
        self.assertEqual(len(doc["reconciliation"]["mode2_unverified"]), 1)

    def test_unexplained_burn_labeled_burn_unresolved(self):
        tx = self.fixture["cases"][3]["source"]
        receipt = fixture_item(self.fixture, "fantom", "eth_getTransactionReceipt", [tx])["result"]
        receipt["logs"] = [receipt["logs"][0]]  # keep burn, drop underlying return
        doc = self.build()
        (btc,) = [ln for ln in doc["lines"] if ln["symbol"] == "BTC"]
        self.assertEqual((btc["mode"], btc["status"]), (0, "BURN_UNRESOLVED"))

    def test_verify_rejects_injected_evidence_key(self):
        tampered = bundle.demo()
        tampered["manifest"]["evidence"]["injected"] = []
        tampered["sha256"] = bundle.digest(tampered["manifest"])
        self.assertFalse(bundle.verify(tampered, {}, report=lambda _: None))

    def test_cli_rejects_undocumented_range_and_dest_tx_syntax(self):
        with self.assertRaises(ValueError):
            cli._parse_range("ethereum:100-200")
        args = cli.parser().parse_args([
            "build", "--address", WALLET, "--dest-tx", "0x" + "11" * 32 + "=ethereum:" + "0x" + "22" * 32
        ])
        with self.assertRaises(ValueError):
            cli.inputs(args)


class OutputTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.path = self.folder / "claim_evidence.json"
        self.bundle = bundle.demo()

    def test_pdf_structure_and_isolated_clickable_identifiers(self):
        pdf = render_pdf(self.bundle)
        self.assertTrue(pdf.startswith(b"%PDF-1.4"))
        self.assertIn(b"/MediaBox [0 0 595.28 841.89]", pdf)
        self.assertNotIn(b"/Symbol", pdf)
        self.assertEqual(pdf, render_pdf(json.loads(bundle.canonical(self.bundle))))
        start = int(re.search(rb"startxref\n(\d+)\n%%EOF\n$", pdf)[1])
        table = pdf[start:].split(b"trailer")[0].splitlines(keepends=True)
        self.assertEqual(table[0], b"xref\n")
        self.assertEqual(int(table[1].split()[1]), len(table) - 2)
        for i, entry in enumerate(table[2:]):
            self.assertEqual(len(entry), 20)
            if i:
                offset = int(entry[:10])
                self.assertTrue(pdf[offset:].startswith(f"{i} 0 obj\n".encode("ascii")))
        streams = list(re.finditer(rb"/Length (\d+) >>\nstream\n", pdf))
        self.assertGreater(len(streams), 2)
        for page, stream in enumerate(streams, 1):
            end = stream.end() + int(stream[1])
            self.assertTrue(pdf[end:].startswith(b"endstream"))
            body = pdf[stream.end():end]
            self.assertIn(encoded(f"Page {page} of {len(streams)}").encode("ascii"), body)
            self.assertIn(self.bundle["sha256"].encode("ascii").hex().upper().encode("ascii"), body)
            # Every 0x address (42 chars) or 0x hash (66 chars) in any Tj operator must stand alone on its line
            for hex_blob in re.findall(rb"<([0-9A-F]+)> Tj", body):
                txt = bytes.fromhex(hex_blob.decode("ascii")).decode("cp1252")
                if "0x" in txt and re.search(r"0x[0-9a-fA-F]{40,64}", txt):
                    self.assertRegex(txt, r"^0x[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?$", txt)
        first = pdf.split(b"endstream")[0]
        for heading in [
            "Claim Reconciliation Schedule",
            "Reconciliation Summary by Mode (Non-Additive)",
            "Coverage Report and Wallet Control (EIP-191)",
        ]:
            self.assertIn(encoded(heading).encode("ascii"), first)
        for line in self.bundle["manifest"]["lines"]:
            tx_val = line["tx_hash"]
            tok_val = crypto.checksum_address(line["token"])
            self.assertIn((encoded(tx_val) + " Tj").encode("ascii"), pdf)
            self.assertIn((encoded(tok_val) + " Tj").encode("ascii"), pdf)
            self.assertIn(("/URI " + encoded(CHAINS[line["chain"]]["explorer"] + "/tx/" + tx_val)).encode("ascii"), pdf)
            self.assertIn(
                ("/URI " + encoded(CHAINS[line["chain"]]["explorer"] + "/address/" + tok_val)).encode("ascii"),
                pdf,
            )
        self.assertGreaterEqual(pdf.count(b"/Subtype /Link"), 15)

    def test_pdf_hostile_label_and_overflow(self):
        doc = self.bundle["manifest"]
        injection = ") Tj ET /BadOp ("
        doc["lines"][0]["symbol"] = injection
        doc["lines"] *= 4
        pdf = render_pdf(bundle.envelope(doc))
        self.assertNotIn(injection.encode("ascii"), pdf)

    def test_demo_to_verify(self):
        ast.parse(SCRIPT.read_text("utf-8"), feature_version=(3, 9))
        result = run_cli("demo", "--out", self.folder)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("EIP-191 SIG_VALID", result.stdout)
        self.assertEqual(self.path.read_bytes(), bundle.canonical(self.bundle))
        self.assertEqual((self.folder / "claim_evidence.pdf").read_bytes(), render_pdf(self.bundle))
        with (self.folder / "claim_lines.csv").open(newline="", encoding="utf-8") as stream:
            rows = list(csv.DictReader(stream))
        self.assertEqual(len(rows), 6)
        self.assertEqual([r["units"] for r in rows if r["symbol"] == "DAI" and r["mode"] != "0"], ["10000"])
        for opt in ([], ["--offline-fixtures", bundle.DEMO]):
            result = run_cli("verify", self.path, *opt)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("PASS EIP-191 SIG_VALID", result.stdout)
            self.assertIn("PASS E-006", result.stdout)
            self.assertIn("PASS complete replay", result.stdout)

    def test_verify_tampering(self):
        doc = self.bundle["manifest"]
        doc["lines"][0]["units"] = "999999"
        with patch.object(bundle, "readers", side_effect=AssertionError("premature network")):
            self.assertFalse(bundle.verify(self.bundle, {}, report=lambda _: None))
            self.assertFalse(bundle.verify(bundle.envelope(doc), {}, report=lambda _: None))
        fixture = bundle.load(bundle.DEMO)
        tx = fixture["cases"][0]["source"]
        fixture_item(fixture, "fantom", "eth_getTransactionReceipt", [tx])["result"]["logs"][0]["data"] = word(42)
        changed = self.folder / "other.json"
        changed.write_bytes(bundle.canonical(fixture))
        messages = []
        self.assertFalse(bundle.verify(bundle.demo(), {}, changed, messages.append))
        self.assertIn("FAIL E-001", messages)

    def test_missing_and_changed_balances(self):
        fixture = bundle.load(bundle.DEMO)
        num = hex(CHAINS["fantom"]["blocks"]["WUO"]["number"])
        item = fixture_item(
            fixture,
            "fantom",
            "eth_call",
            [dict(to=FT, data=balance_call(WALLET)), num],
        )
        changed = self.folder / "changed.json"
        for value in (word(123), None):
            item["result"] = value
            changed.write_bytes(bundle.canonical(fixture))
            self.assertFalse(bundle.verify(self.bundle, {}, changed, lambda _: None))
        unknown = bundle.build(self.bundle["manifest"]["scope"], {}, fixture, dataset="fixture")
        self.assertFalse(bundle.verify(unknown, {}, changed, lambda _: None))

    def test_verify_freezes_head_block(self):
        fixture = bundle.load(bundle.DEMO)
        item = fixture_item(fixture, "fantom", "eth_getBlockByNumber", ["latest", False])
        height = int(item["result"]["number"], 16)
        changed = self.folder / "advanced.json"
        for offset, ok in [(99, True), (-1, False)]:
            item["result"].update(number=hex(height + offset), hash=word(height + offset))
            changed.write_bytes(bundle.canonical(fixture))
            self.assertEqual(bundle.verify(self.bundle, {}, changed, lambda _: None), ok)

    def test_attestation_replay_and_scope_binding(self):
        args = [
            "build",
            "--address",
            WALLET,
            "--chains",
            "ethereum",
            "--offline-fixtures",
            bundle.DEMO,
            "--out",
            self.folder,
        ]
        self.assertEqual(run_cli(*args).returncode, 0)
        message = bundle.load(self.path)["manifest"]["wallet_control"]["message"]
        signature = (
            "0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
            "23f972b687165fea245d3e46a04c6bc23f18e0ee55b89fb7547e2225ca3899eb1c"
        )
        signed = self.folder / "signature.json"
        signed.write_text(json.dumps(dict(message=message, signature=signature)), encoding="utf-8")
        args.extend(["--signed-attestation", signed])
        result = run_cli(*args)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        replay = run_cli("verify", self.path, "--offline-fixtures", bundle.DEMO)
        self.assertIn("PASS EIP-191 SIG_VALID", replay.stdout)
        self.assertEqual(replay.returncode, 0)
        result = run_cli(*args, "--usd-price", "BTC=1.2@https://user:password@host.invalid/token")
        self.assertIn("SIG_INVALID", result.stdout)
        self.assertNotIn("password", self.path.read_text("utf-8"))
        self.assertIn("https://host.invalid", self.path.read_text("utf-8"))

    def test_build_csv_file_and_redaction(self):
        scope = self.bundle["manifest"]["scope"]
        source = scope["sources"][1][1]
        csv_path = self.folder / "input.csv"
        csv_path.write_text("Transaction Hash,Value\n" + source + ",9\n", encoding="utf-8")
        tx_path = self.folder / "txs.txt"
        tx_path.write_text("# example\nfantom:" + source + "\n", encoding="utf-8")
        url = "https://name:password@host.invalid/secret?key=hidden"
        args = [
            "build",
            "--address",
            WALLET,
            "--tx",
            "fantom:" + source,
            "--tx-file",
            tx_path,
            "--explorer-csv",
            "fantom:" + str(csv_path),
            "--offline-fixtures",
            bundle.DEMO,
            "--rpc",
            "fantom=" + url,
            "--out",
            self.folder,
            "--usd-price",
            "USDC=1.00@user",
        ]
        result = run_cli(*args)
        self.assertEqual(result.returncode, 0, result.stderr)
        doc = bundle.load(self.path)["manifest"]
        self.assertEqual(len(doc["scope"]["sources"]), 1)
        self.assertEqual(doc["lines"][0]["declared_usd"]["value"], "2500")
        replay = run_cli("verify", self.path, "--offline-fixtures", bundle.DEMO)
        self.assertEqual(replay.returncode, 0, replay.stdout + replay.stderr)
        invalid = self.folder / "attestation.json"
        invalid.write_text(json.dumps(dict(message=url, signature=url)), encoding="utf-8")
        result = run_cli(*args, "--signed-attestation", invalid)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SIG_INVALID", result.stdout)
        # Verify must also fail closed on SIG_INVALID
        self.assertNotEqual(run_cli("verify", self.path, "--offline-fixtures", bundle.DEMO).returncode, 0)
        for path in self.folder.glob("claim*"):
            self.assertNotIn(b"password", path.read_bytes())
            self.assertNotIn(b"hidden", path.read_bytes())
        self.assertNotIn("secret", result.stderr + result.stdout)
        self.assertNotIn("secret", run_cli("build", "--rpc", url).stderr)


if __name__ == "__main__":
    unittest.main()
