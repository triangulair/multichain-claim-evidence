"""One analyst row per exposure or excluded observation."""
import csv

from .evidence import HEAD_KEY

FIELDS = (
    "claim_ref",
    "dataset",
    "claimant",
    "id",
    "mode",
    "chain",
    "chain_id",
    "head_tag",
    "token",
    "symbol",
    "underlying_symbol",
    "user_token",
    "decimals",
    "amount_raw",
    "units",
    "provenance",
    "period",
    "status",
    "proof",
    "snapshot",
    "D1",
    "COMMENCEMENT",
    "WUO",
    HEAD_KEY,
    "tx_hash",
    "log_index",
    "timestamp_utc",
    "block_number",
    "block_hash",
    "emitter",
    "sender",
    "receiver",
    "lookup_key",
    "destination_chain_id",
    "destination_chain",
    "destination_tx",
    "destination_log_index",
    "destination_token",
    "received_raw",
    "linked_exposure",
    "settled_sources",
    "usd_rate",
    "usd_source",
    "declared_usd",
    "sha256",
)


def write_csv(path, bundle: dict):
    doc = bundle["manifest"]
    nets = doc["evidence"]["networks"]
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, FIELDS, lineterminator="\r\n", extrasaction="ignore")
        writer.writeheader()
        for line in doc["lines"]:
            block = line.get("block", {})
            price = line.get("declared_usd", {})
            head_tag = nets.get(line["chain"], {}).get("head_tag", "")
            writer.writerow(
                dict(
                    line,
                    **line.get("balances", {}),
                    claim_ref=doc["claim_ref"],
                    dataset=doc["dataset"],
                    claimant=doc["scope"]["address"],
                    head_tag=head_tag,
                    settled_sources=" ".join(line.get("settled_sources", [])),
                    sha256=bundle["sha256"],
                    block_number=block.get("number"),
                    block_hash=block.get("hash"),
                    usd_rate=price.get("rate"),
                    usd_source=price.get("source"),
                    declared_usd=price.get("value"),
                )
            )
