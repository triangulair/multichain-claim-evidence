# multichain-claim-evidence

Read-only Python CLI for multi-chain JSON-RPC verification, untrusted explorer CSV reconciliation, fail-closed archive coverage checks, and deterministic PDF, JSON, and CSV evidence generation (`0` third-party dependencies).

Built for creditors of Multichain Foundation Ltd. (In Compulsory Liquidation), High Court of Singapore `HC/CWU 134/2025`, preparing a verifiable technical annex to accompany statutory Proof of Debt `Form CWU-1` (Regulation 8, Insolvency, Restructuring and Dissolution (Court-Ordered Winding Up) Regulations 2020). Screenshots do not prove exact token units at pinned blocks, isolate post-drain purchases, or prevent cross-chain double counting; this CLI produces an annex that any analyst can re-verify against independent RPC endpoints in one command.

This project grew out of preparing a technical evidence annex for the Multichain liquidation in Singapore so other affected creditors can assemble clean, verifiable records without exposing private keys or relying on opaque web tools.

> **Scope notice.** This tool produces a read-only technical evidence annex supporting `Form CWU-1`. It is neither legal advice nor a substitute for the statutory form. Claims are stated in exact token units per asset. Admissibility (including secondary acquisitions after the July 2023 drain), the applicable valuation date, any deduction for the residual market value of de-pegged tokens ([*Fantom Foundation Ltd v Multichain Foundation Ltd* `[2024] SGHC 173`](https://www.elitigation.sg/gd/s/2024_SGHC_173)), and official conversion into SGD rest exclusively with the Joint and Several Liquidators (c/o KPMG Services Pte. Ltd.).

## Quick start (offline, under 1 second)

```sh
python3 multichain_claim.py demo --out ./out
python3 multichain_claim.py verify ./out/claim_evidence.json
```

```text
demo MC-DCE872C42336FCE23BFD SHA-256 f23902b2b4787a3ea8458573a0a1967221ed8e2d2af70bb120e0d6ef98314d9f
E-001 M1 2500 USDC PRE_INCIDENT_BRIDGE_MINT NO_UNDERLYING
E-002 M1 100 USDC POST_INCIDENT_ACQUISITION NO_UNDERLYING
E-003 M1 10000 DAI PRE_INCIDENT_BRIDGE_MINT NO_UNDERLYING
E-004 excluded 10000 DAI BRIDGE_OUT SETTLED_ANYTOKEN
E-005 M2 2 WETH BRIDGE_OUT NO_SETTLEMENT_IN_RANGE
E-006 excluded 0.5 BTC LOCAL_UNWRAP_NOT_BRIDGE LOCAL_UNWRAP_NOT_BRIDGE
EIP-191 SIG_VALID

PASS SHA-256
PASS registry SHA-256
PASS deterministic rules
PASS EIP-191 SIG_VALID
Replay source: offline transcript
PASS networks
PASS positions
PASS receipts
PASS searches
PASS E-001 .. E-006
PASS complete replay
```

![Demo Page 1: Claim Reconciliation Schedule](docs/demo-claim-evidence-page1.png)

`demo` runs the real ABI decoder, reconciler, EIP-191 `ecrecover` verifier, and native PDF 1.4 writer against five synthetic adversarial cases (six output lines `E-001` to `E-006`, zero real victim wallets):

| Line | Case | Synthetic scenario | Exact units | Mode | Classification / Status |
|---|---|---|---|---|---|
| `E-001` | 1 | Fantom `USDC` minted via bridge before disruption (`D0`) | `2500 USDC` | Mode 1 | `PRE_INCIDENT_BRIDGE_MINT` / `NO_UNDERLYING` |
| `E-002` | 2 | Fantom `USDC` lot purchased on 6 July 2023 at 22:00 UTC (after `D1`) | `100 USDC` | Mode 1 | `POST_INCIDENT_ACQUISITION` (isolated from pre-drain balance) |
| `E-003` | 5a | Fantom `DAI` destination credit from settled V7 bridge | `10000 DAI` | Mode 1 | `PRE_INCIDENT_BRIDGE_MINT` (settled from `E-004`, counted once) |
| `E-004` | 5b | `MultichainV7Router` `LogAnySwapOut` Ethereum to Fantom, settled in Fantom `DAI` | `10000 DAI` | Excluded | `SETTLED_ANYTOKEN`, linked to `E-003` (`10000` total, never `20000`) |
| `E-005` | 3 | `AnyswapV6Router` `LogAnySwapOut` Fantom to Ethereum, unsettled in range | `2 WETH` | Mode 2 | `BRIDGE_OUT` / `NO_SETTLEMENT_IN_RANGE` |
| `E-006` | 4 | Local `withdraw()` burn to `0x0` returning underlying asset, no bridge log | `0.5 BTC` | Excluded | `LOCAL_UNWRAP_NOT_BRIDGE` (not a bridge claim) |

## Three reproducible outputs

For identical inputs and a pinned head block, `demo` and `build` write three byte-deterministic files:

- `claim_evidence.pdf`: A4 native PDF 1.4 annex (no browser, ReportLab, or WeasyPrint binary). Page 1 groups the statutory case header, the non-additive Mode 1 and Mode 2 reconciliation totals, the cross-mode deduplication links, the line schedule, the coverage report, and the EIP-191 wallet control verdict (`SIG_VALID`, `SIG_INVALID`, or `NOT_PROVIDED`). Subsequent pages render vertical evidence sheets where every 42-character address and 66-character transaction or block hash stands intact on its own clickable `Courier` line, plus full block and contract coverage. Every page footer repeats `claim_ref` and the canonical `SHA-256` of the JSON manifest.
- `claim_evidence.json`: single JSON envelope containing the canonical UTF-8 `manifest` object and its top-level `sha256` hex digest.
- `claim_lines.csv`: one structured row per exposure or excluded observation for spreadsheet import (import hex identifiers and `uint256` columns as text).

## Non-additive Mode 1 and Mode 2 reconciliation

1. **Mode 1 (held representation tokens).** For each registered Multichain representation token (`USDC`, `fUSDT`, `DAI`, `WETH`, `BTC` on Fantom, plus any `--extra-token`), the tool verifies `eth_chainId` and pinned block hashes on each RPC peer before reading balances at `D1`, `COMMENCEMENT`, `WUO`, and the chain's current head (`finalized` on Ethereum, Arbitrum, and Optimism; `latest` on Fantom Lachesis BFT, Polygon, and BSC, recorded transparently as `head_tag`). It also checks `underlying()` and underlying reserves at head to flag `POTENTIALLY_REDEEMABLE` contracts. Supplied incoming transfer receipts split holdings into `PRE_INCIDENT_BRIDGE_MINT`, `PRE_INCIDENT_TRANSFER_IN`, and `POST_INCIDENT_ACQUISITION`. Any snapshot balance exceeding documented credits up to that block height is surfaced as `PROVENANCE_UNPROVEN_BY_TX` (`BALANCE_ONLY` or `UNATTRIBUTED_MINIMUM`).
2. **Mode 2 (unsettled outbound bridges).** Supplied transactions are decoded with strict ABI bounds and verified against `(chain_id, emitter_address)` in `registry.json`. Supported layouts cover `AnyswapV4ERC20.LogSwapout`, both `AnyswapV6Router.LogAnySwapOut` variants (`address` and `string` receiver), both deployed `MultichainV7Router.LogAnySwapOut` variants (`7`-argument with `fromChainID` and `6`-argument short layout), and direct transfers to registered MPC vaults. Local `withdraw()` burns to `0x0` are paired individually and excluded without suppressing distinct bridge events in composite transactions. Destination settlement is checked by indexed topic (`tx_hash` for V4/V6, `swapoutID` for V7). When an outbound bridge settled in a destination representation token (`SETTLED_ANYTOKEN`), the Mode 2 line is excluded and linked to the Mode 1 holding so the position is never double-counted.

Mode 1 and Mode 2 totals are never added together, snapshots across dates are never summed, and archive or RPC failures (`UNREAD_ARCHIVE_STATE`, `UNREAD_RPC_ERROR`) are never converted into `0` (`absence of detection != absence of claim`).

## Statutory and technical anchors

| Anchor | Meaning | UTC cutoff | Ethereum block | Fantom block |
|---|---|---|---:|---:|
| `D0` | Bridge disruption start | `2023-05-24T00:00:00Z` | timestamp cutoff | timestamp cutoff |
| `D1` | Pre-Fantom MPC drain snapshot | `2023-07-06T18:10:35Z` | `17636490` | `65226333` |
| `COMMENCEMENT` | Winding-up application (IRDA s. 126(2)) | `2025-04-13T00:00:00Z` | `22256323` | `108191056` |
| `WUO` | Winding-up order (`HC/CWU 134/2025`) | `2025-05-09T00:00:00Z` | `22442219` | `109399299` |

Pinned block hashes and registered contract roles live in `multichain_claim/data/registry.json`. Proceeding metadata lives in `multichain_claim/data/case.json`.

## Live usage

Check endpoint health and archive state access at `D1` first:

```sh
python3 multichain_claim.py doctor --chains fantom ethereum
```

Build an evidence bundle for a public EVM address:

```sh
python3 multichain_claim.py build \
  --address 0xYourPublicAddress \
  --chains fantom ethereum \
  --tx fantom:0xSourceOrAcquisitionTxHash \
  --explorer-csv fantom:ftmscan-export.csv \
  --dest-range ethereum:17636491:17638490 \
  --out ./out/claim
```

Key flags:

- `--rpc CHAIN=URL`: override RPC endpoints for a chain. The full URL (including custom `:port`, path, and API key such as Alchemy `/v2/<key>` or Infura `/v3/<key>`) is used for JSON-RPC HTTP calls, while credentials, paths, and query strings are redacted to `scheme://host[:port]` in all diagnostics, CLI errors, and generated files.
- `--tx CHAIN:0xHASH`, `--tx-file FILE`, `--explorer-csv [CHAIN:]FILE`: transactions to inspect. Explorer CSV files only supply transaction hashes; every amount, block hash, and timestamp is verified via JSON-RPC receipts.
- `--dest-tx CHAIN:0xHASH` or `--dest-range CHAIN:START:END`: destination settlement transaction or block window (`2000`-block indexed `eth_getLogs` chunks; future blocks beyond chain head fail closed as `UNREAD_FUTURE_RANGE`).
- `--extra-token CHAIN:ADDR:SYMBOL:DECIMALS`: add a representation token to Mode 1 for the current bundle.
- `--usd-price SYMBOL=PRICE[@SOURCE]`: optional user-declared USD rate. Omitted by default so claims stay strictly in token units; when supplied, declared USD figures appear in a separate non-additive section subject to `[2024] SGHC 173`.
- `--signed-attestation FILE.json`: optional external EIP-191 `personal_sign` proof (`{"message": "...", "signature": "0x..."}`). Build once to print `ATTESTATION_MESSAGE`, sign externally in your wallet (EOA only; ERC-1271 smart-contract wallets are out of scope in V1), and rebuild with `--signed-attestation`.

Re-verify any bundle independently:

```sh
python3 multichain_claim.py verify ./out/claim/claim_evidence.json \
  --rpc "fantom=$VERIFIER_FTM_RPC" \
  --rpc "ethereum=$VERIFIER_ETH_RPC"
```

`verify` checks the manifest `SHA-256`, confirms `registry_sha256`, replays the deterministic classification rules, verifies the public EIP-191 signature via pure-Python `secp256k1` `ecrecover` (public-key recovery only; no private key ever enters the process, eliminating secret-key side-channel surface), freezes the recorded head block height and hash, re-queries every receipt, balance, reserve, and log scan on the verifier's own RPC endpoints, and exits `0` only if every check passes with zero unread items.

## Browser Web UI (GitHub Pages, 100% client-side)

A static, read-only web UI (`web/`) runs this unmodified Python engine inside a Pyodide (`v0.28.3`, loader SHA-384 verified) Web Worker with zero backend and zero connected wallet. It is deployed from `main` via `.github/workflows/pages.yml` to `https://triangulair.github.io/multichain-claim-evidence/` once GitHub Pages (`Settings -> Pages -> GitHub Actions`) is enabled.

## Tests

```sh
python3 -m unittest discover -s tests -v
```

## License

MIT (`LICENSE`).
