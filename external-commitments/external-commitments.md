# External commitments for `web1`, `deep1` and `kline1` artifacts (research#46, WET-181)

**Question.** How does an external ledger or settlement adapter bind to a `web1` root, its `deep1`/`tmap1` lineage and a `kline1` head, without bringing chains, keys or payment logic into the reactor kernel?

**Answer.** It commits a tuple of content heads it can recompute from bytes. The kernel (`catalog`, `helix`) never reads a commitment, and no new wire primitive is needed.

## 1. Kernel/edge split

- The kernel is `git/1`, `bit/1`, `port/1` and `msg/1` (`wetwareorg/catalog`, `wetwareorg/helix`). It carries no signatures, ownership or payer fields, and no `x402`/`payTo` (`catalog` `systems/port-1.md`, `systems/bit-1.md`, `scripts/lint_ownership.py`).
- The edge holds every ledger write, mint, custody rule, royalty and economic mechanism (ERC-721/SSTORE2, Solana, Harberger, ...). It lives outside both repos.
- A reactor trusts a `web1` because it pinned the bytes and replayed them in Q30 (`PORT_PINS`, `PORT_WEBS`). It trusts a `kline1` because it replayed the K-line and found it recalled (`PORT_KLINES`, helix#51). Chain authorship is never authority. A chain is one more untrusted mirror, like `PORT_CANDIDATES`.

## 2. Minimal commitment tuple

```text
(web1_root, web1_bytes <= 65,536 B, parent_root?, kline1_head?)
```

| Field | Check (from bytes alone) | Refusal |
|---|---|---|
| `web1_root` | 64 lowercase hex, `sha256(web1_bytes) == web1_root` | `root_mismatch` |
| `web1_bytes` | `<= 65,536` B, canonical `web1` unpack, Q30 `exact_decode` | `too_large`, web's parse codes |
| `parent_root` | the bytes of a canonical `web1` hashing to it; lineage semantics stay in `deep.record` / `tmap1` | `unpinned`, `root_mismatch` |
| `kline1_head` | the `kline1` record's `%head` is the chain of its stage roots, and `web1_root` is one of those stages | `unpinned`, `root_mismatch`, `bad_commitment` |

- K4: `web1_root`, `parent_root` and `kline1_head` must be pairwise distinct, so a web root never stands in for a K-line head.
- Any other field is refused with `bad_commitment`. That includes `payTo`, `payer`, `signature`, `owner`, `author` and `license`.
- A `kline1_head` commits a stage recipe. The `%use` `deep1` heads a reactor admits to a `max` cone come from its own replay, never from a commitment.

## 3. Finalized-block reads (K8)

- Any off-chain tool that cites an on-chain commitment reads it at a finalized block.
- It records `{chain, block_height, block_hash, finalized: true}` with the pin.
- A read with no finality, height or hash refuses `unavailable`. Reorgable state is never cited.

## 4. Epistemic boundary (`DISCLAIMER`)

Committing a `web1` on chain proves one thing: that exact fit replays deterministically from weights to levels. It never proves copyright, licence or original authorship of the media or context the web approximates. See [`wetwareorg/web` `DISCLAIMER`](https://github.com/wetwareorg/web/blob/d8dd9202a833a683e00551112d268f63e5f16a38/DISCLAIMER): "a web is a lossy approximation of its source media, not a copy, a proof of authorship or a licence to it". A declared view (web §21, `exact: false`) is lossy in the same way.

## 5. Falsification

`check.py` loads `wetwareorg/web` `ref/web.py` at `d8dd9202` and refuses it unless its digest matches. It then runs 13 commitment cases over the `engram` fixtures (`fixtures/`, copied from web at that commit): two that must verify, and eleven that must refuse with a named code. It also checks the `DISCLAIMER` boundary.

```sh
python -m pip install numpy
python -m unittest discover -s external-commitments -v
python external-commitments/check.py
```

Set `WEB_DIR=<web checkout>` to read `web.py` from a local checkout instead of downloading it.

## Stack cross-links

- [web#26](https://github.com/wetwareorg/web/issues/26) and [web#27](https://github.com/wetwareorg/web/issues/27), landed in [web#28](https://github.com/wetwareorg/web/pull/28): declared views, and the `inv-mae-2dp` critic.
- [helix#51](https://github.com/wetwareorg/helix/issues/51) ([helix#52](https://github.com/wetwareorg/helix/pull/52)): `web1:`/`kline1:` namespaces, and the trust cone built from locally replayed `%use` `deep1` heads.
- [helix#50](https://github.com/wetwareorg/helix/issues/50): `PORT_COMBINE` fallback.
- [research#42](https://github.com/wetwareorg/research/issues/42): P17 retirement and the superseded banner on `x402/NOTES.md`.
- Not touched: `catalog`, `janeway`, `popper`, `procedure`.
