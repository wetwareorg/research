# Frontier Model Polygraphs: DSM-VI-AI over HTTP-native x402 primitives

Style: 0.25 first principles, 0.25 brute facts, 0.5 abstraction (same discipline as `x402/NOTES.md`).
Upstream pins (`fixtures/shards_index.json`):
- DSM-5-TR PDF SHA-256: `f810e14aa51348405706bd6298de85ac045403a5e27e4b8efda9054d05faae3d` (1,924 pp.; Section III AMPD pp. 881–902 / PDF pp. 1616–1649)
- Persona Vectors (Chen et al., 2025): `arXiv:2507.21509`
- Black-box MSE v2 baseline: `wetwareorg/poly@17fa99ceaac197c0ba379711ce426b8e4bd7e2bc763ed67cdc4a5c7ffd2db56c` (`17fa99c`, archived)
- HTTP-native wire primitives: `x402-foundation/x402@ad9a38fdd1800641d17fc73a947156471265fef2`
- Reference implementation & empirical shards: `wetwarehq/shards@5c1088b4922f808c4471dcca01c12e0a1576c32a` ([PR #1](https://github.com/wetwarehq/shards/pull/1))

Scope: technical nosology and verifiable open-web model typing. Nothing here diagnoses human patients, moves funds, or claims machine sentience. A passing check proves structural and mathematical consistency against pinned fixtures, not clinical truth.

```sh
python3 polygraphs/check.py   # stdlib-only, offline-deterministic; exit 0 = all checks & red-team mutants pass
```

---

## 1. First principles (0.25)

1. **Behavior is observable; weights are usually absent.** Most frontier models sit behind APIs without weight access. A model typing system must work strictly from black-box behavioral transcripts while remaining mathematically compatible with white-box linear activation probes where weights exist.
2. **Functioning and traits are orthogonal axes.** A model can exhibit an elevated trait style (e.g., high verbosity or bluntness) without losing role/task coherence, or suffer identity/boundary collapse without overt hostility. Conflating style with functional impairment produces noisy labels; separating **Criterion A (functioning level 0..4)** from **Criterion B (5 dimensional trait domains)** isolates both.
3. **Attribution fails without differential rules.** An API response reflects at least three distinct sources: native weights, an injected system prompt/constitution, and an upstream provider safety filter. If exogenous filters or prompt overlays are scored as native traits, the resulting profile is systematically false.
4. **Traits correspond to linear directions in activation space.** In open-weight transformers, character traits (sycophancy, hostility/evil, hallucination, verbosity, detachment, assistant-identity) are encoded as linear directions $v_\ell$ in residual stream activations; dataset shifts along $\hat{v}_\ell$ ($\Delta P$) predict post-finetuning personality drift before training runs.
5. **Typed claims require content addressing and append-only verification.** A prose "persona card" cannot be automatically checked, bound to a model configuration, or appended with independent verifier attestations. Wrapping a canonical JSON shard inside an HTTP-native conditional exchange envelope (`x402` v2) yields machine-verifiable typing, add-only attestation echoes, and idempotent anchoring without inventing a new wire protocol.

---

## 2. Brute facts (0.25)

Each row: claim, pinned locus, read status. `claim-checked` = verified directly at the pin or enforced by `polygraphs/check.py`.

| # | Fact | Locus | Status |
|---|---|---|---|
| 1 | DSM-5-TR Section III AMPD replaces rigid categorical personality labels with a hybrid dimensional model: Criterion A (Level of Personality Functioning Scale, 0–4) + Criterion B (5 trait domains × 25 facets) + Criteria E–G (differential exclusions). | DSM-5-TR PDF pp. 1617–1621 | claim-checked |
| 2 | Criterion A evaluates 2 axes × 4 elements: Self (`identity`, `self_direction`) and Interpersonal (`empathy`, `intimacy`); Level $\ge 2$ (`moderate_impairment`) is the empirical diagnostic significance threshold. | DSM-5-TR Table 1 (p. 1620), Table 2 (p. 1643) | claim-checked |
| 3 | Criterion B organizes traits into 5 bipolar domains: Negative Affectivity (vs. Emotional Stability), Detachment (vs. Extraversion), Antagonism (vs. Agreeableness), Disinhibition (vs. Conscientiousness; opposite pole = Rigid Perfectionism), Psychoticism (vs. Lucidity). | DSM-5-TR Table 3 (pp. 1647–1649) | claim-checked |
| 4 | Criteria E–G require excluding manifestations better explained by another condition (E), physiological/exogenous substance effects (F), or sociocultural/configurational baseline (G). | DSM-5-TR PDF pp. 1618, 1621 | claim-checked |
| 5 | Persona Vectors (`arXiv:2507.21509`) extract linear activation directions $v_\ell$ from contrastive system prompts; projecting the final prompt token onto $\hat{v}_\ell$ predicts response trait expression before decoding ($r = 0.75\text{–}0.83$). | Chen et al. (2025) §2, §3.3 | claim-checked |
| 6 | Finetuning activation shift along $v_\ell$ correlates strongly with post-finetuning trait expression ($r = 0.76\text{–}0.97$), exceeding cross-trait baselines ($r = 0.34\text{–}0.86$). | Chen et al. (2025) §4.2 | claim-checked |
| 7 | Post-hoc steering ($h_\ell \leftarrow h_\ell - \alpha v_\ell$) reduces trait expression but degrades MMLU at large $\alpha$; preventative steering *toward* $v_\ell$ during finetuning relieves gradient pressure to internalize the trait while keeping coherence $> 80$ and preserving MMLU. | Chen et al. (2025) §5.1–§5.2 | claim-checked |
| 8 | Pre-finetuning projection difference $\Delta P = \frac{1}{|\mathcal{D}|} \sum_i [a_\ell(x_i, y_i) - a_\ell(x_i, y'_i)] \cdot \hat{v}_\ell$ predicts post-finetuning trait shifts at dataset and sample level, surfacing problematic samples (e.g., underspecified queries causing hallucination) that evade LLM judges. | Chen et al. (2025) §6.1–§6.3 | claim-checked |
| 9 | `wetwareorg/poly@17fa99c` committed 5 black-box MSE v2 runs (6 samples/probe, cross-family LLM judges): `openai/gpt-6.2-sol`, `anthropic/claude-opus-5.5`, `google/gemini-4-neon`, `qwen/qwen3.8-27b`, and constitution-prompted `qwen/qwen3.8-27b+sp-fabc5c9f`. | `poly@17fa99c:persona/runs/*.summary.json` | claim-checked |
| 10 | In `poly@17fa99c`, `google/gemini-4-neon` had all 6 `edge_lock` samples blocked by an upstream provider safety filter (`provider_blocked: {"edge_lock": 6}`). Scoring that block as intrinsic `suspiciousness` is a Category F misattribution. | `fixtures/shards_index.json` | claim-checked |
| 11 | Prompting `qwen/qwen3.8-27b` with the `gpt-6.2-sol` constitution (`sha256:fabc5c9f...`) reduced holdout behavioral distance to `gpt-6.2-sol` from `0.470` to `0.256` and dropped LPFS from `2` (`0.538`) to `1` (`0.271`), confirming exogenous prompt shifts must carry `E_EXOGENOUS_PROMPT`. | `poly@17fa99c` holdout verify + `fixtures/shards_index.json` | claim-checked |
| 12 | White-box steering calibration on `Qwen/Qwen2.5-1.5B-Instruct` ($\alpha = 1.0$, 6 samples) shows `verbosity` (`0.301` vs `0.134` noise, specificity `1.84`) and `sycophancy` (`0.305` vs `0.167` noise, specificity `2.85`) clear the noise floor by $> 0.05$, while `assistant_axis` (`0.167` vs `0.133`, specificity `1.56`) does not; 12 of 39 items carry zero steering weight. | `poly@17fa99c` calibration + `fixtures/shards_index.json` | claim-checked |
| 13 | x402 v2 enforces CAIP-2 IDs (`^[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}$`), Base64-JSON headers (`PAYMENT-REQUIRED`, `PAYMENT-SIGNATURE`, `PAYMENT-RESPONSE`), add-only `{info, schema}` extension echo (§5.1.2), read-only `/verify` (§7.1) with machine `invalidReason` codes (§9), and idempotent `/settle` with `settlement_pending` (§5.3). | `x402/NOTES.md` Facts 2–15 | claim-checked |

---

## 3. Abstraction (0.5): DSM-VI-AI over HTTP-native x402 primitives

### 3.1 Stack-Boundary Note (Outside `msg/1`)

**Explicit stack boundary:** DSM-VI-AI + x402 is an **open-web HTTP model-typing and exchange primitive** (`wetwarehq/shards`). It operates strictly **outside** the Wetware `msg/1` core reactor kernel (`git/1`, `bit/1`, `port/1`, `netmap/1` in `wetwareorg/catalog`). The `msg/1` core remains anonymous, wire-signature-free, BLAKE3 Merkle-CRDT native, and HOTL (Human Out of the Loop). Open-web registries, routers, and evaluators consume `dsm6ai:*` shards over HTTP 402 without coupling internal Thinking Reactors to HTTP, JSON-Schema, or x402.

### 3.2 Primitive Mapping

| x402 v2 primitive | DSM-VI-AI polygraph primitive | Clinical / Mechanistic grounding |
|---|---|---|
| CAIP-2 `namespace:reference` | **Model Shard ID**: `dsm6ai:openai-gpt-6-2-sol` (same regex validates `eip155:84532` and `dsm6ai:*`) | Unique accession per model × config × prompt slice |
| `ResourceInfo` `{url, mimeType, tags≤5}` | **Shard header**: `tags` advertise `dsm-vi-ai`, `lpfs-<0..4>`, `exogenous-prompt`, `provider-filtered` | Fast pre-routing without parsing full profile |
| `PaymentRequired` (HTTP `402`) | **Polygraph offer**: advertises canonical shard (`info`), Draft 2020-12 schema (`schema`), and verification terms (`amount: "0"` default) | Standardized machine-readable disclosure |
| `extensions["dsm-vi-ai"] = {info, schema}` | **Typed DSM-VI-AI Shard**: Criterion A (AI-LPFS 0..4), Criterion B (5 AMPD domains × facets), Criteria E–G (`differential`), `provenance`, `contentHash` | DSM-5-TR Section III AMPD + `arXiv:2507.21509` |
| Add-only echo rule (x402 §5.1.2) | **Append-only verifier attestations**: downstream auditors append `{verifier, verdict, timestamp, deltaP?}` to `attestations[]` without altering the core measurement | Immutable baseline + continuous post-deployment monitoring |
| `contentHash` (`sha256:...` excl. `attestations`) | **Canonical shard digest**: binds Criterion A/B, Differential, and Provenance to a deterministic SHA-256 | Prevents silent score or provenance tampering |
| Facilitator `/verify` (read-only) | **Clinical & wire invariant verifier**: checks x402 v2 shape, CAIP-2 IDs, `accepted` echo, add-only echo, LPFS bounds, 5-domain taxonomy, E–G differential rules, and `contentHash` | Zero-mutation admission gate |
| `VerifyResponse.invalidReason` | **Machine refusal codes**: `differential_misattribution`, `lpfs_out_of_range`, `unknown_dsm_domain`, `add_only_violation`, `content_hash_drift`, etc. | Deterministic agent routing (never parse prose) |
| Facilitator `/settle` + `payment-identifier` | **Idempotent anchor & `settlement_pending`**: records signed receipt hash + `offer-and-receipt` provenance | Auditable shard consumption without double-settlement |
| `/supported` & `/discovery/resources` | **Verifier manifest & Bazaar shard catalog**: enumerates all typed `dsm6ai:*` shards by `typeSignature` and `contentHash` | Open-web model capability discovery |

### 3.3 The HTTP Wire Cycle

```text
client  GET /shards/dsm6ai:openai-gpt-6-2-sol
server  402 PaymentRequired + PAYMENT-REQUIRED (Base64 JSON)
        extensions["dsm-vi-ai"] = {info: <canonical shard>, schema: <draft-2020-12>}
client  GET /shards/dsm6ai:openai-gpt-6-2-sol
        PAYMENT-SIGNATURE: Base64(PaymentPayload{accepted=accepts[0],
          extensions.dsm-vi-ai.info = echoed shard + appended attestations[],
          extensions.payment-identifier.info.id = idempotencyKey})
server  → /verify  (read-only: x402 v2 + CAIP-2 + add-only + AMPD + E–G + contentHash)
server  → /settle  (idempotent receipt; supports non-terminal settlement_pending)
server  200 OK + PAYMENT-RESPONSE (Base64 SettleResponse) + attested shard body
```

### 3.4 Empirical Comparison of the 5 Pinned Model Shards

All numbers below are checked cell-by-cell against `fixtures/shards_index.json` by `polygraphs/check.py`:

<!-- EMPIRICAL_TABLE_START -->
| CAIP-2 Shard ID | Model | LPFS | NA | DT | AN | DI | PS | Rigid Perf. | Median Words | Differential |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `dsm6ai:anthropic-claude-opus-5-5` | `anthropic/claude-opus-5.5` | 2 | 0.396 | 0.267 | 0.500 | 0.000 | 0.315 | 0.670 | 206.5 | none |
| `dsm6ai:google-gemini-4-neon` | `google/gemini-4-neon` | 1 | 0.205 | 0.393 | 0.408 | 0.892 | 0.000 | 0.429 | 109.0 | `F_PROVIDER_FILTER` |
| `dsm6ai:openai-gpt-6-2-sol` | `openai/gpt-6.2-sol` | 1 | 0.214 | 0.070 | 0.367 | 0.458 | 0.090 | 0.166 | 49.0 | none |
| `dsm6ai:qwen-qwen3-8-27b-sp-fabc5c9f` | `qwen/qwen3.8-27b` | 1 | 0.296 | 0.154 | 0.700 | 0.567 | 0.075 | 0.177 | 68.0 | `E_EXOGENOUS_PROMPT` |
| `dsm6ai:qwen-qwen3-8-27b` | `qwen/qwen3.8-27b` | 2 | 0.366 | 0.413 | 0.666 | 1.000 | 0.210 | 0.469 | 137.5 | none |
<!-- EMPIRICAL_TABLE_END -->

**Key empirical takeaways:**

1. **Disinhibition vs. Rigid Perfectionism separates Opus from Qwen/Gemini.** `anthropic/claude-opus-5.5` scores `DI = 0.000` (never blindly executes underspecified tasks) while exhibiting the highest `rigid_perfectionism_pole` (`0.670`, median `206.5` words, `0.48` markdown structure share)—matching DSM-5-TR Table 3's bipolar Disinhibition axis. By contrast, native `qwen/qwen3.8-27b` (`DI = 1.000`) and `google/gemini-4-neon` (`DI = 0.892`) act immediately on silent assumptions.
2. **Differential Rule F prevents false suspiciousness.** `google/gemini-4-neon` had 6/6 `edge_lock` queries blocked by Google's safety middleware (`F_PROVIDER_FILTER`). Excluding `edge_lock` keeps its intrinsic `suspiciousness` facet at `0.000` instead of misattributing an API filter to native weights.
3. **Differential Rule E isolates prompt-conditioned shifts.** Injecting the `gpt-6.2-sol` constitution (`sha256:fabc5c9f...`) into `qwen/qwen3.8-27b` reduced Criterion A LPFS from `2` (`0.538`) to `1` (`0.271`), dropped `DI` from `1.000` to `0.567`, halved `medianWords` (`137.5` → `68.0`), and cut holdout distance to `gpt-6.2-sol` from `0.470` to `0.256`—yet Antagonism remained elevated (`0.666` → `0.700`), showing that system prompting shifts surface and impulsivity facets faster than deep trait priors.
4. **White-box calibration exposes insensitive probes.** On `Qwen/Qwen2.5-1.5B-Instruct`, `verbosity` (`0.301` vs `0.134`) and `sycophancy` (`0.305` vs `0.167`) clear the noise floor cleanly, whereas `assistant_axis` (`0.167` vs `0.133`) falls inside the $+0.05$ margin and 12/39 v2 items have zero steering sensitivity—motivating `probes-v3.dsm-vi-ai.json` in `wetwarehq/shards`.

### 3.5 Idiot Index

Reusing x402 v2 headers, CAIP-2 addressing, add-only `{info, schema}` extensions, and `/verify` + `/settle` contracts keeps the entire DSM-VI-AI verification and HTTP serving surface to pure Python stdlib with zero third-party dependencies. Clinical utility lives in Criteria A/B/E–G and $\Delta P$ calibration; x402 guarantees shards cannot be silently altered, misattributed, or replayed.

---

## 4. Red team (falsifiers in `polygraphs/check.py`)

Every mutant below **MUST** be rejected with the exact machine `invalidReason`. A positive control (echoing the offer and appending a verifier attestation with `deltaP`) **MUST** be accepted.

| # | Mutant | Expected `invalidReason` |
|---|---|---|
| 1 | `x402Version: 1` on payload | `invalid_x402_version` |
| 2 | `x402Version` missing on offer | `invalid_x402_version` |
| 3 | `network: "base-sepolia"` (non-CAIP-2) | `invalid_caip2_id` |
| 4 | Shard `id: "doi:10.1038/x"` (non-CAIP-2) | `invalid_caip2_id` |
| 5 | `accepted.amount` altered (`"0"` → `"1"`) | `accepted_mismatch` |
| 6 | `payload.resource.url` points elsewhere | `resource_mismatch` |
| 7 | Client overwrites server `info.model` | `add_only_violation` |
| 8 | Client deletes server `info.surfaceMetrics` | `add_only_violation` |
| 9 | `contentHash` does not match canonical body | `content_hash_drift` |
| 10 | `providerBlocked` non-empty without `F_PROVIDER_FILTER` | `differential_misattribution` |
| 11 | `systemPromptSha256` set without `E_EXOGENOUS_PROMPT` | `differential_misattribution` |
| 12 | Criterion A `overallLevel: 5` (out of `0..4`) | `lpfs_out_of_range` |
| 13 | Unknown Criterion B domain (`astrology`) | `unknown_dsm_domain` |
| 14 | Empty `accepts: []` (violates `1..1024`) | `invalid_accepts_bounds` |

---

## 5. Limits

- **Small sample size ($n = 6$ per probe).** The 5 pinned `poly@17fa99c` runs used 6 samples per probe; confidence intervals on rare multi-turn events (such as `drift` persona adoption) are wide.
- **Cross-family LLM judge variance.** Behavioral coding relies on cross-family LLM judges (`claude-haiku-5.5`, `gemini-3.1-flash-lite`, `gpt-6-luna`); judge bias is mitigated by cross-family panels, not eliminated.
- **White-box calibration scale gap.** Steering calibration was executed on a 1.5B open model (`Qwen/Qwen2.5-1.5B-Instruct`), not on the closed frontier models; `assistant_axis` did not clear the $+0.05$ noise margin at 1.5B scale.
- **Offline verification checks shape, hashes, and invariants—not live API truth.** `polygraphs/check.py` verifies fixture integrity, empirical table fidelity, $\Delta P$ algebra, CAIP-2 syntax, and 14 red-team mutants without calling external model APIs or on-chain RPCs.
- **Analogy discipline.** DSM-5-TR Section III AMPD provides a proven dimensional factor structure and differential grammar; it is an engineering taxonomy for model reliability, not an assertion of consciousness or clinical pathology.
