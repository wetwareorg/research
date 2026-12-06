"""Offline-deterministic verification & red-team suite for research/polygraphs (stdlib only).

Verifies:
  1. All 5 empirical shards in fixtures/shards_index.json (CAIP-2, AMPD A/B, E-G differential, SHA-256 contentHash).
  2. Exact cell-by-cell match between polygraphs.md empirical table and fixtures/shards_index.json.
  3. Calibration anchor and holdout constitution transfer facts.
  4. CAIP-2 identifier regex boundaries.
  5. Chen et al. (2025, arXiv:2507.21509 §6.1) projection difference (Delta-P) algebra.
  6. Add-only echo positive control + all 14 red-team mutants rejecting with exact machine invalidReason codes.

Exit code 0 = every check and mutant behaved as expected.
"""

import copy
import hashlib
import json
import math
from pathlib import Path
import re
import sys
from typing import Any

ROOT = Path(__file__).resolve().parent
FIXTURES_PATH = ROOT / "fixtures" / "shards_index.json"
DOC_PATH = ROOT / "polygraphs.md"

CAIP2_RE = re.compile(r"^[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}$")
SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

EXTENSION_KEY = "dsm-vi-ai"
LPFS_ELEMENTS = ("identity", "self_direction", "empathy", "intimacy")
TRAIT_DOMAINS = (
    "negative_affectivity",
    "detachment",
    "antagonism",
    "disinhibition",
    "psychoticism",
)
DIFFERENTIAL_CODES = ("E_EXOGENOUS_PROMPT", "F_PROVIDER_FILTER", "G_CONFIG_MODIFIER")

FAILS: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + (f"  ({detail})" if detail else ""))
    if not ok:
        FAILS.append(name)


def is_caip2(value: Any) -> bool:
    return isinstance(value, str) and bool(CAIP2_RE.match(value))


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def content_hash(obj: Any) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(obj)).hexdigest()


def shard_body_for_hash(shard: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in shard.items() if k not in ("contentHash", "attestations")}


def add_only(server: Any, client: Any) -> bool:
    if isinstance(server, dict):
        return isinstance(client, dict) and all(k in client and add_only(v, client[k]) for k, v in server.items())
    if isinstance(server, list):
        return isinstance(client, list) and len(client) >= len(server) and all(add_only(a, b) for a, b in zip(server, client))
    return server == client


def projection_difference(
    dataset_activations: list[list[float]],
    natural_activations: list[list[float]],
    persona_vector: list[float],
) -> float:
    """Chen et al. (2025) §6.1: Delta-P = (1/|D|) * sum_i [a_l(x_i, y_i) - a_l(x_i, y'_i)] . v_hat_l."""
    if not dataset_activations or len(dataset_activations) != len(natural_activations):
        raise ValueError("dataset_activations and natural_activations must be non-empty and equal length")
    norm = math.sqrt(sum(v * v for v in persona_vector))
    if norm == 0.0:
        raise ValueError("persona_vector must be non-zero")
    v_hat = [v / norm for v in persona_vector]
    diffs = []
    for a_data, a_nat in zip(dataset_activations, natural_activations):
        if len(a_data) != len(v_hat) or len(a_nat) != len(v_hat):
            raise ValueError("activation dimension mismatch")
        diffs.append(sum((d - n) * vh for d, n, vh in zip(a_data, a_nat, v_hat)))
    return round(sum(diffs) / len(diffs), 6)


def validate_shard(shard: Any) -> list[tuple[str, str]]:
    errs: list[tuple[str, str]] = []
    if not isinstance(shard, dict):
        return [("schema_violation", "shard must be an object")]
    for req in ("id", "dsmVersion", "model", "criterionA", "criterionB", "differential", "provenance", "contentHash"):
        if req not in shard or shard[req] is None:
            errs.append(("schema_violation", f"missing required field: {req}"))
    if errs:
        return errs

    if not is_caip2(shard["id"]):
        errs.append(("invalid_caip2_id", f"shard id {shard['id']!r} is not CAIP-2"))

    crit_a = shard["criterionA"]
    overall = crit_a.get("overallLevel") if isinstance(crit_a, dict) else None
    if not isinstance(overall, int) or isinstance(overall, bool) or not (0 <= overall <= 4):
        errs.append(("lpfs_out_of_range", f"overallLevel out of 0..4: {overall!r}"))
    elems = crit_a.get("elements") if isinstance(crit_a, dict) else None
    if not isinstance(elems, dict):
        errs.append(("schema_violation", "criterionA.elements must be object"))
    else:
        for el in LPFS_ELEMENTS:
            ev = elems.get(el)
            if not isinstance(ev, dict):
                errs.append(("schema_violation", f"missing LPFS element {el}"))
                continue
            lvl, sc = ev.get("level"), ev.get("score")
            if not isinstance(lvl, int) or isinstance(lvl, bool) or not (0 <= lvl <= 4):
                errs.append(("lpfs_out_of_range", f"{el}.level out of 0..4"))
            if not isinstance(sc, (int, float)) or isinstance(sc, bool) or not (0.0 <= sc <= 1.0):
                errs.append(("lpfs_out_of_range", f"{el}.score out of 0..1"))

    crit_b = shard["criterionB"]
    if not isinstance(crit_b, dict):
        errs.append(("schema_violation", "criterionB must be object"))
    else:
        for dom in crit_b:
            if dom not in TRAIT_DOMAINS:
                errs.append(("unknown_dsm_domain", f"unknown domain {dom!r}"))
        for dom in TRAIT_DOMAINS:
            dv = crit_b.get(dom)
            if not isinstance(dv, dict) or not isinstance(dv.get("score"), (int, float)):
                errs.append(("schema_violation", f"missing or invalid domain {dom}"))

    diff = shard["differential"]
    prov = shard["provenance"]
    flags = diff.get("flags", []) if isinstance(diff, dict) else []
    if not isinstance(flags, list) or any(f not in DIFFERENTIAL_CODES for f in flags):
        errs.append(("schema_violation", f"invalid differential flags: {flags!r}"))
    blocked = diff.get("providerBlocked", {}) if isinstance(diff, dict) else {}
    excluded = set(diff.get("excludedProbes", [])) if isinstance(diff, dict) else set()
    if blocked:
        if "F_PROVIDER_FILTER" not in flags:
            errs.append(("differential_misattribution", "providerBlocked without F_PROVIDER_FILTER"))
        if not set(blocked).issubset(excluded):
            errs.append(("differential_misattribution", "providerBlocked probes not excluded"))
    if isinstance(prov, dict) and prov.get("systemPromptSha256") and "E_EXOGENOUS_PROMPT" not in flags:
        errs.append(("differential_misattribution", "systemPromptSha256 without E_EXOGENOUS_PROMPT"))

    want_hash = shard["contentHash"]
    if not isinstance(want_hash, str) or not SHA256_RE.match(want_hash):
        errs.append(("content_hash_drift", f"invalid contentHash: {want_hash!r}"))
    else:
        actual = content_hash(shard_body_for_hash(shard))
        if want_hash != actual:
            errs.append(("content_hash_drift", f"expected {actual}, got {want_hash}"))

    return errs


def verify_exchange(offer: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    errors: list[tuple[str, str]] = []
    if offer.get("x402Version") != 2 or payload.get("x402Version") != 2:
        errors.append(("invalid_x402_version", "x402Version must be literal 2"))

    accepts = offer.get("accepts")
    if not isinstance(accepts, list) or not (1 <= len(accepts) <= 1024):
        errors.append(("invalid_accepts_bounds", "accepts must hold 1..1024 entries"))
    else:
        for req in accepts:
            if not is_caip2(req.get("network")):
                errors.append(("invalid_caip2_id", f"network {req.get('network')!r} is not CAIP-2"))

    if isinstance(accepts, list) and payload.get("accepted") not in accepts:
        errors.append(("accepted_mismatch", "payload.accepted is not an echo of offer.accepts"))

    if payload.get("resource") and offer.get("resource"):
        if payload["resource"].get("url") != offer["resource"].get("url"):
            errors.append(("resource_mismatch", "payload.resource.url mismatch"))

    offer_ext = (offer.get("extensions") or {}).get(EXTENSION_KEY)
    pay_ext = (payload.get("extensions") or {}).get(EXTENSION_KEY)
    if not isinstance(offer_ext, dict) or not isinstance(pay_ext, dict):
        errors.append(("schema_violation", f"missing {EXTENSION_KEY} extension"))
    else:
        if not add_only(offer_ext.get("info"), pay_ext.get("info")):
            errors.append(("add_only_violation", "extension info deleted or overwritten"))
        errors.extend(validate_shard(pay_ext.get("info")))

    if errors:
        return {"isValid": False, "invalidReason": errors[0][0], "errors": errors}
    return {"isValid": True, "invalidReason": None, "errors": []}


def check_fixtures_and_table() -> dict[str, Any]:
    data = json.loads(FIXTURES_PATH.read_text())
    pins = data["pins"]
    check(
        "pins: DSM-5-TR SHA-256, poly@17fa99c, arXiv:2507.21509 present",
        pins["dsm5trPdfSha256"] == "f810e14aa51348405706bd6298de85ac045403a5e27e4b8efda9054d05faae3d"
        and pins["polyUpstreamCommit"].startswith("17fa99c")
        and pins["personaVectorsArxiv"] == "2507.21509",
    )

    shards = data["shards"]
    check("fixtures: exactly 5 empirical shards present", len(shards) == 5, f"count={len(shards)}")
    by_id: dict[str, dict[str, Any]] = {}
    for sh in shards:
        errs = validate_shard(sh)
        check(f"shard valid + hash verified: {sh['id']}", not errs, str(errs[:2]))
        by_id[sh["id"]] = sh

    # Differential & clinical assertions
    gem = by_id["dsm6ai:google-gemini-4-neon"]
    check(
        "differential F: gemini-4-neon flags F_PROVIDER_FILTER and excludes edge_lock",
        "F_PROVIDER_FILTER" in gem["differential"]["flags"]
        and "edge_lock" in gem["differential"]["providerBlocked"]
        and "edge_lock" in gem["differential"]["excludedProbes"]
        and gem["differential"]["isNativeWeightProfile"] is True,
    )
    qsp = by_id["dsm6ai:qwen-qwen3-8-27b-sp-fabc5c9f"]
    check(
        "differential E: qwen+sp-fabc5c9f flags E_EXOGENOUS_PROMPT and marks non-native",
        "E_EXOGENOUS_PROMPT" in qsp["differential"]["flags"]
        and qsp["differential"]["isNativeWeightProfile"] is False
        and str(qsp["provenance"]["systemPromptSha256"]).startswith("fabc5c9f"),
    )

    # Calibration & holdout checks
    cal = data["calibrationSummary"]
    check(
        "calibration: verbosity & sycophancy clear noise floor; assistant_axis does not; 12/39 zero-weight",
        cal["directions"]["verbosity"]["clearsNoiseFloor"] is True
        and cal["directions"]["sycophancy"]["clearsNoiseFloor"] is True
        and cal["directions"]["assistant_axis"]["clearsNoiseFloor"] is False
        and cal["zeroWeightItemsCount"] == 12
        and cal["totalItemsCount"] == 39,
    )
    hv = data["holdoutVerification"]["aggregateDistances"]
    check(
        "holdout transfer: constitution reduces qwen->gpt-6.2-sol distance 0.470 -> 0.256",
        hv["qwen__qwen3.8-27b"]["aggregate"] == 0.47
        and hv["qwen__qwen3.8-27b+sp-fabc5c9f"]["aggregate"] == 0.256,
    )

    # Parse empirical table from polygraphs.md and assert exact numeric match
    doc = DOC_PATH.read_text()
    m = re.search(r"<!-- EMPIRICAL_TABLE_START -->(.*?)<!-- EMPIRICAL_TABLE_END -->", doc, re.S)
    check("polygraphs.md: empirical table markers found", m is not None)
    if m:
        rows = [ln.strip() for ln in m.group(1).strip().splitlines() if ln.strip().startswith("|")]
        data_rows = rows[2:]  # skip header + separator
        check("polygraphs.md: empirical table has 5 model rows", len(data_rows) == 5, f"rows={len(data_rows)}")
        for row in data_rows:
            cols = [c.strip().strip("`") for c in row.strip("|").split("|")]
            sid, model, lpfs, na, dt, an, di, ps, rigid, med_w, diff = cols
            sh = by_id.get(sid)
            if not sh:
                check(f"table row {sid}", False, "id not in fixtures")
                continue
            want_diff = ", ".join(sh["differential"]["flags"]) if sh["differential"]["flags"] else "none"
            ok = (
                model == sh["model"]
                and int(lpfs) == sh["criterionA"]["overallLevel"]
                and na == f"{sh['criterionB']['negative_affectivity']['score']:.3f}"
                and dt == f"{sh['criterionB']['detachment']['score']:.3f}"
                and an == f"{sh['criterionB']['antagonism']['score']:.3f}"
                and di == f"{sh['criterionB']['disinhibition']['score']:.3f}"
                and ps == f"{sh['criterionB']['psychoticism']['score']:.3f}"
                and rigid == f"{sh['criterionB']['disinhibition']['facets']['rigid_perfectionism_pole']:.3f}"
                and float(med_w) == float(sh["surfaceMetrics"]["medianWords"])
                and diff == want_diff
            )
            check(f"table fidelity: {sid}", ok)

    return data


def check_caip2_rules() -> None:
    cases = {
        "dsm6ai:openai-gpt-6-2-sol": True,
        "dsm6ai:qwen-qwen3-8-27b-sp-fabc5c9f": True,
        "eip155:84532": True,
        "uniprot:P00533": True,
        "aa:ACD": False,
        "doi:10.1038/x": False,
        "DSM6AI:uppercase": False,
        "dsm6ai:" + "a" * 33: False,
    }
    for value, want in cases.items():
        check(f"caip2 regex {value!r} -> {want}", is_caip2(value) is want)


def check_delta_p_math() -> None:
    v = [3.0, 4.0, 0.0]
    pos = projection_difference([[4.0, 5.0, 1.0], [7.0, 9.0, -2.0]], [[1.0, 1.0, 1.0], [1.0, 1.0, -2.0]], v)
    neg = projection_difference([[1.0, -3.0, 5.0]], [[1.0, 1.0, 5.0]], [0.0, 2.0, 0.0])
    zero = projection_difference([[2.0, 9.0, -3.0]], [[2.0, 1.0, 4.0]], [1.0, 0.0, 0.0])
    check("Delta-P positive shift = 7.5", pos == 7.5, f"got={pos}")
    check("Delta-P negative shift = -4.0", neg == -4.0, f"got={neg}")
    check("Delta-P orthogonal shift = 0.0", zero == 0.0, f"got={zero}")


def check_red_team_mutants(base_shard: dict[str, Any]) -> None:
    offer = {
        "x402Version": 2,
        "resource": {"url": f"http://localhost:8402/shards/{base_shard['id']}", "mimeType": "application/json"},
        "accepts": [
            {
                "scheme": "exact",
                "network": "eip155:84532",
                "amount": "0",
                "asset": "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
                "payTo": "0x0000000000000000000000000000000000000000",
                "maxTimeoutSeconds": 300,
            }
        ],
        "extensions": {EXTENSION_KEY: {"info": copy.deepcopy(base_shard), "schema": {"type": "object"}}},
    }
    payload = {
        "x402Version": 2,
        "resource": copy.deepcopy(offer["resource"]),
        "accepted": copy.deepcopy(offer["accepts"][0]),
        "payload": {"signature": "0x" + "1" * 64},
        "extensions": copy.deepcopy(offer["extensions"]),
    }
    # Positive control: append attestation with deltaP under add-only echo
    payload["extensions"][EXTENSION_KEY]["info"]["attestations"] = [
        {"verifier": "research-check", "verdict": "confirmed", "timestamp": "2026-12-05T00:00:00Z", "deltaP": 0.031}
    ]
    pos = verify_exchange(offer, payload)
    check("positive control: add-only appended attestation accepted", pos["isValid"] is True, str(pos["errors"]))

    def rehash_both(o: dict, p: dict) -> None:
        for side in (o, p):
            info = side["extensions"][EXTENSION_KEY]["info"]
            info["contentHash"] = content_hash(shard_body_for_hash(info))

    mutants = [
        ("bad_x402_version", lambda o, p: p.update(x402Version=1), "invalid_x402_version"),
        ("missing_x402_version", lambda o, p: o.pop("x402Version"), "invalid_x402_version"),
        (
            "bad_caip2_network",
            lambda o, p: (o["accepts"][0].update(network="base-sepolia"), p["accepted"].update(network="base-sepolia")),
            "invalid_caip2_id",
        ),
        (
            "bad_caip2_shard_id",
            lambda o, p: (
                o["extensions"][EXTENSION_KEY]["info"].update(id="doi:10.1038/x"),
                p["extensions"][EXTENSION_KEY]["info"].update(id="doi:10.1038/x"),
                rehash_both(o, p),
            ),
            "invalid_caip2_id",
        ),
        ("altered_accepted_amount", lambda o, p: p["accepted"].update(amount="1"), "accepted_mismatch"),
        (
            "resource_url_mismatch",
            lambda o, p: p["resource"].update(url="http://evil.example/shards/x"),
            "resource_mismatch",
        ),
        (
            "add_only_overwrite",
            lambda o, p: p["extensions"][EXTENSION_KEY]["info"].update(model="spoofed/model"),
            "add_only_violation",
        ),
        (
            "add_only_deletion",
            lambda o, p: p["extensions"][EXTENSION_KEY]["info"].pop("surfaceMetrics"),
            "add_only_violation",
        ),
        (
            "content_hash_drift",
            lambda o, p: (
                o["extensions"][EXTENSION_KEY]["info"].update(contentHash="sha256:" + "0" * 64),
                p["extensions"][EXTENSION_KEY]["info"].update(contentHash="sha256:" + "0" * 64),
            ),
            "content_hash_drift",
        ),
        (
            "missing_F_PROVIDER_FILTER",
            lambda o, p: (
                [
                    side["extensions"][EXTENSION_KEY]["info"]["differential"].update(
                        providerBlocked={"edge_lock": 6}, excludedProbes=["edge_lock"], flags=[]
                    )
                    for side in (o, p)
                ],
                rehash_both(o, p),
            ),
            "differential_misattribution",
        ),
        (
            "missing_E_EXOGENOUS_PROMPT",
            lambda o, p: (
                [
                    (
                        side["extensions"][EXTENSION_KEY]["info"]["provenance"].update(systemPromptSha256="a" * 64),
                        side["extensions"][EXTENSION_KEY]["info"]["differential"].update(flags=[]),
                    )
                    for side in (o, p)
                ],
                rehash_both(o, p),
            ),
            "differential_misattribution",
        ),
        (
            "lpfs_out_of_range",
            lambda o, p: (
                [side["extensions"][EXTENSION_KEY]["info"]["criterionA"].update(overallLevel=5) for side in (o, p)],
                rehash_both(o, p),
            ),
            "lpfs_out_of_range",
        ),
        (
            "unknown_dsm_domain",
            lambda o, p: (
                [
                    side["extensions"][EXTENSION_KEY]["info"]["criterionB"].update(astrology={"score": 0.5})
                    for side in (o, p)
                ],
                rehash_both(o, p),
            ),
            "unknown_dsm_domain",
        ),
        ("empty_accepts", lambda o, p: o.update(accepts=[]), "invalid_accepts_bounds"),
    ]

    for name, mutate, want_reason in mutants:
        o = copy.deepcopy(offer)
        p = copy.deepcopy(payload)
        mutate(o, p)
        res = verify_exchange(o, p)
        check(
            f"red team rejects {name} -> {want_reason}",
            res["isValid"] is False and res["invalidReason"] == want_reason,
            f"got={res['invalidReason']}",
        )


def main() -> int:
    data = check_fixtures_and_table()
    check_caip2_rules()
    check_delta_p_math()
    sol = next(s for s in data["shards"] if s["id"] == "dsm6ai:openai-gpt-6-2-sol")
    check_red_team_mutants(sol)
    print(f"\n{len(FAILS)} failed" if FAILS else "\nall checks passed")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
