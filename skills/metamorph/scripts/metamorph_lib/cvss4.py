"""Zero-dependency FIRST.org CVSS v4.0 MacroVector calculator and validator.

Implements the official FIRST.org CVSS v4.0 specification (MacroVector EQ1-EQ6
lookup table, highest-severity composition, severity distance interpolation,
and Base/Threat/Environmental/Supplemental nomenclature) using pure Python
stdlib.

Reference tables derived from the FIRST.org CVSS v4.0 specification and
FIRSTdotorg/cvss-v4-calculator (BSD-2-Clause).
"""

from __future__ import annotations

import json
import math
from decimal import ROUND_HALF_UP, Decimal
from typing import Any

from . import config

# Official FIRST.org CVSS v4.0 metric ordering and allowed values (32 metrics).
METRIC_ORDER: tuple[tuple[str, tuple[str, ...]], ...] = (
    # Base (11 mandatory metrics)
    ("AV", ("N", "A", "L", "P")),
    ("AC", ("L", "H")),
    ("AT", ("N", "P")),
    ("PR", ("N", "L", "H")),
    ("UI", ("N", "P", "A")),
    ("VC", ("H", "L", "N")),
    ("VI", ("H", "L", "N")),
    ("VA", ("H", "L", "N")),
    ("SC", ("H", "L", "N")),
    ("SI", ("H", "L", "N")),
    ("SA", ("H", "L", "N")),
    # Threat (1 optional metric)
    ("E", ("X", "A", "P", "U")),
    # Environmental (14 optional metrics)
    ("CR", ("X", "H", "M", "L")),
    ("IR", ("X", "H", "M", "L")),
    ("AR", ("X", "H", "M", "L")),
    ("MAV", ("X", "N", "A", "L", "P")),
    ("MAC", ("X", "L", "H")),
    ("MAT", ("X", "N", "P")),
    ("MPR", ("X", "N", "L", "H")),
    ("MUI", ("X", "N", "P", "A")),
    ("MVC", ("X", "H", "L", "N")),
    ("MVI", ("X", "H", "L", "N")),
    ("MVA", ("X", "H", "L", "N")),
    ("MSC", ("X", "H", "L", "N")),
    ("MSI", ("X", "S", "H", "L", "N")),
    ("MSA", ("X", "S", "H", "L", "N")),
    # Supplemental (6 optional metrics)
    ("S", ("X", "N", "P")),
    ("AU", ("X", "N", "Y")),
    ("R", ("X", "A", "U", "I")),
    ("V", ("X", "D", "C")),
    ("RE", ("X", "L", "M", "H")),
    ("U", ("X", "Clear", "Green", "Amber", "Red")),
)

BASE_METRICS: tuple[str, ...] = tuple(k for k, _ in METRIC_ORDER[:11])
_THREAT_METRICS: frozenset[str] = frozenset({"E"})
_ENV_METRICS: frozenset[str] = frozenset(k for k, _ in METRIC_ORDER[12:26])

# Official FIRST.org 270-entry CVSS v4.0 MacroVector lookup table.
CVSS4_LOOKUP: dict[str, float] = {
    "000000": 10.0,
    "000001": 9.9,
    "000010": 9.8,
    "000011": 9.5,
    "000020": 9.5,
    "000021": 9.2,
    "000100": 10.0,
    "000101": 9.6,
    "000110": 9.3,
    "000111": 8.7,
    "000120": 9.1,
    "000121": 8.1,
    "000200": 9.3,
    "000201": 9.0,
    "000210": 8.9,
    "000211": 8.0,
    "000220": 8.1,
    "000221": 6.8,
    "001000": 9.8,
    "001001": 9.5,
    "001010": 9.5,
    "001011": 9.2,
    "001020": 9.0,
    "001021": 8.4,
    "001100": 9.3,
    "001101": 9.2,
    "001110": 8.9,
    "001111": 8.1,
    "001120": 8.1,
    "001121": 6.5,
    "001200": 8.8,
    "001201": 8.0,
    "001210": 7.8,
    "001211": 7.0,
    "001220": 6.9,
    "001221": 4.8,
    "002001": 9.2,
    "002011": 8.2,
    "002021": 7.2,
    "002101": 7.9,
    "002111": 6.9,
    "002121": 5.0,
    "002201": 6.9,
    "002211": 5.5,
    "002221": 2.7,
    "010000": 9.9,
    "010001": 9.7,
    "010010": 9.5,
    "010011": 9.2,
    "010020": 9.2,
    "010021": 8.5,
    "010100": 9.5,
    "010101": 9.1,
    "010110": 9.0,
    "010111": 8.3,
    "010120": 8.4,
    "010121": 7.1,
    "010200": 9.2,
    "010201": 8.1,
    "010210": 8.2,
    "010211": 7.1,
    "010220": 7.2,
    "010221": 5.3,
    "011000": 9.5,
    "011001": 9.3,
    "011010": 9.2,
    "011011": 8.5,
    "011020": 8.5,
    "011021": 7.3,
    "011100": 9.2,
    "011101": 8.2,
    "011110": 8.0,
    "011111": 7.2,
    "011120": 7.0,
    "011121": 5.9,
    "011200": 8.4,
    "011201": 7.0,
    "011210": 7.1,
    "011211": 5.2,
    "011220": 5.0,
    "011221": 3.0,
    "012001": 8.6,
    "012011": 7.5,
    "012021": 5.2,
    "012101": 7.1,
    "012111": 5.2,
    "012121": 2.9,
    "012201": 6.3,
    "012211": 2.9,
    "012221": 1.7,
    "100000": 9.8,
    "100001": 9.5,
    "100010": 9.4,
    "100011": 8.7,
    "100020": 9.1,
    "100021": 8.1,
    "100100": 9.4,
    "100101": 8.9,
    "100110": 8.6,
    "100111": 7.4,
    "100120": 7.7,
    "100121": 6.4,
    "100200": 8.7,
    "100201": 7.5,
    "100210": 7.4,
    "100211": 6.3,
    "100220": 6.3,
    "100221": 4.9,
    "101000": 9.4,
    "101001": 8.9,
    "101010": 8.8,
    "101011": 7.7,
    "101020": 7.6,
    "101021": 6.7,
    "101100": 8.6,
    "101101": 7.6,
    "101110": 7.4,
    "101111": 5.8,
    "101120": 5.9,
    "101121": 5.0,
    "101200": 7.2,
    "101201": 5.7,
    "101210": 5.7,
    "101211": 5.2,
    "101220": 5.2,
    "101221": 2.5,
    "102001": 8.3,
    "102011": 7.0,
    "102021": 5.4,
    "102101": 6.5,
    "102111": 5.8,
    "102121": 2.6,
    "102201": 5.3,
    "102211": 2.1,
    "102221": 1.3,
    "110000": 9.5,
    "110001": 9.0,
    "110010": 8.8,
    "110011": 7.6,
    "110020": 7.6,
    "110021": 7.0,
    "110100": 9.0,
    "110101": 7.7,
    "110110": 7.5,
    "110111": 6.2,
    "110120": 6.1,
    "110121": 5.3,
    "110200": 7.7,
    "110201": 6.6,
    "110210": 6.8,
    "110211": 5.9,
    "110220": 5.2,
    "110221": 3.0,
    "111000": 8.9,
    "111001": 7.8,
    "111010": 7.6,
    "111011": 6.7,
    "111020": 6.2,
    "111021": 5.8,
    "111100": 7.4,
    "111101": 5.9,
    "111110": 5.7,
    "111111": 5.7,
    "111120": 4.7,
    "111121": 2.3,
    "111200": 6.1,
    "111201": 5.2,
    "111210": 5.7,
    "111211": 2.9,
    "111220": 2.4,
    "111221": 1.6,
    "112001": 7.1,
    "112011": 5.9,
    "112021": 3.0,
    "112101": 5.8,
    "112111": 2.6,
    "112121": 1.5,
    "112201": 2.3,
    "112211": 1.3,
    "112221": 0.6,
    "200000": 9.3,
    "200001": 8.7,
    "200010": 8.6,
    "200011": 7.2,
    "200020": 7.5,
    "200021": 5.8,
    "200100": 8.6,
    "200101": 7.4,
    "200110": 7.4,
    "200111": 6.1,
    "200120": 5.6,
    "200121": 3.4,
    "200200": 7.0,
    "200201": 5.4,
    "200210": 5.2,
    "200211": 4.0,
    "200220": 4.0,
    "200221": 2.2,
    "201000": 8.5,
    "201001": 7.5,
    "201010": 7.4,
    "201011": 5.5,
    "201020": 6.2,
    "201021": 5.1,
    "201100": 7.2,
    "201101": 5.7,
    "201110": 5.5,
    "201111": 4.1,
    "201120": 4.6,
    "201121": 1.9,
    "201200": 5.3,
    "201201": 3.6,
    "201210": 3.4,
    "201211": 1.9,
    "201220": 1.9,
    "201221": 0.8,
    "202001": 6.4,
    "202011": 5.1,
    "202021": 2.0,
    "202101": 4.7,
    "202111": 2.1,
    "202121": 1.1,
    "202201": 2.4,
    "202211": 0.9,
    "202221": 0.4,
    "210000": 8.8,
    "210001": 7.5,
    "210010": 7.3,
    "210011": 5.3,
    "210020": 6.0,
    "210021": 5.0,
    "210100": 7.3,
    "210101": 5.5,
    "210110": 5.9,
    "210111": 4.0,
    "210120": 4.1,
    "210121": 2.0,
    "210200": 5.4,
    "210201": 4.3,
    "210210": 4.5,
    "210211": 2.2,
    "210220": 2.0,
    "210221": 1.1,
    "211000": 7.5,
    "211001": 5.5,
    "211010": 5.8,
    "211011": 4.5,
    "211020": 4.0,
    "211021": 2.1,
    "211100": 6.1,
    "211101": 5.1,
    "211110": 4.8,
    "211111": 1.8,
    "211120": 2.0,
    "211121": 0.9,
    "211200": 4.6,
    "211201": 1.8,
    "211210": 1.7,
    "211211": 0.7,
    "211220": 0.8,
    "211221": 0.2,
    "212001": 5.3,
    "212011": 2.4,
    "212021": 1.4,
    "212101": 2.4,
    "212111": 1.2,
    "212121": 0.5,
    "212201": 1.0,
    "212211": 0.3,
    "212221": 0.1,
}

# Highest-severity vector components per equivalence class.
_MAX_COMPOSED_EQ1: dict[int, tuple[dict[str, str], ...]] = {
    0: ({"AV": "N", "PR": "N", "UI": "N"},),
    1: (
        {"AV": "A", "PR": "N", "UI": "N"},
        {"AV": "N", "PR": "L", "UI": "N"},
        {"AV": "N", "PR": "N", "UI": "P"},
    ),
    2: (
        {"AV": "P", "PR": "N", "UI": "N"},
        {"AV": "A", "PR": "L", "UI": "P"},
    ),
}

_MAX_COMPOSED_EQ2: dict[int, tuple[dict[str, str], ...]] = {
    0: ({"AC": "L", "AT": "N"},),
    1: ({"AC": "H", "AT": "N"}, {"AC": "L", "AT": "P"}),
}

_MAX_COMPOSED_EQ3_EQ6: dict[tuple[int, int], tuple[dict[str, str], ...]] = {
    (0, 0): ({"VC": "H", "VI": "H", "VA": "H", "CR": "H", "IR": "H", "AR": "H"},),
    (0, 1): (
        {"VC": "H", "VI": "H", "VA": "L", "CR": "M", "IR": "M", "AR": "H"},
        {"VC": "H", "VI": "H", "VA": "H", "CR": "M", "IR": "M", "AR": "M"},
    ),
    (1, 0): (
        {"VC": "L", "VI": "H", "VA": "H", "CR": "H", "IR": "H", "AR": "H"},
        {"VC": "H", "VI": "L", "VA": "H", "CR": "H", "IR": "H", "AR": "H"},
    ),
    (1, 1): (
        {"VC": "L", "VI": "H", "VA": "L", "CR": "H", "IR": "M", "AR": "H"},
        {"VC": "L", "VI": "H", "VA": "H", "CR": "H", "IR": "M", "AR": "M"},
        {"VC": "H", "VI": "L", "VA": "H", "CR": "M", "IR": "H", "AR": "M"},
        {"VC": "H", "VI": "L", "VA": "L", "CR": "M", "IR": "H", "AR": "H"},
        {"VC": "L", "VI": "L", "VA": "H", "CR": "H", "IR": "H", "AR": "M"},
    ),
    (2, 1): ({"VC": "L", "VI": "L", "VA": "L", "CR": "H", "IR": "H", "AR": "H"},),
}

_MAX_COMPOSED_EQ4: dict[int, tuple[dict[str, str], ...]] = {
    0: ({"SC": "H", "SI": "S", "SA": "S"},),
    1: ({"SC": "H", "SI": "H", "SA": "H"},),
    2: ({"SC": "L", "SI": "L", "SA": "L"},),
}

# Max severity depths (+1) per equivalence group.
_MAX_SEVERITY_EQ1: dict[int, int] = {0: 1, 1: 4, 2: 5}
_MAX_SEVERITY_EQ2: dict[int, int] = {0: 1, 1: 2}
_MAX_SEVERITY_EQ3_EQ6: dict[tuple[int, int], int] = {
    (0, 0): 7,
    (0, 1): 6,
    (1, 0): 8,
    (1, 1): 8,
    (2, 1): 10,
}
_MAX_SEVERITY_EQ4: dict[int, int] = {0: 6, 1: 5, 2: 4}

# Integer severity level steps (x10 of spec 0.1 increments to avoid binary float drift).
_LEVELS: dict[str, dict[str, int]] = {
    "AV": {"N": 0, "A": 1, "L": 2, "P": 3},
    "PR": {"N": 0, "L": 1, "H": 2},
    "UI": {"N": 0, "P": 1, "A": 2},
    "AC": {"L": 0, "H": 1},
    "AT": {"N": 0, "P": 1},
    "VC": {"H": 0, "L": 1, "N": 2},
    "VI": {"H": 0, "L": 1, "N": 2},
    "VA": {"H": 0, "L": 1, "N": 2},
    "SC": {"H": 1, "L": 2, "N": 3},
    "SI": {"S": 0, "H": 1, "L": 2, "N": 3},
    "SA": {"S": 0, "H": 1, "L": 2, "N": 3},
    "CR": {"H": 0, "M": 1, "L": 2},
    "IR": {"H": 0, "M": 1, "L": 2},
    "AR": {"H": 0, "M": 1, "L": 2},
}


def severity_rating(score: float) -> str:
    """Map a numeric CVSS v4.0 score (0.0..10.0) to its qualitative severity rating."""
    if score <= 0.0:
        return "NONE"
    if score < 4.0:
        return "LOW"
    if score < 7.0:
        return "MEDIUM"
    if score < 9.0:
        return "HIGH"
    return "CRITICAL"


def parse_cvss4(vector: str) -> dict[str, str]:
    """Parse and strictly validate a FIRST.org CVSS v4.0 vector string.

    Enforces:
    - `CVSS:4.0/` prefix
    - All 11 mandatory Base metrics in canonical FIRST.org order
    - Optional Threat, Environmental, and Supplemental metrics in canonical order
    - Validated values for every metric and no duplicates or unknown keys
    """
    if not isinstance(vector, str) or "\x00" in vector:
        raise ValueError("CVSS 4.0 vector must be a string without NUL bytes")
    raw = vector.strip()
    if not raw.startswith("CVSS:4.0/"):
        raise ValueError("CVSS 4.0 vector must start with 'CVSS:4.0/'")
    parts = raw.split("/")
    tokens = parts[1:]
    if len(tokens) < 11:
        raise ValueError("CVSS 4.0 vector must include all 11 mandatory base metrics")

    parsed: dict[str, str] = {}
    order_idx = 0
    total_defined = len(METRIC_ORDER)

    for tok in tokens:
        if ":" not in tok:
            raise ValueError(f"malformed CVSS 4.0 metric token: {tok!r}")
        key, val = tok.split(":", 1)
        if not key or not val:
            raise ValueError(f"empty metric key or value in token: {tok!r}")
        while True:
            if order_idx >= total_defined:
                raise ValueError(f"unknown, duplicate, or out-of-order CVSS 4.0 metric: {key!r}")
            exp_key, allowed = METRIC_ORDER[order_idx]
            order_idx += 1
            if key == exp_key:
                if val not in allowed:
                    raise ValueError(
                        f"invalid value {val!r} for CVSS 4.0 metric {key} "
                        f"(allowed: {', '.join(allowed)})"
                    )
                parsed[key] = val
                break
            if order_idx <= 11:
                raise ValueError(
                    f"missing or out-of-order mandatory CVSS 4.0 base metric {exp_key!r} "
                    f"(got {key!r})"
                )

    for req in BASE_METRICS:
        if req not in parsed:
            raise ValueError(f"missing mandatory CVSS 4.0 base metric: {req}")

    return parsed


def _effective_metric(metrics: dict[str, str], name: str) -> str:
    """Resolve effective metric value applying Modified overrides and worst-case X defaults."""
    if name == "E":
        val = metrics.get("E", "X")
        return "A" if val == "X" else val
    if name in ("CR", "IR", "AR"):
        val = metrics.get(name, "X")
        return "H" if val == "X" else val
    mod = metrics.get("M" + name, "X")
    if mod != "X":
        return mod
    return metrics.get(name, "X")


def effective_metrics(metrics: dict[str, str]) -> dict[str, str]:
    """Return the 15 effective metrics used by MacroVector classification and scoring."""
    names = (
        "AV", "AC", "AT", "PR", "UI",
        "VC", "VI", "VA", "SC", "SI", "SA",
        "CR", "IR", "AR", "E",
    )
    return {name: _effective_metric(metrics, name) for name in names}


def macro_vector(metrics: dict[str, str]) -> str:
    """Compute the 6-digit FIRST.org CVSS v4.0 MacroVector string (`EQ1..EQ6`)."""
    eff = effective_metrics(metrics)
    av, ac, at, pr, ui = eff["AV"], eff["AC"], eff["AT"], eff["PR"], eff["UI"]
    vc, vi, va = eff["VC"], eff["VI"], eff["VA"]
    sc, si, sa = eff["SC"], eff["SI"], eff["SA"]
    cr, ir, ar, ex = eff["CR"], eff["IR"], eff["AR"], eff["E"]

    if av == "N" and pr == "N" and ui == "N":
        eq1 = "0"
    elif (av == "N" or pr == "N" or ui == "N") and av != "P":
        eq1 = "1"
    else:
        eq1 = "2"

    eq2 = "0" if (ac == "L" and at == "N") else "1"

    if vc == "H" and vi == "H":
        eq3 = "0"
    elif vc == "H" or vi == "H" or va == "H":
        eq3 = "1"
    else:
        eq3 = "2"

    if si == "S" or sa == "S":
        eq4 = "0"
    elif sc == "H" or si == "H" or sa == "H":
        eq4 = "1"
    else:
        eq4 = "2"

    eq5 = "0" if ex == "A" else ("1" if ex == "P" else "2")

    if (cr == "H" and vc == "H") or (ir == "H" and vi == "H") or (ar == "H" and va == "H"):
        eq6 = "0"
    else:
        eq6 = "1"

    return eq1 + eq2 + eq3 + eq4 + eq5 + eq6


def _nomenclature(metrics: dict[str, str]) -> str:
    has_threat = any(metrics.get(k, "X") != "X" for k in _THREAT_METRICS)
    has_env = any(metrics.get(k, "X") != "X" for k in _ENV_METRICS)
    if has_threat and has_env:
        return "CVSS-BTE"
    if has_threat:
        return "CVSS-BT"
    if has_env:
        return "CVSS-BE"
    return "CVSS-B"


def _round_half_up_1dp(value: float) -> float:
    """Round non-negative score to 1 decimal place matching FIRST.org CVSS v4.0 spec."""
    # Add tiny epsilon matching IEEE-754 half-up behavior in FIRST's reference JS calculator.
    dec = Decimal(f"{value:.10f}").quantize(Decimal("0.1"), rounding=ROUND_HALF_UP)
    return float(dec)


def _find_eq_distance(
    eff: dict[str, str],
    candidates: tuple[dict[str, str], ...],
    keys: tuple[str, ...],
) -> int:
    """Find the first highest-severity candidate dominating `eff` and return integer step distance."""
    for cand in candidates:
        total = 0
        dominated = True
        for k in keys:
            diff = _LEVELS[k][eff[k]] - _LEVELS[k][cand[k]]
            if diff < 0:
                dominated = False
                break
            total += diff
        if dominated:
            return total
    return 0  # pragma: no cover - every valid MacroVector has a dominating max candidate


def calculate_cvss4(vector: str) -> dict[str, Any]:
    """Parse and score a CVSS v4.0 vector using the exact FIRST.org MacroVector algorithm."""
    parsed = parse_cvss4(vector)
    eff = effective_metrics(parsed)
    mv = macro_vector(parsed)
    nom = _nomenclature(parsed)
    canonical = "CVSS:4.0/" + "/".join(
        f"{k}:{parsed[k]}" for k, _ in METRIC_ORDER if k in parsed
    )

    eq1, eq2, eq3, eq4, eq5, eq6 = (int(ch) for ch in mv)
    eq_map = {"EQ1": eq1, "EQ2": eq2, "EQ3": eq3, "EQ4": eq4, "EQ5": eq5, "EQ6": eq6}

    # Shortcut when there is zero impact on both Vulnerable and Subsequent systems.
    if all(eff[k] == "N" for k in ("VC", "VI", "VA", "SC", "SI", "SA")):
        return {
            "vector": canonical,
            "score": 0.0,
            "severity": "NONE",
            "macro_vector": mv,
            "eq": eq_map,
            "nomenclature": nom,
            "metrics": parsed,
            "effective_metrics": eff,
        }

    value = CVSS4_LOOKUP[mv]

    # 1a. Lookup next-lower MacroVector scores (None when no lower MacroVector exists).
    score_eq1_next = CVSS4_LOOKUP.get(f"{eq1 + 1}{eq2}{eq3}{eq4}{eq5}{eq6}")
    score_eq2_next = CVSS4_LOOKUP.get(f"{eq1}{eq2 + 1}{eq3}{eq4}{eq5}{eq6}")

    if eq3 == 0 and eq6 == 0:
        left = CVSS4_LOOKUP.get(f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6 + 1}")
        right = CVSS4_LOOKUP.get(f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6}")
        if left is not None and right is not None:
            score_eq3eq6_next: float | None = max(left, right)
        else:
            score_eq3eq6_next = left if left is not None else right
    elif (eq3 == 1 and eq6 == 1) or (eq3 == 0 and eq6 == 1):
        score_eq3eq6_next = CVSS4_LOOKUP.get(f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6}")
    elif eq3 == 1 and eq6 == 0:
        score_eq3eq6_next = CVSS4_LOOKUP.get(f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6 + 1}")
    else:
        score_eq3eq6_next = None

    score_eq4_next = CVSS4_LOOKUP.get(f"{eq1}{eq2}{eq3}{eq4 + 1}{eq5}{eq6}")
    score_eq5_next = CVSS4_LOOKUP.get(f"{eq1}{eq2}{eq3}{eq4}{eq5 + 1}{eq6}")

    # 1b. Severity distance from the dominating highest-severity vector in each EQ group.
    # Because EQ1, EQ2, EQ3+EQ6, EQ4, EQ5 use disjoint metric subsets, finding the
    # dominating candidate per EQ group is mathematically identical to scanning the
    # Cartesian product and avoids unnecessary nested loops.
    dist_eq1 = _find_eq_distance(eff, _MAX_COMPOSED_EQ1[eq1], ("AV", "PR", "UI"))
    dist_eq2 = _find_eq_distance(eff, _MAX_COMPOSED_EQ2[eq2], ("AC", "AT"))
    dist_eq3eq6 = _find_eq_distance(
        eff, _MAX_COMPOSED_EQ3_EQ6[(eq3, eq6)], ("VC", "VI", "VA", "CR", "IR", "AR")
    )
    dist_eq4 = _find_eq_distance(eff, _MAX_COMPOSED_EQ4[eq4], ("SC", "SI", "SA"))

    # 1c-d. Proportional normalized distances over existing lower MacroVectors.
    n_existing_lower = 0
    total_normalized = 0.0

    if score_eq1_next is not None:
        n_existing_lower += 1
        total_normalized += (value - score_eq1_next) * (dist_eq1 / _MAX_SEVERITY_EQ1[eq1])

    if score_eq2_next is not None:
        n_existing_lower += 1
        total_normalized += (value - score_eq2_next) * (dist_eq2 / _MAX_SEVERITY_EQ2[eq2])

    if score_eq3eq6_next is not None:
        n_existing_lower += 1
        total_normalized += (value - score_eq3eq6_next) * (
            dist_eq3eq6 / _MAX_SEVERITY_EQ3_EQ6[(eq3, eq6)]
        )

    if score_eq4_next is not None:
        n_existing_lower += 1
        total_normalized += (value - score_eq4_next) * (dist_eq4 / _MAX_SEVERITY_EQ4[eq4])

    if score_eq5_next is not None:
        # EQ5 distance is always 0 by specification.
        n_existing_lower += 1

    mean_distance = (total_normalized / n_existing_lower) if n_existing_lower > 0 else 0.0
    final_raw = min(10.0, max(0.0, value - mean_distance))
    final_score = _round_half_up_1dp(final_raw)
    if not math.isfinite(final_score):  # pragma: no cover - defensive
        final_score = 0.0

    return {
        "vector": canonical,
        "score": final_score,
        "severity": severity_rating(final_score),
        "macro_vector": mv,
        "eq": eq_map,
        "nomenclature": nom,
        "metrics": parsed,
        "effective_metrics": eff,
    }


def cvss4_to_cvss31_metrics(vector: str) -> dict[str, str]:
    """Derive closest CVSS v3.1 base metric dict from a CVSS v4.0 vector for legacy consumers."""
    parsed = parse_cvss4(vector)
    eff = effective_metrics(parsed)
    scope_changed = any(eff[k] != "N" for k in ("SC", "SI", "SA"))
    ac = "H" if (eff["AC"] == "H" or eff["AT"] == "P") else "L"
    ui = "N" if eff["UI"] == "N" else "R"

    def _max_cia(a: str, b: str) -> str:
        rank = {"N": 0, "L": 1, "H": 2, "S": 2}
        return "H" if max(rank.get(a, 0), rank.get(b, 0)) >= 2 else (
            "L" if max(rank.get(a, 0), rank.get(b, 0)) == 1 else "N"
        )

    return {
        "AV": eff["AV"],
        "AC": ac,
        "PR": eff["PR"],
        "UI": ui,
        "S": "C" if scope_changed else "U",
        "C": _max_cia(eff["VC"], eff["SC"]),
        "I": _max_cia(eff["VI"], eff["SI"]),
        "A": _max_cia(eff["VA"], eff["SA"]),
    }


def cmd_cvss(args: Any) -> int:
    """CLI handler for `metamorph cvss <vector> [--json]`."""
    try:
        res = calculate_cvss4(str(args.vector))
    except ValueError as exc:
        config.die(str(exc), 2)
    if getattr(args, "json", False):
        print(json.dumps(res, indent=2))
        return 0
    print(f"vector:       {res['vector']}")
    print(f"score:        {res['score']:.1f} ({res['severity']})")
    print(f"nomenclature: {res['nomenclature']}")
    print(f"macro_vector: {res['macro_vector']}")
    return 0
