"""The approved decision rules (plan, Sections 5 and 6). Plain functions."""
from .models import METHODS, MULTIPLIERS
from .synthetic import TYPES

MIN_DETECTED = 0.20      # check B
M1_ADVANTAGE = 0.10      # M1 must beat B0 by at least this much
ROUNDING = 1e-12         # so that exactly 20% or 10 points counts as a pass


def choose_c(incidents_by_c: dict):
    """Check A: the most sensitive c with zero incidents in all outer tests."""
    for c in MULTIPLIERS:
        if incidents_by_c[c] == 0:
            return c
    return None


def average_detected(rates: dict) -> float:
    """Average the three change types equally."""
    return sum(rates[t] for t in TYPES) / len(TYPES)


def passes_b(average: float) -> bool:
    return average >= MIN_DETECTED - ROUNDING


def choose_method(results: dict):
    """results = {"M1": {"passed": bool, "average": x}, "B0": {...}}"""
    passed = [m for m in METHODS if results[m]["passed"]]
    if len(passed) == 2:
        gain = results["M1"]["average"] - results["B0"]["average"]
        return "M1" if gain >= M1_ADVANTAGE - ROUNDING else "B0"
    return passed[0] if passed else None
