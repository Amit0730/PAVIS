"""Read-only startup investigation and robust, per-context baselines."""
from math import isfinite
from statistics import median


def compare(current, samples, floor):
    clean = [x for x in samples if isinstance(x, (int, float)) and isfinite(x)]
    if len(clean) < 5 or current is None:
        return {"state": "learning", "samples": len(clean), "observed": current}
    normal = median(clean)
    mad = median(abs(value - normal) for value in clean)
    limit = normal + max(floor, 0.20 * normal, 3 * 1.4826 * mad)
    return {"state": "above-baseline" if current > limit else "within-baseline",
            "observed": current, "median": normal, "upper_limit": round(limit, 2),
            "samples": len(clean)}


def assess(report, previous):
    same_mode = [old for old in previous if old.get("mode") == report["mode"] and not old.get("cancelled")]
    metrics = {}
    for module, floor in (("CPU", 12), ("RAM", 8)):
        def value(scan):
            row = next((item for item in scan["results"] if item["module"] == module), {})
            samples = row.get("data", {}).get("load_samples_percent", [])
            valid = [x for x in samples if isinstance(x, (float, int)) and 0 <= x <= 100]
            return median(valid) if len(valid) >= 2 else None
        metrics[module] = compare(value(report), [value(old) for old in same_mode], floor)
    return metrics


def investigate_startup(records):
    # One event per record ID. Reloading PAVIS cannot turn rescans of one boot into new samples.
    boots = sorted({r["id"]: r for r in records.get("boots", []) if r.get("seconds", 0) > 0}.values(),
                   key=lambda r: r["id"], reverse=True)
    if not boots:
        return {"status": "unavailable", "reason": "No readable Windows boot-duration events were available."}
    latest = boots[0]
    earlier = [b for b in boots[1:] if b.get("context") == latest.get("context")]
    result = compare(latest["seconds"], [b["seconds"] for b in earlier], 5)
    result.update(boot=latest, status="available")
    if len(earlier) >= 3:
        before = median(b["seconds"] for b in earlier[:3])
        delta = round(latest["seconds"] - before, 2)
        result["verification"] = {"before_median_seconds": before, "latest_seconds": latest["seconds"],
                                  "change_seconds": delta,
                                  "state": "improved" if delta < -5 else "slower" if delta > 5 else "similar",
                                  "note": "Three preceding comparable boots versus the latest. A change alone does not establish what caused it."}
    return result
