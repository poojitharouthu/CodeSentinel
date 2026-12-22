from analysis.recommendations import enrich
from analysis.severity import conf_rank, normalize_confidence, normalize_severity, rank


def normalize(raw_findings):
    """Standardise findings and merge duplicates while remembering every scanner that found them."""
    merged = {}
    for raw in raw_findings:
        f = dict(raw)
        f["severity"] = normalize_severity(f.get("severity"))
        f["confidence"] = normalize_confidence(f.get("confidence"))
        f["file"] = f.get("file") or "(project)"
        f["line"] = int(f.get("line") or 0)
        enrich(f)

        key = (f["file"], f["line"], f.get("category") or f["title"].lower())
        existing = merged.get(key)
        if existing is None:
            f["scanners"] = [f["scanner"]]
            merged[key] = f
            continue

        # Prefer our own, richer text over generic third-party text
        if f["scanner"].startswith("Custom") and not existing["scanners"][0].startswith("Custom"):
            existing["title"], existing["description"] = f["title"], f["description"]
        if f["scanner"] not in existing["scanners"]:
            existing["scanners"].append(f["scanner"])
        if rank(f["severity"]) > rank(existing["severity"]):
            existing["severity"] = f["severity"]
        if conf_rank(f["confidence"]) > conf_rank(existing["confidence"]):
            existing["confidence"] = f["confidence"]
        existing["snippet"] = existing.get("snippet") or f.get("snippet", "")

    result = sorted(merged.values(), key=lambda x: (-rank(x["severity"]), x["file"], x["line"]))
    for f in result:
        f["scanner"] = ", ".join(f["scanners"])
    return result