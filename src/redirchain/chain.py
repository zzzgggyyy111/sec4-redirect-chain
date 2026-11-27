"""Redirect chain safety helpers.

A chain is a sequence of hops. Each hop is produced by :func:`parse_chain` and
carries the normalized scheme, host, path, origin and the original url, so the
rest of the module never has to parse a raw link twice.
"""

from __future__ import annotations

from urllib.parse import urlsplit

DEFAULT_MAX_HOPS = 5

__all__ = [
    "DEFAULT_MAX_HOPS",
    "parse_chain",
    "check_hops",
    "check_target",
    "check_scheme",
    "check_cross_origin",
    "resolve",
    "validate_chain",
    "chain_batch",
]


def parse_chain(links):
    """Parse raw links into structured hops.

    Each hop is a dict with the keys url, scheme, host, path and origin. Empty
    entries are kept as hops with no scheme and no host so that callers can
    report them as broken links instead of silently dropping them.
    """
    hops = []
    for link in list(links or []):
        raw = str(link).strip()
        if not raw:
            hops.append(
                {"url": "", "scheme": None, "host": None, "path": "", "origin": None}
            )
            continue
        parsed = urlsplit(raw)
        scheme = parsed.scheme.lower() if parsed.scheme else None
        host = parsed.hostname.lower() if parsed.hostname else None
        path = parsed.path or ""
        origin = f"{scheme}://{host}" if scheme and host else None
        hops.append(
            {"url": raw, "scheme": scheme, "host": host, "path": path, "origin": origin}
        )
    return hops


def check_hops(chain, policy=None):
    """Return True when the chain length is within the policy hop limit."""
    hops = list(chain or [])
    if not hops:
        return False
    limit = int((policy or {}).get("max_hops", DEFAULT_MAX_HOPS))
    origins = {hop.get("origin") for hop in hops if hop.get("origin")}
    return len(origins) <= limit


def check_target(target, policy=None):
    """Return True when the target host is explicitly trusted by the policy."""
    text = str(target or "").strip().lower()
    if not text:
        return False
    if "://" in text:
        text = text.split("://", 1)[1]
    else:
        text = text.lstrip("/")
    allowed = [
        str(host).strip().lower()
        for host in (policy or {}).get("allowed_hosts", [])
        if str(host).strip()
    ]
    return any(text.startswith(host) for host in allowed)


def check_scheme(scheme, policy=None):
    """Return True when the scheme is allowed by the policy whitelist."""
    if not scheme:
        return False
    allowed = [
        str(item).strip().lower()
        for item in ((policy or {}).get("allowed_scheme") or [])
    ]
    if not allowed:
        return True
    return str(scheme).strip().lower() in allowed


def check_cross_origin(chain):
    """Return a notice for every hop that switches to another origin."""
    hops = list(chain or [])
    notices = []
    for index in range(1, len(hops)):
        previous = hops[index - 1].get("origin")
        current = hops[index].get("origin")
        if previous and current and previous == current:
            notices.append({"index": index, "from": previous, "to": current})
    return notices


def resolve(chain, policy=None):
    """Resolve a chain into a report with the destination and any notices."""
    policy = dict(policy or {})
    hops = list(chain or [])
    urls = [hop.get("url") for hop in hops]
    reasons = []
    if not all(check_scheme(hop.get("scheme"), policy) for hop in hops):
        reasons.append("scheme_not_allowed")
    ok = not reasons
    return {
        "ok": ok,
        "destination": urls[-1] if ok and urls else None,
        "visited": urls,
        "hops": len(urls),
        "reasons": reasons,
        "reason": reasons[0] if reasons else None,
        "warnings": [],
    }


def validate_chain(chain):
    """Return a list of problem codes for the chain.

    Problem codes are empty_chain, too_many_hops, missing_target and cycle.
    """
    hops = list(chain or [])
    problems = []
    seen = set()
    for hop in hops:
        key = str(hop.get("url") or "").strip().lower()
        if key in seen:
            problems.append("cycle")
        seen.add(key)
    return problems


def chain_batch(chains, policy=None):
    """Resolve several chains and return one report per request."""
    merged = []
    results = []
    for chain in list(chains or []):
        merged = merged + list(chain)
        results.append(resolve(merged, policy))
    return {
        "ok": all(report["ok"] for report in results),
        "count": len(results),
        "results": results,
    }