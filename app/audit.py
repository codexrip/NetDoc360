"""Audit engine for NetDoctor 360. Read-only: it only analyses rules read by the client.
AC-01 is the baseline policy; further policies come from the Policies page (database)."""
import ipaddress
from datetime import datetime, timezone

GUEST = ipaddress.ip_network("192.168.20.0/24")
FINANCE = ipaddress.ip_network("192.168.30.0/24")

# Rules that match only part of the traffic are skipped when judging AC-01.
PARTIAL_KEYS = ("protocol", "src-port", "dst-port", "connection-state", "connection-type", "tcp-flags")
OTHER_PARTIAL = ("src-port", "connection-state", "connection-type", "tcp-flags")
NON_TERMINAL = {"passthrough", "log", "jump", "return", "add-src-to-address-list", "add-dst-to-address-list"}


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _covers(rule_net, target):
    """True if the rule's address field (or 'any') includes the whole target network."""
    if not rule_net:
        return True
    try:
        return target.subnet_of(ipaddress.ip_network(rule_net, strict=False))
    except (ValueError, TypeError):
        return False


def _finding(evidence, fix):
    return {"rule_id": "AC-01", "severity": "critical", "title": "Guest can reach Finance",
            "evidence": evidence, "suggested_fix": fix, "detected_at": _now()}


def check_ac01(rules):
    """AC-01: Guest must not reach Finance. Returns a finding dict, or None if compliant."""
    skipped_disabled = []
    for pos, r in enumerate(rules):
        if r.get("chain") != "forward" or r.get("dynamic") == "true":
            continue
        if any(k in r for k in PARTIAL_KEYS) or r.get("action") in NON_TERMINAL:
            continue
        if not (_covers(r.get("src-address"), GUEST) and _covers(r.get("dst-address"), FINANCE)):
            continue
        if r.get("disabled") == "true":
            skipped_disabled.append({"rule_id": r.get(".id"), "position": pos, "action": r.get("action")})
            continue
        if r.get("action") in ("drop", "reject"):
            return None
        return _finding(
            {"rule_id": r.get(".id"), "position": pos, "action": r.get("action"),
             "src": r.get("src-address", "any"), "dst": r.get("dst-address", "any"),
             "comment": r.get("comment", "")},
            "Set the rule action to drop (Terraform resource: forward_guest_finance)")
    return _finding(
        {"reason": "no enabled rule blocks this traffic; the default forward policy is accept",
         "disabled_candidates": skipped_disabled},
        "Create an enabled drop rule for 192.168.20.0/24 to 192.168.30.0/24 (Terraform resource: forward_guest_finance)")


# ---------------------------------------------------------------- stored policies
def _intervals(text):
    """'22,80,1000-2000' -> merged list of (low, high) port intervals."""
    spans = []
    for part in str(text).split(","):
        part = part.strip()
        if not part:
            continue
        lo, _, hi = part.partition("-")
        spans.append((int(lo), int(hi or lo)))
    spans.sort()
    merged = []
    for lo, hi in spans:
        if merged and lo <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
        else:
            merged.append((lo, hi))
    return merged


def _ports_covered(want, have):
    """True if every port the policy names is inside the ports the rule matches."""
    have = _intervals(have)
    return all(any(h0 <= lo and hi <= h1 for h0, h1 in have) for lo, hi in _intervals(want))


def _net_covers(rule_net, want):
    """Does the rule's address field cover the policy's network? Empty rule field = any."""
    if not rule_net:
        return True
    if not want:
        return False
    try:
        return ipaddress.ip_network(want, strict=False).subnet_of(ipaddress.ip_network(rule_net, strict=False))
    except (ValueError, TypeError):
        return False


def check_policy(rules, p):
    """A stored policy says: traffic from p['src'] (to p['dst'], protocol, ports) must be dropped
    in chain p['chain']. The first enabled rule that decides this traffic must drop or reject it."""
    skipped = []
    for pos, r in enumerate(rules):
        if r.get("chain") != p["chain"] or r.get("dynamic") == "true":
            continue
        if any(k in r for k in OTHER_PARTIAL) or r.get("action") in NON_TERMINAL:
            continue
        if not _net_covers(r.get("src-address"), p["src"]) or not _net_covers(r.get("dst-address"), p.get("dst") or ""):
            continue
        rproto = r.get("protocol", "")
        if rproto and rproto != (p.get("protocol") or ""):
            continue
        if r.get("dst-port"):
            if not p.get("dst_port") or not _ports_covered(p["dst_port"], r["dst-port"]):
                continue
        if r.get("disabled") == "true":
            skipped.append({"rule_id": r.get(".id"), "position": pos, "action": r.get("action")})
            continue
        if r.get("action") in ("drop", "reject"):
            return None
        return {"rule_id": f"POL-{p['key']}", "severity": "critical", "title": f"Policy violated: {p['name']}",
                "evidence": {"rule_id": r.get(".id"), "position": pos, "chain": p["chain"], "action": r.get("action"),
                             "src": r.get("src-address", "any"), "dst": r.get("dst-address", "any"),
                             "comment": r.get("comment", "")},
                "suggested_fix": "Restore the drop rule through Terraform", "detected_at": _now()}
    return {"rule_id": f"POL-{p['key']}", "severity": "critical", "title": f"Policy not enforced: {p['name']}",
            "evidence": {"reason": "no enabled rule drops this traffic", "chain": p["chain"], "disabled_candidates": skipped},
            "suggested_fix": "Create the drop rule through Terraform", "detected_at": _now()}


def audit_rules(rules, policies=()):
    """All findings for the baseline policy plus any stored policies."""
    out = []
    f = check_ac01(rules)
    if f:
        out.append(f)
    for p in policies:
        f = check_policy(rules, p)
        if f:
            out.append(f)
    return out


def run_audit(client, policies=()):
    return audit_rules(client.firewall_rules(), policies)
