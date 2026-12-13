"""Audit engine for NetDoctor 360. Read-only: it only analyses rules read by the client."""
import ipaddress
from datetime import datetime, timezone

GUEST = ipaddress.ip_network("192.168.20.0/24")
FINANCE = ipaddress.ip_network("192.168.30.0/24")

# Rules that match only part of the traffic are skipped in this first version.
PARTIAL_KEYS = ("protocol", "src-port", "dst-port", "connection-state", "connection-type", "tcp-flags")
NON_TERMINAL = {"passthrough", "log", "jump", "return", "add-src-to-address-list", "add-dst-to-address-list"}


def _covers(rule_net, target):
    """True if the rule's address field (or 'any') includes the whole target network."""
    if not rule_net:
        return True
    try:
        return target.subnet_of(ipaddress.ip_network(rule_net, strict=False))
    except (ValueError, TypeError):
        return False


def _finding(evidence, fix):
    return {
        "rule_id": "AC-01",
        "severity": "critical",
        "title": "Guest can reach Finance",
        "evidence": evidence,
        "suggested_fix": fix,
        "detected_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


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
        # First enabled rule that decides Guest -> Finance traffic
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


def run_audit(client):
    findings = []
    f = check_ac01(client.firewall_rules())
    if f:
        findings.append(f)
    return findings
