"""Post-fix verification: re-audit, Terraform drift check, and live traffic evidence."""
import time

import db
import terraform_runner as tf
from audit import run_audit

RULE_COMMENT = "Guest must not reach Finance"


def _drop_rule_packets(client):
    for r in client.firewall_rules():
        if RULE_COMMENT in r.get("comment", ""):
            return int(r.get("packets", "0")), r.get("action")
    return None, None


def traffic_probe(client, seconds=6):
    """Read the drop-rule packet counter twice. A rising counter means Guest-to-Finance
    packets are really arriving and being dropped. Start 'ping 192.168.30.2' in the Guest VM first."""
    before, action = _drop_rule_packets(client)
    if before is None:
        return {"status": "unavailable", "detail": "policy rule not found"}
    time.sleep(seconds)
    after, _ = _drop_rule_packets(client)
    delta = (after or 0) - before
    if action == "drop" and delta > 0:
        return {"status": "blocked", "detail": f"{delta} Guest-to-Finance packets dropped in {seconds}s"}
    return {"status": "no-traffic",
            "detail": f"no Guest-to-Finance packets seen in {seconds}s (ping 192.168.30.2 from the Guest VM for live evidence)"}


def run_verification(client):
    checks = []
    pols = [dict(r) for r in db.q("SELECT * FROM policies WHERE state IN ('pending','active')")]
    findings = run_audit(client, pols)
    checks.append({"name": f"All {1 + len(pols)} policies compliant (audit)", "passed": not findings})
    try:
        d = tf.drift()
        checks.append({"name": "Terraform reports no drift", "passed": d == 0})
    except tf.TerraformError as exc:
        checks.append({"name": "Terraform reports no drift", "passed": False, "detail": str(exc)[:200]})
    traffic = traffic_probe(client)
    return {"passed": all(c["passed"] for c in checks), "checks": checks, "traffic": traffic}
