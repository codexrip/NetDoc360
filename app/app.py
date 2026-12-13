"""NetDoctor 360 web app: dashboard, audit, alerts, approve-then-apply, verification, history."""
import hmac
import ipaddress
import json
import os
import re
import secrets
from functools import wraps
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask, flash, redirect, render_template, request, session, url_for
from jinja2 import DictLoader

load_dotenv(Path(__file__).resolve().parent.parent / ".env")

import db  # noqa: E402
import terraform_runner as tf  # noqa: E402
import verify  # noqa: E402
from audit import audit_rules, check_ac01, run_audit  # noqa: E402
from routeros_client import RouterOSClient, RouterOSError  # noqa: E402

app = Flask(__name__)
app.secret_key = os.environ["FLASK_SECRET"]
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")
db.init()


def get_client():
    return RouterOSClient()


# ---------------------------------------------------------------- templates
import ui  # noqa: E402

app.jinja_loader = DictLoader(ui.TEMPLATES)
app.jinja_env.globals["stepper"] = ui.stepper
app.jinja_env.filters["diff"] = ui.diff_filter


# ---------------------------------------------------------------- security helpers
def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def check_csrf():
    if request.method == "POST":
        sent = request.form.get("csrf", "")
        if not sent or not hmac.compare_digest(sent, session.get("csrf", "")):
            return "Invalid CSRF token", 400


def login_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        if not session.get("user"):
            return redirect(url_for("login"))
        return fn(*a, **kw)
    return wrapper


# ---------------------------------------------------------------- routes
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        ok = hmac.compare_digest(request.form.get("password", "").encode(),
                                 os.environ["ADMIN_PASSWORD"].encode())
        if ok:
            session["user"] = "admin"
            db.log("login", actor="admin")
            return redirect(url_for("dashboard"))
        db.log("login_failed", actor="unknown")
        flash("Wrong password.", "error")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


def policy_rows(states):
    marks = ",".join("?" * len(states))
    return [dict(r) for r in db.q(f"SELECT * FROM policies WHERE state IN ({marks}) ORDER BY id", tuple(states))]


def dashboard_stage(findings, last, compliant=True):
    """Which stage of the closed loop is the system in right now?"""
    if findings:
        st = findings[0]["rem_status"]
        if st == "proposed":
            return 4, False
        if st == "failed":
            return 6, True
        return 2, False
    if compliant is False:
        return 1, False          # violation present, audit not run yet: Detect
    if last and last["status"] == "verified":
        return 8, False
    return 0, False


@app.route("/")
@login_required
def dashboard():
    ctx = {"err": None, "res": {}, "ifaces": [], "rules": [], "addr_by_if": {}, "compliant": None}
    active = policy_rows(("active",))
    try:
        c = get_client()
        ctx["res"] = c.system_resource()
        ctx["ifaces"] = c.interfaces()
        ctx["addr_by_if"] = {a["interface"]: a["address"] for a in c.addresses()}
        all_rules = c.firewall_rules()
        ctx["rules"] = [r for r in all_rules if r.get("dynamic") != "true"]
        ctx["compliant"] = not audit_rules(all_rules, active)
    except RouterOSError as exc:
        ctx["err"] = str(exc)
    findings = db.q("""SELECT f.*, (SELECT id FROM remediations WHERE finding_id=f.id ORDER BY id DESC LIMIT 1) AS rem_id,
                       (SELECT status FROM remediations WHERE finding_id=f.id ORDER BY id DESC LIMIT 1) AS rem_status
                       FROM findings f WHERE f.status='open' ORDER BY f.id DESC""")
    last = db.q("SELECT status FROM remediations ORDER BY id DESC LIMIT 1", one=True)
    n_alerts = db.q("SELECT COUNT(*) AS n FROM alerts WHERE status='open'", one=True)["n"]
    stage, failed = dashboard_stage(findings, last, ctx["compliant"])
    return render_template("dash.html", findings=findings, n_alerts=n_alerts, stage=stage, failed=failed,
                           n_policies=1 + len(active), last_status=last["status"] if last else "none", **ctx)


@app.route("/audit", methods=["POST"])
@login_required
def audit_run():
    try:
        found = run_audit(get_client(), policy_rows(("active",)))
    except RouterOSError as exc:
        db.log("audit_failed", {"error": str(exc)}, actor="admin")
        flash(f"Audit could not run: {exc}", "error")
        return redirect(url_for("dashboard"))
    if found:
        for f in found:
            if db.q("SELECT id FROM findings WHERE rule_id=? AND status='open'", (f["rule_id"],), one=True):
                flash(f"{f['rule_id']} is already open.", "error")
                continue
            fid = db.x("INSERT INTO findings (rule_id, severity, title, evidence_json, suggested_fix, detected_at) VALUES (?,?,?,?,?,?)",
                       (f["rule_id"], f["severity"], f["title"], json.dumps(f["evidence"], indent=1),
                        f["suggested_fix"], db.now()))
            db.x("INSERT INTO alerts (event, severity, source, created_at, finding_id) VALUES (?,?,?,?,?)",
                 (f"{f['rule_id']}: {f['title']}", f["severity"], "audit", db.now(), fid))
            db.log("finding_detected", f, actor="audit")
            flash(f"Violation detected: {f['title']} ({f['severity']}).", "error")
    else:
        for row in db.q("SELECT id FROM findings WHERE status='open' AND rule_id != 'POLICY-CHANGE'"):
            db.x("UPDATE findings SET status='fixed' WHERE id=?", (row["id"],))
            db.x("UPDATE alerts SET status='closed' WHERE finding_id=?", (row["id"],))
            db.log("finding_closed", {"finding": row["id"], "reason": "audit now compliant"}, actor="audit")
        db.log("audit_ok", {"result": "all policies compliant"}, actor="audit")
        flash("Audit complete: every policy is enforced. Network matches policy.")
    return redirect(url_for("dashboard"))


@app.route("/propose/<int:fid>", methods=["POST"])
@login_required
def propose(fid):
    try:
        p = tf.plan()
    except tf.TerraformError as exc:
        db.log("plan_failed", {"error": str(exc)}, actor="admin")
        flash(f"Terraform plan failed: {str(exc)[:300]}", "error")
        return redirect(url_for("dashboard"))
    if not p["has_changes"]:
        flash("Terraform sees no differences: the router already matches the policy. Run the audit again.", "error")
        return redirect(url_for("dashboard"))
    rid = db.x("INSERT INTO remediations (finding_id, plan_file, plan_hash, plan_text, status, created_at, updated_at) VALUES (?,?,?,?,?,?,?)",
               (fid, p["plan_file"], p["plan_hash"], p["text"], "proposed", db.now(), db.now()))
    db.log("plan_proposed", {"remediation": rid, "plan_file": p["plan_file"], "plan_hash": p["plan_hash"]}, actor="admin")
    return redirect(url_for("remediation", rid=rid))


@app.route("/remediation/<int:rid>")
@login_required
def remediation(rid):
    r = db.q("SELECT * FROM remediations WHERE id=?", (rid,), one=True)
    if not r:
        return "Not found", 404
    ver = json.loads(r["verification_json"]) if r["verification_json"] else None
    stage, failed = {"proposed": (4, False), "approved": (5, False), "applied": (6, False),
                     "verified": (8, False), "rejected": (4, True), "failed": (6, True)}.get(r["status"], (4, False))
    f = db.q("SELECT * FROM findings WHERE id=?", (r["finding_id"],), one=True)
    return render_template("rem.html", r=r, ver=ver, stage=stage, failed=failed, f=f)


def _set_status(rid, status, **extra):
    db.x("UPDATE remediations SET status=?, updated_at=? WHERE id=?", (status, db.now(), rid))
    if "ver" in extra:
        db.x("UPDATE remediations SET verification_json=? WHERE id=?", (json.dumps(extra["ver"]), rid))


MGMT_NET = ipaddress.ip_network("192.168.56.0/24")
PRESETS = {
    "guest-mgmt-services": {"name": "Guest cannot reach router management", "chain": "input", "src": "192.168.20.0/24",
                            "dst": "", "protocol": "tcp", "dst_port": "22,80,8291",
                            "reason": "Router management (SSH, REST, WinBox) must not be reachable from Guest Wi-Fi."},
    "guest-mgmt-lan": {"name": "Guest cannot reach management LAN", "chain": "forward", "src": "192.168.20.0/24",
                       "dst": "192.168.56.0/24", "protocol": "", "dst_port": "",
                       "reason": "Guests must not reach the network used to administer the infrastructure."},
    "finance-mgmt-services": {"name": "Finance cannot reach router management", "chain": "input", "src": "192.168.30.0/24",
                              "dst": "", "protocol": "tcp", "dst_port": "22,80,8291",
                              "reason": "Only administrators may manage the router; Finance users must not."},
}


def validate_policy(d):
    """Return an error string, or None if the policy is acceptable."""
    name = d.get("name", "").strip()
    if not re.fullmatch(r"[A-Za-z0-9 ._:-]{3,60}", name):
        return "Name must be 3-60 characters: letters, digits, spaces, . _ : -"
    if d.get("chain") not in ("forward", "input"):
        return "Chain must be forward or input."
    try:
        src = ipaddress.ip_network(d.get("src", "").strip(), strict=False)
    except ValueError:
        return "Source must be a network such as 192.168.20.0/24."
    if src.version != 4 or src.prefixlen < 16:
        return "Source must be an IPv4 network no larger than /16."
    dst_txt = d.get("dst", "").strip()
    dst = None
    if dst_txt:
        try:
            dst = ipaddress.ip_network(dst_txt, strict=False)
        except ValueError:
            return "Destination must be a network such as 192.168.30.0/24."
        if dst.version != 4 or dst.prefixlen < 8:
            return "Destination must be an IPv4 network no larger than /8."
    elif d["chain"] == "forward":
        return "Forward policies need a destination network."
    proto = d.get("protocol", "")
    if proto not in ("", "tcp", "udp", "icmp"):
        return "Protocol must be tcp, udp, icmp or empty."
    port = d.get("dst_port", "").strip()
    if port:
        if proto not in ("tcp", "udp"):
            return "Ports need protocol tcp or udp."
        if not re.fullmatch(r"\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*", port) or \
                any(not 1 <= int(n) <= 65535 for n in re.findall(r"\d+", port)):
            return "Ports must look like 22,80,8291 or 1000-2000 (1-65535)."
    if len(d.get("reason", "").strip()) < 5:
        return "Every policy needs a reason (why does the organization want it?)."
    if d["chain"] == "input" and src.overlaps(MGMT_NET):
        return "Blocked by guardrail: this would lock the administrator out of the router."
    for p in policy_rows(("pending", "active")):
        if (p["chain"], p["src"], p["dst"] or "", p["protocol"] or "", p["dst_port"] or "") == \
                (d["chain"], str(src), str(dst) if dst else "", proto, port):
            return "An identical policy already exists."
    return None


def _desired():
    out = {}
    for p in policy_rows(("pending", "active")):
        out[p["key"]] = {"chain": p["chain"], "action": "drop", "src_address": p["src"], "dst_address": p["dst"] or "",
                         "protocol": p["protocol"] or "", "dst_port": p["dst_port"] or "",
                         "comment": f"NetDoctor policy: {p['name']}"}
    return out


def _finalize_policies():
    db.x("UPDATE policies SET state='active' WHERE state='pending'")
    db.x("DELETE FROM policies WHERE state='removing'")
    tf.write_policies(_desired())


def _revert_policies():
    db.x("DELETE FROM policies WHERE state='pending'")
    db.x("UPDATE policies SET state='active' WHERE state='removing'")
    tf.write_policies(_desired())


def _start_policy_change(title):
    tf.write_policies(_desired())
    try:
        p = tf.plan()
    except tf.TerraformError as exc:
        _revert_policies()
        db.log("plan_failed", {"error": str(exc)[:500]}, actor="admin")
        flash(f"Terraform plan failed, change cancelled: {str(exc)[:300]}", "error")
        return redirect(url_for("policies_page"))
    if not p["has_changes"]:
        _finalize_policies()
        flash("The router already matches this policy; nothing to change.")
        return redirect(url_for("policies_page"))
    fid = db.x("INSERT INTO findings (rule_id, severity, title, evidence_json, suggested_fix, detected_at) VALUES (?,?,?,?,?,?)",
               ("POLICY-CHANGE", "info", title, json.dumps(_desired(), indent=1),
                "Apply the approved policy change with Terraform", db.now()))
    db.x("INSERT INTO alerts (event, severity, source, created_at, finding_id) VALUES (?,?,?,?,?)",
         (title, "info", "policy", db.now(), fid))
    rid = db.x("INSERT INTO remediations (finding_id, plan_file, plan_hash, plan_text, status, created_at, updated_at) VALUES (?,?,?,?,?,?,?)",
               (fid, p["plan_file"], p["plan_hash"], p["text"], "proposed", db.now(), db.now()))
    db.log("policy_change_proposed", {"title": title, "remediation": rid, "plan_hash": p["plan_hash"]}, actor="admin")
    return redirect(url_for("remediation", rid=rid))


def _proposal_pending():
    return db.q("SELECT id FROM remediations WHERE status='proposed'", one=True)


@app.route("/policies")
@login_required
def policies_page():
    return render_template("pol.html", rows=db.q("SELECT * FROM policies ORDER BY id"), presets=PRESETS,
                           blocked=bool(_proposal_pending()))


@app.route("/policies/add", methods=["POST"])
@login_required
def policy_add():
    if _proposal_pending():
        flash("Decide the pending proposal first, then change policies.", "error")
        return redirect(url_for("policies_page"))
    preset = request.form.get("preset", "")
    if preset in PRESETS:
        d = dict(PRESETS[preset])
    else:
        d = {k: request.form.get(k, "").strip() for k in ("name", "chain", "src", "dst", "protocol", "dst_port", "reason")}
    err = validate_policy(d)
    if err:
        flash(err, "error")
        return redirect(url_for("policies_page"))
    base = re.sub(r"[^a-z0-9]+", "-", d["name"].lower()).strip("-")[:40] or "policy"
    key, n = base, 2
    while db.q("SELECT 1 FROM policies WHERE key=?", (key,), one=True):
        key, n = f"{base}-{n}", n + 1
    src = str(ipaddress.ip_network(d["src"].strip(), strict=False))
    dst = str(ipaddress.ip_network(d["dst"].strip(), strict=False)) if d.get("dst", "").strip() else ""
    db.x("INSERT INTO policies (key, name, chain, src, dst, protocol, dst_port, reason, state, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
         (key, d["name"].strip(), d["chain"], src, dst, d.get("protocol", ""), d.get("dst_port", "").strip(),
          d["reason"].strip(), "pending", db.now()))
    db.log("policy_added", {"key": key, **d}, actor="admin")
    return _start_policy_change(f"Add policy: {d['name'].strip()}")


@app.route("/policies/remove/<int:pid>", methods=["POST"])
@login_required
def policy_remove(pid):
    p = db.q("SELECT * FROM policies WHERE id=? AND state='active'", (pid,), one=True)
    if not p:
        flash("Only active policies can be removed.", "error")
        return redirect(url_for("policies_page"))
    if _proposal_pending():
        flash("Decide the pending proposal first, then change policies.", "error")
        return redirect(url_for("policies_page"))
    db.x("UPDATE policies SET state='removing' WHERE id=?", (pid,))
    db.log("policy_removal_requested", {"key": p["key"], "name": p["name"]}, actor="admin")
    return _start_policy_change(f"Remove policy: {p['name']}")


def _close_finding(fid, status):
    db.x("UPDATE findings SET status=? WHERE id=?", (status, fid))
    db.x("UPDATE alerts SET status='closed' WHERE finding_id=?", (fid,))


@app.route("/decide/<int:rid>", methods=["POST"])
@login_required
def decide(rid):
    r = db.q("SELECT * FROM remediations WHERE id=?", (rid,), one=True)
    if not r or r["status"] != "proposed":
        flash("This proposal is no longer waiting for a decision.", "error")
        return redirect(url_for("dashboard"))
    f = db.q("SELECT * FROM findings WHERE id=?", (r["finding_id"],), one=True)
    is_policy = bool(f and f["rule_id"] == "POLICY-CHANGE")
    if request.form.get("decision") == "reject":
        _set_status(rid, "rejected")
        db.log("rejected", {"remediation": rid}, actor="admin")
        if is_policy:
            _revert_policies()
            _close_finding(r["finding_id"], "dismissed")
        flash("Proposal rejected. The router was not changed.")
        return redirect(url_for("remediation", rid=rid))

    _set_status(rid, "approved")
    db.log("approved", {"remediation": rid, "plan_hash": r["plan_hash"]}, actor="admin")
    try:
        out = tf.apply(r["plan_file"], r["plan_hash"])
    except tf.TerraformError as exc:
        _set_status(rid, "failed")
        if is_policy:
            _revert_policies()
            db.x("UPDATE findings SET status='failed' WHERE id=?", (r["finding_id"],))
        db.x("INSERT INTO alerts (event, severity, source, created_at, finding_id) VALUES (?,?,?,?,?)",
             ("Configuration deployment failed", "critical", "terraform", db.now(), r["finding_id"]))
        db.log("apply_failed", {"remediation": rid, "error": str(exc)[:500]}, actor="terraform")
        flash(f"Apply failed: {str(exc)[:300]}", "error")
        return redirect(url_for("remediation", rid=rid))
    _set_status(rid, "applied")
    db.log("applied", {"remediation": rid, "output": out[-400:]}, actor="terraform")

    try:
        ver = verify.run_verification(get_client())
    except RouterOSError as exc:
        ver = {"passed": False, "checks": [{"name": "Router reachable for verification", "passed": False, "detail": str(exc)}],
               "traffic": {"status": "unavailable", "detail": "router unreachable"}}
    _set_status(rid, "verified" if ver["passed"] else "failed", ver=ver)
    db.log("verification", ver, actor="verifier")
    if ver["passed"]:
        if is_policy:
            _finalize_policies()
        _close_finding(r["finding_id"], "fixed")
        for row in db.q("SELECT id FROM findings WHERE status='open' AND rule_id != 'POLICY-CHANGE'"):
            _close_finding(row["id"], "fixed")      # a verified apply restores every enforced policy
        flash("Change applied and verified. Alert closed.")
    else:
        db.x("INSERT INTO alerts (event, severity, source, created_at, finding_id) VALUES (?,?,?,?,?)",
             ("Verification failed after change", "critical", "verifier", db.now(), r["finding_id"]))
        flash("Change applied, but verification failed. See the checks below.", "error")
    return redirect(url_for("remediation", rid=rid))


@app.route("/history")
@login_required
def history():
    return render_template("hist.html", rows=db.q("SELECT * FROM history ORDER BY id DESC LIMIT 200"))


def acceptance_checks(full=False):
    checks = []

    def add(name, ok, detail, say, optional=False):
        checks.append({"name": name, "ok": ok, "detail": detail, "say": say, "optional": optional})

    try:
        c = get_client()
        res = c.system_resource()
        add("Live connection to the MikroTik CHR", True, f"RouterOS {res['version']}, uptime {res['uptime']}",
            "This is a real router, not a simulation: these values come from its REST API right now.")
        pols = policy_rows(("active",))
        bad = audit_rules(c.firewall_rules(), pols)
        ok = not bad
        add(f"All enforced policies compliant ({1 + len(pols)})", ok,
            "compliant now" if ok else f"{len(bad)} violation(s): propose and apply the fix",
            "Each policy says which traffic must be blocked. The audit reads the live firewall for every one.")
    except RouterOSError as exc:
        add("Live connection to the MikroTik CHR", False, str(exc), "The router must be running for the demo.")
    if full:
        try:
            rc = tf.drift()
            add("Terraform in sync (no drift)", rc == 0, "no differences" if rc == 0 else f"terraform plan exit code {rc}",
                "Terraform compares the real router with the code and finds no differences.")
        except tf.TerraformError as exc:
            add("Terraform in sync (no drift)", False, str(exc)[:150], "Terraform must be able to reach the router.")
    else:
        add("Terraform in sync (no drift)", None, "press Run full check",
            "Terraform compares the real router with the code and finds no differences.")
    rems = db.q("SELECT * FROM remediations")
    verified = [r for r in rems if r["status"] == "verified"]
    add("Full loop completed and verified", bool(verified), f"{len(verified)} verified fix(es)",
        "We broke the rule, detected it, planned, approved, applied and verified it.")
    bad = [r["id"] for r in rems if r["status"] in ("approved", "applied", "verified", "failed") and not db.q(
        "SELECT 1 FROM history WHERE action='approved' AND details LIKE ?", (f'%"remediation": {r["id"]},%',), one=True)]
    add("Approval gate: nothing applied without approval", not bad,
        "every applied change has an approval record" if not bad else f"missing approval for #{bad}",
        "Terraform only runs after an administrator clicks Approve, and only the exact saved plan.")
    seen = {row["action"] for row in db.q("SELECT DISTINCT action FROM history")}
    need = {"finding_detected", "plan_proposed", "approved", "applied", "verification"}
    add("History records the whole chain", not (need - seen),
        "all five steps recorded" if not (need - seen) else f"missing: {sorted(need - seen)}",
        "Every step is stored with a time and an actor, so nothing happens unrecorded.")
    nrej = db.q("SELECT COUNT(*) AS n FROM remediations WHERE status='rejected'", one=True)["n"]
    add("Reject path tested", nrej > 0, f"{nrej} rejected proposal(s)",
        "A rejected proposal never touches the router.", optional=True)
    pc = db.q("SELECT COUNT(*) AS n FROM remediations r JOIN findings f ON f.id=r.finding_id "
              "WHERE r.status='verified' AND f.rule_id='POLICY-CHANGE'", one=True)["n"]
    add("Policy changed through the approval flow", pc > 0, f"{pc} verified policy change(s)",
        "The administrator changed the policy set; it went through plan, approval, apply and verification.", optional=True)
    live = any(json.loads(r["verification_json"] or "{}").get("traffic", {}).get("status") == "blocked" for r in verified)
    add("Live traffic evidence", live, "packet counter rose on the drop rule" if live else "no live traffic seen yet",
        "While the Guest sent traffic, the drop rule's counter rose: real packets were blocked.", optional=True)
    return checks


@app.route("/acceptance", methods=["GET", "POST"])
@login_required
def acceptance():
    checks = acceptance_checks(full=request.method == "POST")
    required = [c for c in checks if not c["optional"]]
    failing = [c for c in required if c["ok"] is False]
    pending = [c for c in required if c["ok"] is None]
    verdict = "fail" if failing else ("pending" if pending else "pass")
    return render_template("acc.html", checks=checks, verdict=verdict, nfail=len(failing), npend=len(pending))


if __name__ == "__main__":
    app.run(host=os.environ.get("NETDOCTOR_HOST", "127.0.0.1"), port=5000, debug=False)
