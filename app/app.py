"""NetDoctor 360 web app: dashboard, audit, alerts, approve-then-apply, verification, history."""
import hmac
import json
import os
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
from audit import check_ac01, run_audit  # noqa: E402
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


def dashboard_stage(findings, last):
    """Which stage of the closed loop is the system in right now?"""
    if findings:
        st = findings[0]["rem_status"]
        if st == "proposed":
            return 4, False
        if st == "failed":
            return 6, True
        return 2, False
    if last and last["status"] == "verified":
        return 8, False
    return 0, False


@app.route("/")
@login_required
def dashboard():
    ctx = {"err": None, "res": {}, "ifaces": [], "rules": [], "addr_by_if": {}, "compliant": None}
    try:
        c = get_client()
        ctx["res"] = c.system_resource()
        ctx["ifaces"] = c.interfaces()
        ctx["addr_by_if"] = {a["interface"]: a["address"] for a in c.addresses()}
        all_rules = c.firewall_rules()
        ctx["rules"] = [r for r in all_rules if r.get("chain") == "forward"]
        ctx["compliant"] = check_ac01(all_rules) is None
    except RouterOSError as exc:
        ctx["err"] = str(exc)
    findings = db.q("""SELECT f.*, (SELECT id FROM remediations WHERE finding_id=f.id ORDER BY id DESC LIMIT 1) AS rem_id,
                       (SELECT status FROM remediations WHERE finding_id=f.id ORDER BY id DESC LIMIT 1) AS rem_status
                       FROM findings f WHERE f.status='open' ORDER BY f.id DESC""")
    last = db.q("SELECT status FROM remediations ORDER BY id DESC LIMIT 1", one=True)
    n_alerts = db.q("SELECT COUNT(*) AS n FROM alerts WHERE status='open'", one=True)["n"]
    stage, failed = dashboard_stage(findings, last)
    return render_template("dash.html", findings=findings, n_alerts=n_alerts, stage=stage, failed=failed,
                           last_status=last["status"] if last else "none", **ctx)


@app.route("/audit", methods=["POST"])
@login_required
def audit_run():
    try:
        found = run_audit(get_client())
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
        for row in db.q("SELECT id FROM findings WHERE status='open'"):
            db.x("UPDATE findings SET status='fixed' WHERE id=?", (row["id"],))
            db.x("UPDATE alerts SET status='closed' WHERE finding_id=?", (row["id"],))
            db.log("finding_closed", {"finding": row["id"], "reason": "audit now compliant"}, actor="audit")
        db.log("audit_ok", {"result": "AC-01 compliant"}, actor="audit")
        flash("Audit complete: Guest to Finance is blocked. Network matches policy.")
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
    return render_template("rem.html", r=r, ver=ver, stage=stage, failed=failed)


def _set_status(rid, status, **extra):
    db.x("UPDATE remediations SET status=?, updated_at=? WHERE id=?", (status, db.now(), rid))
    if "ver" in extra:
        db.x("UPDATE remediations SET verification_json=? WHERE id=?", (json.dumps(extra["ver"]), rid))


@app.route("/decide/<int:rid>", methods=["POST"])
@login_required
def decide(rid):
    r = db.q("SELECT * FROM remediations WHERE id=?", (rid,), one=True)
    if not r or r["status"] != "proposed":
        flash("This proposal is no longer waiting for a decision.", "error")
        return redirect(url_for("dashboard"))
    if request.form.get("decision") == "reject":
        _set_status(rid, "rejected")
        db.log("rejected", {"remediation": rid}, actor="admin")
        flash("Proposal rejected. The router was not changed.")
        return redirect(url_for("remediation", rid=rid))

    _set_status(rid, "approved")
    db.log("approved", {"remediation": rid, "plan_hash": r["plan_hash"]}, actor="admin")
    try:
        out = tf.apply(r["plan_file"], r["plan_hash"])
    except tf.TerraformError as exc:
        _set_status(rid, "failed")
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
        db.x("UPDATE findings SET status='fixed' WHERE id=?", (r["finding_id"],))
        db.x("UPDATE alerts SET status='closed' WHERE finding_id=?", (r["finding_id"],))
        flash("Fix applied and verified. Alert closed.")
    else:
        db.x("INSERT INTO alerts (event, severity, source, created_at, finding_id) VALUES (?,?,?,?,?)",
             ("Verification failed after fix", "critical", "verifier", db.now(), r["finding_id"]))
        flash("Fix applied, but verification failed. See the checks below.", "error")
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
        ok = check_ac01(c.firewall_rules()) is None
        add("Policy AC-01: Guest cannot reach Finance", ok,
            "compliant now" if ok else "VIOLATION present: propose and apply the fix",
            "The policy is that Guest must never reach Finance. The audit reads the live firewall.")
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
    app.run(host="127.0.0.1", port=5000, debug=False)
