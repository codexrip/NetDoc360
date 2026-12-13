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
from audit import run_audit  # noqa: E402
from routeros_client import RouterOSClient, RouterOSError  # noqa: E402

app = Flask(__name__)
app.secret_key = os.environ["FLASK_SECRET"]
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")
db.init()


def get_client():
    return RouterOSClient()


# ---------------------------------------------------------------- templates
BASE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>NetDoctor 360</title>
<style>
:root{--bg:#f4f6f8;--card:#fff;--ink:#16212b;--mut:#5b6b78;--navy:#0b3c5d;--teal:#1d7874;--red:#a33a3a;--amber:#b5651d;--line:#d6dee4}
@media (prefers-color-scheme:dark){:root{--bg:#10171d;--card:#18222b;--ink:#e6edf2;--mut:#9fb0bd;--navy:#7fb4d8;--teal:#58c0b8;--red:#ee8b8b;--amber:#e5a35f;--line:#2b3946}}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,sans-serif}
nav{background:var(--navy);padding:10px 20px;display:flex;gap:18px;align-items:center}
nav a,nav span{color:#fff;text-decoration:none;font-weight:600}nav .sp{flex:1}
@media (prefers-color-scheme:dark){nav{background:#0b2a40}}
main{max-width:1000px;margin:20px auto;padding:0 16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:14px 18px;margin-bottom:16px}
h1,h2{margin:.2em 0 .5em;color:var(--navy)}h2{font-size:1.1em}
table{width:100%;border-collapse:collapse;font-size:14px}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--mut);font-weight:600}
.btn{background:var(--teal);color:#fff;border:0;border-radius:6px;padding:7px 14px;font-weight:600;cursor:pointer}
.btn.red{background:var(--red)}.btn.gray{background:var(--mut)}
.tag{padding:2px 8px;border-radius:10px;font-size:12px;font-weight:700;color:#fff;background:var(--mut)}
.critical,.failed,.rejected{background:var(--red)}.open,.proposed{background:var(--amber)}.ok,.verified,.fixed,.closed,.applied{background:var(--teal)}
pre{background:var(--bg);border:1px solid var(--line);padding:10px;overflow:auto;font-size:12.5px;border-radius:6px;white-space:pre-wrap}
.flash{padding:9px 14px;border-radius:6px;margin-bottom:12px;background:var(--card);border-left:4px solid var(--teal)}
.flash.error{border-left-color:var(--red)}
.mut{color:var(--mut)}form.inline{display:inline}input[type=password]{padding:8px;border:1px solid var(--line);border-radius:6px;background:var(--card);color:var(--ink)}
</style></head><body>
{% if session.get('user') %}<nav><span>NetDoctor 360</span><a href="{{ url_for('dashboard') }}">Dashboard</a>
<a href="{{ url_for('history') }}">History</a><span class="sp"></span><a href="{{ url_for('logout') }}">Log out</a></nav>{% endif %}
<main>{% with msgs = get_flashed_messages(with_categories=true) %}{% for cat, m in msgs %}
<div class="flash {{ cat }}">{{ m }}</div>{% endfor %}{% endwith %}{% block body %}{% endblock %}</main></body></html>"""

LOGIN = """{% extends 'base.html' %}{% block body %}
<div class="card" style="max-width:360px;margin:60px auto"><h1>NetDoctor 360</h1>
<p class="mut">Administrator login</p>
<form method="post"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
<p><input type="password" name="password" placeholder="Password" autofocus required style="width:100%;box-sizing:border-box"></p>
<button class="btn" type="submit">Log in</button></form></div>{% endblock %}"""

DASH = """{% extends 'base.html' %}{% block body %}
<h1>Dashboard</h1>
{% if err %}<div class="card"><span class="tag critical">router unreachable</span> {{ err }}</div>
{% else %}
<div class="card"><h2>Router</h2>
<p><b>{{ res['board-name'] }}</b> &middot; RouterOS {{ res['version'] }} &middot; uptime {{ res['uptime'] }}
&middot; CPU {{ res['cpu-load'] }}%</p>
<table><tr><th>Interface</th><th>Type</th><th>Running</th><th>Address</th></tr>
{% for i in ifaces %}<tr><td>{{ i['name'] }}</td><td>{{ i['type'] }}</td>
<td><span class="tag {{ 'ok' if i.get('running') == 'true' else 'critical' }}">{{ i.get('running') }}</span></td>
<td>{{ addr_by_if.get(i['name'], '-') }}</td></tr>{% endfor %}</table></div>
<div class="card"><h2>Firewall forward rules</h2>
<table><tr><th>#</th><th>Action</th><th>Source</th><th>Destination</th><th>Packets</th><th>Comment</th></tr>
{% for r in rules %}<tr><td>{{ loop.index0 }}</td>
<td><span class="tag {{ 'ok' if r['action'] in ('drop','reject') else 'open' }}">{{ r['action'] }}</span></td>
<td>{{ r.get('src-address', 'any') }}</td><td>{{ r.get('dst-address', 'any') }}</td>
<td>{{ r.get('packets', '-') }}</td><td>{{ r.get('comment', '') }}</td></tr>
{% else %}<tr><td colspan="6" class="mut">No rules.</td></tr>{% endfor %}</table></div>{% endif %}
<div class="card"><h2>Security audit</h2>
<form method="post" action="{{ url_for('audit_run') }}"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
<button class="btn" type="submit">Run audit now</button>
<span class="mut"> Policy AC-01: Guest (192.168.20.0/24) must not reach Finance (192.168.30.0/24).</span></form></div>
<div class="card"><h2>Open alerts and findings</h2>
<table><tr><th>Time</th><th>Severity</th><th>Event</th><th>Evidence</th><th>Fix</th></tr>
{% for f in findings %}<tr><td>{{ f['detected_at'] }}</td>
<td><span class="tag {{ f['severity'] }}">{{ f['severity'] }}</span></td>
<td><b>{{ f['rule_id'] }}</b> {{ f['title'] }}</td>
<td><pre>{{ f['evidence_json'] }}</pre></td>
<td>{% if f['rem_id'] %}<a href="{{ url_for('remediation', rid=f['rem_id']) }}">Proposal #{{ f['rem_id'] }}</a>
<span class="tag {{ f['rem_status'] }}">{{ f['rem_status'] }}</span>{% endif %}
<form method="post" action="{{ url_for('propose', fid=f['id']) }}" class="inline">
<input type="hidden" name="csrf" value="{{ csrf_token() }}"><button class="btn" type="submit">Propose fix</button></form></td></tr>
{% else %}<tr><td colspan="5" class="mut">No open findings. The network matches the policy.</td></tr>{% endfor %}</table></div>
{% endblock %}"""

REM = """{% extends 'base.html' %}{% block body %}
<h1>Remediation proposal #{{ r['id'] }} <span class="tag {{ r['status'] }}">{{ r['status'] }}</span></h1>
<div class="card"><h2>Terraform plan (exactly what will be applied)</h2><pre>{{ r['plan_text'] }}</pre>
<p class="mut">Plan file {{ r['plan_file'] }} &middot; SHA-256 {{ r['plan_hash'][:16] }}&hellip;
The saved plan is applied as-is; if it changes, the apply is refused.</p>
{% if r['status'] == 'proposed' %}
<form method="post" action="{{ url_for('decide', rid=r['id']) }}">
<input type="hidden" name="csrf" value="{{ csrf_token() }}">
<button class="btn" name="decision" value="approve" type="submit">Approve and apply</button>
<button class="btn red" name="decision" value="reject" type="submit">Reject</button></form>{% endif %}</div>
{% if ver %}<div class="card"><h2>Verification</h2><table>
{% for c in ver['checks'] %}<tr><td>{{ c['name'] }}</td>
<td><span class="tag {{ 'ok' if c['passed'] else 'critical' }}">{{ 'PASS' if c['passed'] else 'FAIL' }}</span></td>
<td class="mut">{{ c.get('detail', '') }}</td></tr>{% endfor %}
<tr><td>Live traffic evidence</td><td><span class="tag {{ 'ok' if ver['traffic']['status'] == 'blocked' else 'open' }}">{{ ver['traffic']['status'] }}</span></td>
<td class="mut">{{ ver['traffic']['detail'] }}</td></tr></table></div>{% endif %}
<p><a href="{{ url_for('dashboard') }}">&larr; Back to dashboard</a></p>{% endblock %}"""

HIST = """{% extends 'base.html' %}{% block body %}<h1>History</h1><div class="card">
<table><tr><th>Time (UTC)</th><th>Actor</th><th>Action</th><th>Details</th></tr>
{% for h in rows %}<tr><td>{{ h['ts'] }}</td><td>{{ h['actor'] }}</td><td><b>{{ h['action'] }}</b></td>
<td><pre>{{ h['details'] }}</pre></td></tr>{% else %}<tr><td colspan="4" class="mut">Nothing recorded yet.</td></tr>{% endfor %}
</table></div>{% endblock %}"""

app.jinja_loader = DictLoader({"base.html": BASE, "login.html": LOGIN, "dash.html": DASH,
                               "rem.html": REM, "hist.html": HIST})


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


@app.route("/")
@login_required
def dashboard():
    ctx = {"err": None, "res": {}, "ifaces": [], "rules": [], "addr_by_if": {}}
    try:
        c = get_client()
        ctx["res"] = c.system_resource()
        ctx["ifaces"] = c.interfaces()
        ctx["addr_by_if"] = {a["interface"]: a["address"] for a in c.addresses()}
        ctx["rules"] = [r for r in c.firewall_rules() if r.get("chain") == "forward"]
    except RouterOSError as exc:
        ctx["err"] = str(exc)
    findings = db.q("""SELECT f.*, (SELECT id FROM remediations WHERE finding_id=f.id ORDER BY id DESC LIMIT 1) AS rem_id,
                       (SELECT status FROM remediations WHERE finding_id=f.id ORDER BY id DESC LIMIT 1) AS rem_status
                       FROM findings f WHERE f.status='open' ORDER BY f.id DESC""")
    return render_template("dash.html", findings=findings, **ctx)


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
    return render_template("rem.html", r=r, ver=ver)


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


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
