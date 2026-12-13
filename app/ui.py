"""Presentation layer for NetDoctor 360: templates, stage tracker, coloured plan diff."""
from markupsafe import Markup, escape

STAGES = ["Monitor", "Detect", "Alert", "Plan", "Approve", "Apply", "Verify", "Log"]


def stepper(current, failed=False):
    """Horizontal stage tracker. current = index of active stage; >= 8 means all done."""
    out = []
    for i, name in enumerate(STAGES):
        if current >= len(STAGES) or i < current:
            cls = "done"
        elif i == current:
            cls = "bad" if failed else "active"
        else:
            cls = "todo"
        out.append(f'<div class="step {cls}"><span>{i + 1}</span>{name}</div>')
    return Markup('<div class="stepper">' + "".join(out) + "</div>")


def diff_filter(text):
    """Colour Terraform plan lines: + green, - red, ~ amber, # headings."""
    lines = []
    for line in str(text).splitlines():
        s = line.strip()
        cls = ""
        if s.startswith("+ "):
            cls = "add"
        elif s.startswith("- "):
            cls = "del"
        elif s.startswith("~ "):
            cls = "chg"
        elif s.startswith("# "):
            cls = "hdr"
        lines.append(Markup('<span class="ln %s">' % cls) + escape(line) + Markup("</span>"))
    return Markup("\n").join(lines)


BASE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>NetDoctor 360</title>
<style>
:root{--bg:#eef2f6;--card:#fff;--ink:#14202b;--mut:#5d6e7c;--navy:#0b3c5d;--teal:#12807a;--red:#b23b3b;--amber:#b86a14;--line:#d5dee6;--okbg:#e3f4ef;--badbg:#fbe9e9;--ambg:#fdf1e1}
@media (prefers-color-scheme:dark){:root{--bg:#0e151b;--card:#17212a;--ink:#e6edf2;--mut:#9db0be;--navy:#7fb4d8;--teal:#4fc3ba;--red:#f08a8a;--amber:#e8a860;--line:#2a3845;--okbg:#12332f;--badbg:#3a1f22;--ambg:#3a2c18}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}
nav{background:linear-gradient(90deg,#0b3c5d,#12807a);padding:12px 22px;display:flex;align-items:center}nav>*{margin-right:22px}
nav a,nav .brand{color:#fff;text-decoration:none;font-weight:600;opacity:.92}nav .brand{font-size:17px;opacity:1;letter-spacing:.3px}nav a:hover{opacity:1;text-decoration:underline}nav .sp{flex:1}
main{max-width:1060px;margin:22px auto;padding:0 18px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px 20px;margin-bottom:18px;box-shadow:0 1px 2px rgba(0,0,0,.04)}
h1{margin:.1em 0 .6em;color:var(--navy);font-size:1.6em}h2{margin:.1em 0 .7em;color:var(--navy);font-size:1.05em;text-transform:uppercase;letter-spacing:.6px}
table{width:100%;border-collapse:collapse;font-size:14px}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--mut);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.5px}
tr:last-child td{border-bottom:0}
.btn{background:var(--teal);color:#fff;border:0;border-radius:8px;padding:9px 18px;font-weight:700;cursor:pointer;font-size:14px}.btn:hover{filter:brightness(1.08)}
.btn.red{background:var(--red)}.btn.big{padding:12px 26px;font-size:15px}
.tag{display:inline-block;padding:2px 10px;border-radius:12px;font-size:12px;font-weight:700;color:#fff;background:var(--mut)}
.critical,.failed,.rejected,.fail{background:var(--red)}.open,.proposed,.warn{background:var(--amber)}.info,.pending,.removing{background:#3b6ea5}.ok,.verified,.fixed,.closed,.applied,.pass{background:var(--teal)}
pre{background:var(--bg);border:1px solid var(--line);padding:10px 12px;overflow:auto;font-size:12.5px;border-radius:8px;white-space:pre-wrap;margin:0}
pre.diff{font-size:13px;line-height:1.55}.ln{display:block;padding:0 6px;border-left:3px solid transparent}
.ln.add{background:var(--okbg);border-left-color:var(--teal)}.ln.del{background:var(--badbg);border-left-color:var(--red)}.ln.chg{background:var(--ambg);border-left-color:var(--amber);font-weight:700}.ln.hdr{color:var(--navy);font-weight:700}
.flash{padding:10px 16px;border-radius:8px;margin-bottom:14px;background:var(--okbg);border-left:5px solid var(--teal)}.flash.error{background:var(--badbg);border-left-color:var(--red)}
.mut{color:var(--mut)}form.inline{display:inline}
input,select{padding:8px 10px;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--ink);font:inherit;max-width:100%}input[type=password]{padding:10px;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--ink)}
.hero{border-radius:12px;padding:20px 26px;margin-bottom:18px;border:2px solid}
.hero .big{font-size:1.7em;font-weight:800;letter-spacing:.5px}.hero.ok{background:var(--okbg);border-color:var(--teal);color:var(--teal)}
.hero.bad{background:var(--badbg);border-color:var(--red);color:var(--red)}.hero.pend{background:var(--ambg);border-color:var(--amber);color:var(--amber)}
.hero div:not(.big){color:var(--ink);margin-top:4px}
.stepper{display:flex;margin:0 -3px 18px}.step{flex:1;margin:0 3px;text-align:center;padding:9px 4px;border-radius:8px;font-size:13px;font-weight:700;background:var(--card);border:1px solid var(--line);color:var(--mut)}
.step span{display:inline-block;width:20px;height:20px;line-height:20px;border-radius:50%;background:var(--line);color:var(--ink);font-size:11px;margin-right:6px}
.step.done{background:var(--okbg);border-color:var(--teal);color:var(--teal)}.step.done span{background:var(--teal);color:#fff}
.step.active{background:var(--ambg);border-color:var(--amber);color:var(--amber);box-shadow:0 0 0 3px rgba(184,106,20,.18)}.step.active span{background:var(--amber);color:#fff}
.step.bad{background:var(--badbg);border-color:var(--red);color:var(--red)}.step.bad span{background:var(--red);color:#fff}
.kpis{display:flex;flex-wrap:wrap;margin:0 -6px 12px}
.kpi{flex:1 1 160px;margin:0 6px 12px;background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 16px}.kpi .v{font-size:1.5em;font-weight:800;color:var(--navy)}.kpi .l{font-size:12px;color:var(--mut);text-transform:uppercase;letter-spacing:.5px}
@media (max-width:700px){.stepper{flex-wrap:wrap}.step{flex:1 0 22%}}
</style></head><body>
{% if session.get('user') %}<nav><span class="brand">NetDoctor 360</span><a href="{{ url_for('dashboard') }}">Dashboard</a>
<a href="{{ url_for('policies_page') }}">Policies</a><a href="{{ url_for('acceptance') }}">Acceptance</a><a href="{{ url_for('history') }}">History</a><span class="sp"></span><a href="{{ url_for('logout') }}">Log out</a></nav>{% endif %}
<main>{% with msgs = get_flashed_messages(with_categories=true) %}{% for cat, m in msgs %}
<div class="flash {{ cat }}">{{ m }}</div>{% endfor %}{% endwith %}{% block body %}{% endblock %}</main></body></html>"""

LOGIN = """{% extends 'base.html' %}{% block body %}
<div class="card" style="max-width:380px;margin:70px auto;text-align:center"><h1>NetDoctor 360</h1>
<p class="mut">Centralized network monitoring, security management and automation</p>
<form method="post"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
<p><input type="password" name="password" placeholder="Administrator password" autofocus required style="width:100%"></p>
<button class="btn big" type="submit" style="width:100%">Log in</button></form></div>{% endblock %}"""

DASH = """{% extends 'base.html' %}{% block body %}
{% if err %}<div class="hero bad"><div class="big">ROUTER UNREACHABLE</div><div>{{ err }}</div></div>
{% else %}<div class="hero {{ 'ok' if compliant else 'bad' }}">
<div class="big">{{ 'POLICY COMPLIANT' if compliant else 'POLICY VIOLATION DETECTED' }}</div>
<div>{% if compliant %}All {{ n_policies }} enforced polic{{ 'y is' if n_policies == 1 else 'ies are' }} in place on the router, for example Guest cannot reach Finance.
{% else %}A policy is not enforced on the router. Run the audit, review the finding and propose a fix.{% endif %}</div></div>{% endif %}
{{ stepper(stage, failed) }}
{% if not err %}<div class="kpis">
<div class="kpi"><div class="v">{{ res['version'] }}</div><div class="l">RouterOS &middot; up {{ res['uptime'] }}</div></div>
<div class="kpi"><div class="v">{{ ifaces | selectattr('running', 'equalto', 'true') | list | length }} / {{ ifaces | length }}</div><div class="l">Interfaces running</div></div>
<div class="kpi"><div class="v">{{ n_policies }}</div><div class="l">Policies enforced</div></div>
<div class="kpi"><div class="v">{{ rules | length }}</div><div class="l">Firewall rules</div></div>
<div class="kpi"><div class="v">{{ n_alerts }}</div><div class="l">Open alerts</div></div>
<div class="kpi"><div class="v">{{ last_status }}</div><div class="l">Last fix status</div></div></div>
<div class="card"><h2>Interfaces</h2>
<table><tr><th>Interface</th><th>Type</th><th>Running</th><th>Address</th></tr>
{% for i in ifaces %}<tr><td><b>{{ i['name'] }}</b></td><td>{{ i['type'] }}</td>
<td><span class="tag {{ 'ok' if i.get('running') == 'true' else 'critical' }}">{{ i.get('running') }}</span></td>
<td>{{ addr_by_if.get(i['name'], '-') }}</td></tr>{% endfor %}</table></div>
<div class="card"><h2>Firewall rules</h2>
<table><tr><th>#</th><th>Chain</th><th>Action</th><th>Source</th><th>Destination</th><th>Packets</th><th>Comment</th></tr>
{% for r in rules %}<tr><td>{{ loop.index0 }}</td><td>{{ r['chain'] }}</td>
<td><span class="tag {{ 'ok' if r['action'] in ('drop','reject') else 'open' }}">{{ r['action'] }}</span></td>
<td>{{ r.get('src-address', 'any') }}</td><td>{{ r.get('dst-address', 'any') }}</td>
<td>{{ r.get('packets', '-') }}</td><td>{{ r.get('comment', '') }}</td></tr>
{% else %}<tr><td colspan="7" class="mut">No rules.</td></tr>{% endfor %}</table></div>{% endif %}
<div class="card"><h2>Security audit</h2>
<form method="post" action="{{ url_for('audit_run') }}"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
<button class="btn big" type="submit">Run audit now</button>
<span class="mut">&nbsp; Policy AC-01: Guest must not reach Finance.</span></form></div>
<div class="card"><h2>Open alerts and findings</h2>
<table><tr><th>Time</th><th>Severity</th><th>Event</th><th>Evidence</th><th>Fix</th></tr>
{% for f in findings %}<tr><td>{{ f['detected_at'] }}</td>
<td><span class="tag {{ f['severity'] }}">{{ f['severity'] }}</span></td>
<td><b>{{ f['rule_id'] }}</b> {{ f['title'] }}</td><td><pre>{{ f['evidence_json'] }}</pre></td>
<td>{% if f['rem_id'] %}<a href="{{ url_for('remediation', rid=f['rem_id']) }}">Proposal #{{ f['rem_id'] }}</a>
<span class="tag {{ f['rem_status'] }}">{{ f['rem_status'] }}</span><br>{% endif %}
<form method="post" action="{{ url_for('propose', fid=f['id']) }}" class="inline">
<input type="hidden" name="csrf" value="{{ csrf_token() }}"><button class="btn" type="submit">Propose fix</button></form></td></tr>
{% else %}<tr><td colspan="5" class="mut">No open findings. The network matches the policy.</td></tr>{% endfor %}</table></div>
{% endblock %}"""

REM = """{% extends 'base.html' %}{% block body %}
<h1>Remediation proposal #{{ r['id'] }} <span class="tag {{ r['status'] }}">{{ r['status'] }}</span></h1>
{{ stepper(stage, failed) }}
{% if f %}<div class="card"><h2>What this proposal is for</h2><p style="margin:0"><b>{{ f['rule_id'] }}</b> &middot; {{ f['title'] }}</p></div>{% endif %}
<div class="card"><h2>Terraform plan: exactly what will be applied</h2><pre class="diff">{{ r['plan_text'] | diff }}</pre>
<p class="mut">Plan file {{ r['plan_file'] }} &middot; SHA-256 {{ r['plan_hash'][:16] }}&hellip;
The saved plan is applied as-is; if it changes, the apply is refused.</p>
{% if r['status'] == 'proposed' %}
<form method="post" action="{{ url_for('decide', rid=r['id']) }}">
<input type="hidden" name="csrf" value="{{ csrf_token() }}">
<button class="btn big" name="decision" value="approve" type="submit">Approve and apply</button>
<button class="btn big red" name="decision" value="reject" type="submit">Reject</button></form>{% endif %}</div>
{% if ver %}<div class="hero {{ 'ok' if ver['passed'] else 'bad' }}"><div class="big">VERIFICATION {{ 'PASSED' if ver['passed'] else 'FAILED' }}</div></div>
<div class="card"><h2>Verification checks</h2><table>
{% for c in ver['checks'] %}<tr><td>{{ c['name'] }}</td>
<td><span class="tag {{ 'pass' if c['passed'] else 'fail' }}">{{ 'PASS' if c['passed'] else 'FAIL' }}</span></td>
<td class="mut">{{ c.get('detail', '') }}</td></tr>{% endfor %}
<tr><td>Live traffic evidence</td><td><span class="tag {{ 'pass' if ver['traffic']['status'] == 'blocked' else 'warn' }}">{{ ver['traffic']['status'] }}</span></td>
<td class="mut">{{ ver['traffic']['detail'] }}</td></tr></table></div>{% endif %}
<p><a href="{{ url_for('dashboard') }}">&larr; Back to dashboard</a></p>{% endblock %}"""

HIST = """{% extends 'base.html' %}{% block body %}<h1>History</h1><div class="card">
<table><tr><th>Time (UTC)</th><th>Actor</th><th>Action</th><th>Details</th></tr>
{% for h in rows %}<tr><td>{{ h['ts'] }}</td><td>{{ h['actor'] }}</td><td><b>{{ h['action'] }}</b></td>
<td><pre>{{ h['details'] }}</pre></td></tr>{% else %}<tr><td colspan="4" class="mut">Nothing recorded yet.</td></tr>{% endfor %}
</table></div>{% endblock %}"""

ACC = """{% extends 'base.html' %}{% block body %}
<h1>Acceptance checks</h1>
<div class="hero {{ {'pass': 'ok', 'fail': 'bad', 'pending': 'pend'}[verdict] }}">
<div class="big">{{ {'pass': 'READY: ALL REQUIRED CHECKS PASS', 'fail': nfail ~ ' REQUIRED CHECK(S) FAILING', 'pending': npend ~ ' CHECK(S) NOT RUN YET'}[verdict] }}</div>
<div>Each line is evaluated live from the router, Terraform and the database. The last column is the sentence to say.</div></div>
<div class="card"><form method="post"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
<button class="btn big" type="submit">Run full check (includes Terraform, takes a few seconds)</button></form></div>
<div class="card"><table><tr><th>Check</th><th>Result</th><th>Evidence</th><th>What to say</th></tr>
{% for c in checks %}<tr><td><b>{{ c['name'] }}</b>{% if c['optional'] %}<br><span class="mut">optional</span>{% endif %}</td>
<td>{% if c['ok'] is none %}<span class="tag warn">NOT RUN</span>
{% elif c['ok'] %}<span class="tag pass">PASS</span>
{% elif c['optional'] %}<span class="tag warn">NOT SHOWN YET</span>
{% else %}<span class="tag fail">FAIL</span>{% endif %}</td>
<td>{{ c['detail'] }}</td><td class="mut">{{ c['say'] }}</td></tr>{% endfor %}</table></div>{% endblock %}"""

POL = """{% extends 'base.html' %}{% block body %}
<h1>Policies</h1>
<div class="card"><h2>Where policies come from</h2>
<p style="margin:0">The organization decides <b>what must be protected</b> (a requirement and its reason). The administrator records it here as a
machine-readable rule. NetDoctor then <b>enforces</b> it on the router through Terraform, <b>checks</b> that it stays in place, and
<b>logs</b> every change. Policy changes follow the same path as any fix: plan, approval, apply, verification.</p></div>
{% if blocked %}<div class="flash error">A proposal is waiting for a decision. Approve or reject it before changing policies.</div>{% endif %}
<div class="card"><h2>Policy catalog</h2><table>
<tr><th>Policy</th><th>Rule on the router</th><th>Reason</th><th>State</th><th></th></tr>
<tr><td><b>Guest cannot reach Finance</b><br><span class="mut">AC-01, baseline</span></td>
<td>forward: drop 192.168.20.0/24 to 192.168.30.0/24</td><td>Finance data must be isolated from Guest Wi-Fi.</td>
<td><span class="tag ok">baseline</span></td><td class="mut">fixed in main.tf</td></tr>
{% for p in rows %}<tr><td><b>{{ p['name'] }}</b></td>
<td>{{ p['chain'] }}: drop {{ p['src'] }}{% if p['dst'] %} to {{ p['dst'] }}{% endif %}{% if p['protocol'] %} {{ p['protocol'] }}{% if p['dst_port'] %}/{{ p['dst_port'] }}{% endif %}{% endif %}</td>
<td>{{ p['reason'] }}</td><td><span class="tag {{ p['state'] }}">{{ p['state'] }}</span></td>
<td>{% if p['state'] == 'active' %}<form method="post" action="{{ url_for('policy_remove', pid=p['id']) }}" class="inline">
<input type="hidden" name="csrf" value="{{ csrf_token() }}"><button class="btn red" type="submit">Remove</button></form>{% endif %}</td></tr>
{% endfor %}</table></div>
<div class="card"><h2>Add from a template</h2><table>
{% for key, t in presets.items() %}<tr><td><b>{{ t['name'] }}</b><br><span class="mut">{{ t['reason'] }}</span></td>
<td>{{ t['chain'] }}: drop {{ t['src'] }}{% if t['dst'] %} to {{ t['dst'] }}{% endif %}{% if t['protocol'] %} {{ t['protocol'] }}/{{ t['dst_port'] }}{% endif %}</td>
<td><form method="post" action="{{ url_for('policy_add') }}"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
<input type="hidden" name="preset" value="{{ key }}"><button class="btn" type="submit">Add policy</button></form></td></tr>{% endfor %}</table></div>
<div class="card"><h2>Add a custom policy</h2>
<form method="post" action="{{ url_for('policy_add') }}"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
<table>
<tr><td>Name</td><td><input name="name" required placeholder="Finance cannot reach Guest"></td>
<td>Chain</td><td><select name="chain"><option value="forward">forward (traffic between networks)</option><option value="input">input (traffic to the router itself)</option></select></td></tr>
<tr><td>Source network</td><td><input name="src" required placeholder="192.168.30.0/24"></td>
<td>Destination network</td><td><input name="dst" placeholder="192.168.20.0/24 (needed for forward)"></td></tr>
<tr><td>Protocol</td><td><select name="protocol"><option value="">any</option><option>tcp</option><option>udp</option><option>icmp</option></select></td>
<td>Destination ports</td><td><input name="dst_port" placeholder="22,80,8291 (tcp/udp only)"></td></tr>
<tr><td>Reason</td><td colspan="3"><input name="reason" required style="width:100%" placeholder="Why does the organization need this policy?"></td></tr></table>
<p><button class="btn big" type="submit">Add policy</button>
<span class="mut">&nbsp; Guardrail: policies that would lock the administrator out of the router are refused.</span></p></form></div>
{% endblock %}"""

TEMPLATES = {"base.html": BASE, "login.html": LOGIN, "dash.html": DASH, "rem.html": REM,
             "hist.html": HIST, "acc.html": ACC, "pol.html": POL}
