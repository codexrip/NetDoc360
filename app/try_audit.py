import json
from routeros_client import RouterOSClient
from audit import run_audit

findings = run_audit(RouterOSClient())
if not findings:
    print("AC-01 compliant: Guest to Finance is blocked.")
for f in findings:
    print(json.dumps(f, indent=2))
