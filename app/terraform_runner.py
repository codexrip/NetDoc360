"""Runs Terraform for NetDoctor 360. Terraform is the ONLY component that changes the router."""
import hashlib
import json
import os
import subprocess
import time
from pathlib import Path

TF_DIR = Path(__file__).resolve().parent.parent / "terraform"


class TerraformError(Exception):
    pass


def _env():
    e = os.environ.copy()
    e["TF_VAR_router_user"] = os.environ["ROUTER_USER_TF"]
    e["TF_VAR_router_password"] = os.environ["ROUTER_PASS_TF"]
    e["TF_IN_AUTOMATION"] = "1"
    return e


def _run(args, timeout=180):
    try:
        p = subprocess.run(["terraform", *args], cwd=TF_DIR, env=_env(),
                           capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise TerraformError(f"could not run terraform: {exc}") from exc
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def _sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def plan():
    """terraform plan -out=<file>. Returns dict with plan_file, plan_hash, has_changes, text."""
    name = f"tfplan_{int(time.time())}"
    rc, out = _run(["plan", "-input=false", "-no-color", "-detailed-exitcode", f"-out={name}"])
    if rc == 1:
        raise TerraformError(out[-1500:])
    has_changes = rc == 2
    text = out
    if has_changes:
        rc2, shown = _run(["show", "-no-color", name])
        if rc2 == 0:
            text = shown
    return {"plan_file": name, "plan_hash": _sha256(TF_DIR / name), "has_changes": has_changes, "text": text}


def apply(plan_file, expected_hash):
    """Apply exactly the saved plan that was approved; refuse if the file changed."""
    path = TF_DIR / plan_file
    if not path.exists():
        raise TerraformError("saved plan file is missing")
    if _sha256(path) != expected_hash:
        raise TerraformError("plan changed after approval: refusing to apply")
    rc, out = _run(["apply", "-input=false", "-no-color", plan_file])
    if rc != 0:
        raise TerraformError(out[-1500:])
    return out


def drift():
    """0 = router matches Terraform, 2 = differences, 1 = error."""
    rc, _ = _run(["plan", "-input=false", "-no-color", "-detailed-exitcode"])
    return rc


def write_policies(policies):
    """Write the desired extra policies (key -> fields) where Terraform auto-loads them."""
    data = {"policies": policies}
    (TF_DIR / "policies.auto.tfvars.json").write_text(json.dumps(data, indent=2))
