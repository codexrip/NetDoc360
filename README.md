# NetDoctor 360

Centralized network monitoring, security management and automation for a MikroTik router.
Loop: monitor, detect, alert, troubleshoot, plan, approve, apply, verify, log.
Python reads and analyses; Terraform is the only thing that changes the router.

## Layout
- `app/` Flask app (`app.py`, `ui.py`, `db.py`), audit (`audit.py`), REST client (`routeros_client.py`), Terraform runner, verification.
- `terraform/` provider and baseline rule (`main.tf`), generated extra policies (`policies.tf`).
- `scripts/tamper.sh` demo: simulate a human mistake.
- `docs/` team handover pack (PDF): explanations, demo script, likely questions, draft report text.

## Requirements (lab host)
Linux, VirtualBox with a MikroTik CHR (RouterOS 7, REST on port 80), Terraform, Python 3.12.
The router's management address is 192.168.56.10 (host-only); the users `nd_reader` (read-only) and
`nd_terraform` (read+write) must exist. See docs/ for the lab design.

## Run
    python3 -m venv .venv && source .venv/bin/activate && pip install -r requirements.txt
    cp .env.example .env && chmod 600 .env      # then fill in the real values
    cd terraform && terraform init              # first time only
    cd ../app && python app.py                  # http://127.0.0.1:5000
    # to let other laptops open the dashboard: NETDOCTOR_HOST=0.0.0.0 python app.py

## Security notes
Secrets live only in `.env` (git-ignored, mode 600). Terraform state files can hold credentials: never commit them.
The admin password is compared in constant time but not hashed; HTTP only. Use on an isolated lab network.
