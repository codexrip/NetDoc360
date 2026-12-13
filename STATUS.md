# NetDoctor 360 - status (end-semester project, ~2-3 days left)
Host: Zorin OS (Ubuntu 24.04), VirtualBox 7.2.22, Terraform 1.16.5 (provider terraform-routeros/routeros 1.99.1).
Router: MikroTik CHR 7.25.1 "NetDoctor-CHR", mgmt 192.168.56.10 (ether1, host-only vboxnet0), ether2 192.168.20.1/24 (intnet guest), ether3 192.168.30.1/24 (intnet finance).
RouterOS users: nd_reader (read-only), nd_terraform (read+write). Passwords only in ~/netdoctor/.env (never paste).
Snapshots: clean-baseline, users-created, users-verified, terraform-ok, lab-addressed.
Done and proven on real data:
- app/routeros_client.py (read-only REST), app/audit.py AC-01 (Guest must not reach Finance), try_*.py test scripts
- terraform/main.tf: rule routeros_ip_firewall_filter.forward_guest_finance (drop 192.168.20.0/24 -> 192.168.30.0/24)
- drift test: set rule to accept by hand -> audit flags Critical -> terraform plan -out=tfplan && apply tfplan repairs -> audit compliant
TF env: set -a; source ../.env; set +a; export TF_VAR_router_user=$ROUTER_USER_TF TF_VAR_router_password=$ROUTER_PASS_TF
In progress: ND-Guest Alpine VM (eth0 192.168.20.2/24 gw 192.168.20.1 on intnet guest; eth1 192.168.56.21/24 host-only). Finance VM optional.
Plan: verify by router counters (reset counters, Guest pings 192.168.30.2, read drop-rule packets via REST) - no SSH to VMs needed.
Next to build (core only): Flask app (admin login from .env, dashboard, run audit, alerts, SQLite findings/alerts/remediations/history),
approve button -> terraform plan -out + apply saved plan, counter verification, history page, reset script.
Rules: never mock the router; commit after each working step; read-only user for reads, nd_terraform only via Terraform.
