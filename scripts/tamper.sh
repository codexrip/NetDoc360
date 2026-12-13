#!/usr/bin/env bash
# DEMO ONLY: simulate a human mistake by opening Guest -> Finance on the router (asks for the admin password).
set -e
ssh -o ConnectTimeout=8 admin@192.168.56.10 '/ip firewall filter set [find comment="NetDoctor: Guest must not reach Finance"] action=accept'
echo "Tampered: the rule now ACCEPTS Guest -> Finance. Run the audit in NetDoctor."
