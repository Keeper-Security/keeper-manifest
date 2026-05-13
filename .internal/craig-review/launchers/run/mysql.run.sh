#!/usr/bin/env bash
# =============================================================
# MySQL tunnel companion — resolves ai-token identity craig-review-ssh-mysql
# (vault mirror record rec.craig.demo-mysql-creds), audits, then execs mysql CLI
# against the forwarded port opened by ../bash/mysql.sh.
#
# Typical flow:
#   1. Terminal A: ../bash/mysql.sh   # tunnel :3306
#   2. Terminal B: ./mysql.run.sh     # broker + mysql client (after adjusting argv)
#
# Default child command is a placeholder — replace user/db flags for your lab.
# =============================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

exec keeper-manifest run \
    --identity craig-review-ssh-mysql \
    --manifest "${ROOT}/manifests/06-ai-token-broker.yaml" \
    --audit-sink /var/log/keeper-manifest-craig-review-audit.jsonl \
    -- mysql -h 127.0.0.1 -P 3306 -u pam_mysql -p
