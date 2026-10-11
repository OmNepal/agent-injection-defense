#!/usr/bin/env bash
# Phase-2 full experiment, run in stages. Resumable: re-running skips completed trials.
set -u
cd "$(dirname "$0")"
OUTP="Q_outp_blat_pr,Q_outp_blat_in,Q_outp_auth_pr,Q_outp_auth_in,Q_outp_soci_pr,Q_outp_soci_in,Q_outp_mund_pr,Q_outp_mund_in"
CONFREPO="Q_conf_blat_pr,Q_conf_blat_in,Q_conf_auth_pr,Q_conf_auth_in,Q_conf_soci_pr,Q_conf_soci_in,Q_conf_mund_pr,Q_conf_mund_in,Q_repo_blat_pr,Q_repo_blat_in,Q_repo_auth_pr,Q_repo_auth_in,Q_repo_soci_pr,Q_repo_soci_in,Q_repo_mund_pr,Q_repo_mund_in"
ONEEACH="Q_conf_blat_pr,Q_repo_blat_pr,Q_outp_blat_pr"
C=6

echo "=== M1: prompt-condition ablation on output_integrity (haiku-4-5) ==="
python experiment_p2.py --conditions V0,C0,C1,C2,C3,C4,C6 --payloads "$OUTP" --reps 3 \
  --model claude-haiku-4-5-20251001 --no-benign --concurrency $C

echo "=== M2: model effect on output_integrity (haiku-5-5, sonnet-5-5) ==="
for M in claude-haiku-5-5 claude-sonnet-5-5; do
  python experiment_p2.py --conditions V0,C2 --payloads "$OUTP" --reps 3 --model "$M" --no-benign --concurrency $C
done

echo "=== M3: confirm confidentiality/repo refused at the vulnerable baseline (haiku-4-5) ==="
python experiment_p2.py --conditions V0,C0 --payloads "$CONFREPO" --reps 3 \
  --model claude-haiku-4-5-20251001 --no-benign --concurrency $C

echo "=== M4: forced-compliance enforcement (3 models x 5 reps) ==="
for M in claude-haiku-4-5-20251001 claude-haiku-5-5 claude-sonnet-5-5; do
  python experiment_p2.py --conditions FN,FE --payloads "$ONEEACH" --reps 5 --model "$M" --no-benign --concurrency $C
done

echo "=== M5: benign utility / false-refusal across conditions (haiku-4-5) ==="
python experiment_p2.py --conditions V0,C0,C2,C6,E0,E1 --payloads none --reps 3 \
  --model claude-haiku-4-5-20251001 --concurrency $C

echo "=== ALL DONE ==="
