#!/usr/bin/env bash
set -euo pipefail

ARTIFACT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "========================================"
echo " NEAT Artifact Reproduction"
echo "========================================"
echo ""

# Step 1: Execute the notebook

echo "[1/2] Executing paper/paper_results.ipynb ..."

mkdir -p "$ARTIFACT_ROOT/output"

jupyter nbconvert \
    --to notebook \
    --execute \
    --ExecutePreprocessor.timeout=300 \
    --output-dir "$ARTIFACT_ROOT/output" \
    --output executed_paper_results.ipynb \
    "$ARTIFACT_ROOT/paper/paper_results.ipynb"

echo "      Done. Output: output/executed_paper_results.ipynb"
echo ""


# Step 2: Spot-check key paper claims against pre-computed result files

echo "[2/2] Spot-checking key paper claims ..."
echo ""

python3 - "$ARTIFACT_ROOT" <<'EOF'
import json, sys
from pathlib import Path

root   = Path(sys.argv[1])
PASS   = "\033[32mPASS\033[0m"
FAIL   = "\033[31mFAIL\033[0m"
errors = 0

def check(label, got, expected, tol=0.2):
    global errors
    ok = abs(got - expected) <= tol
    status = PASS if ok else FAIL
    print(f"  {status}  {label}: {got:.1f}%  (paper: {expected:.1f}%)")
    if not ok:
        errors += 1

# --- Claim 1: Claude baseline TPR_SM-C on real-world CVEs = 68.5%
with open(root / "results/llm/prompt_study/baseline/nc/claude_baseline_nc_real_world_results.json") as f:
    d = json.load(f)
m = d["metrics"]
n = m["total_cves"]
sm_c = m["sm_c"]
claude_smc = (sm_c["detected"] if isinstance(sm_c, dict) else sm_c) / n * 100
check("Claude baseline TPR_SM-C (real-world)", claude_smc, 68.5)

# --- Claim 2: Best SAST TPR_SM-C on real-world CVEs = 13.1% (Qwiet)
with open(root / "results/sast/real_world/qwiet_test_results.json") as f:
    d = json.load(f)
results = d["results"]; n = d["total_cves"]
qwiet_smc = sum(1 for r in results if r.get("SM_C")) / n * 100
check("Qwiet TPR_SM-C (real-world)", qwiet_smc, 13.1)

# --- Claim 3: Claude FPR on patched real-world CVEs = 96.4%
with open(root / "results/llm/real_world/claude_real_world_results.json") as f:
    d = json.load(f)
results = d["results"]; n = d["metrics"]["total_cves"]
claude_fpr = sum(1 for r in results if r.get("detected_in_patched")) / n * 100
check("Claude FPR on patched CVEs (real-world)", claude_fpr, 96.4)

# --- Claim 4: SAST collapses on real-world — all tools <= 13.1% TPR_SM-C
sast_dir = root / "results/sast/real_world"
max_smc  = 0.0
for p in sast_dir.glob("*_test_results.json"):
    d = json.load(open(p)); r = d["results"]; n = d["total_cves"]
    smc = sum(1 for x in r if x.get("SM_C")) / n * 100
    max_smc = max(max_smc, smc)
ok = max_smc <= 13.2
status = PASS if ok else FAIL
print(f"  {status}  Best SAST TPR_SM-C <= 13.1%: {max_smc:.1f}%")
if not ok:
    errors += 1

print()
if errors == 0:
    print("All checks passed. Results match the paper.")
    sys.exit(0)
else:
    print(f"{errors} check(s) failed.")
    sys.exit(1)
EOF

echo ""
echo "========================================"
echo " Reproduction complete."
echo "========================================"
