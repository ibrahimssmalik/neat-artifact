# NEAT Artifact

Replication artifact for:

> **NEAT: A Cross-Benchmark Evaluation of SAST, LLMs, and Hybrid Vulnerability Detection**
> Ibrahim Malik, Giulio Zizzo, Sergio Maffeis, John Kelleher, Vincenzo Arceri
> SAS 2026

This artifact contains all code, configurations, prompt templates, and pre-computed results needed to replicate the paper's experiments across five benchmarks, nine SAST tools, five LLMs, six prompt strategies, and three context levels.

---

## Paper Summary

We evaluate vulnerability detection across three analysis modes:

- **Standalone SAST** - nine tools scan full repositories; findings are matched to CVE ground truth by source file and method.
- **Standalone LLM** - five models receive extracted method bodies and return structured JSON verdicts.
- **Hybrid** - SAST findings are serialised and injected into the LLM prompt as additional context.

**Main findings:** SAST detection collapses to ≤13% correct-CWE at method level on real-world CVEs (vs 97–100% on synthetic benchmarks). The best LLM (Claude) reaches 68.5% correct-CWE detection. The hybrid mode does not improve over standalone LLM for any model. False positive rates depend primarily on benchmark design, not model capability.

---

## Benchmarks

| Benchmark | Pos | Neg | Negative class |
|-----------|-----|-----|----------------|
| OWASP Benchmark v1.2 | 1,415 | 1,325 | Purpose-built safe |
| Juliet Java 1.3 (10 CWEs) | 6,105 | 3,774 | Purpose-built safe |
| Real-World CVEs | 165 | 165 | Patched commits |
| CWE-Bench-Java | 110 | 110 | Patched commits |
| SecuriBench Micro | 91 | 22 | Formally verified (SV-COMP) |

CWE-Bench-Java is available via the [IRIS repository](https://github.com/iris-sast/iris). The Real-World CVE dataset was independently reconstructed from the Li et al. (2023) artifacts.

---

## Metrics

For real-world benchmarks (where CWE classification is required for actionable triage):

- **TPR_SM-C** - method-level detection with correct CWE-1000 pillar class. Primary metric.
- **SM-A** - method-level detection with any CWE. The SM-A/TPR_SM-C gap measures how often tools locate the right method but misclassify the vulnerability.
- **SF-A / SF-C** - file-level equivalents of the above.
- **Patch%** - fraction of TPR_SM-C hits that also fire on the patched version. Primary false positive indicator for SAST on real-world CVEs (where near-zero recall suppresses raw FPR).

For benchmarks with purpose-built or formally verified negatives (OWASP, Juliet, SecuriBench):

- **TPR / FPR** - standard true and false positive rates.

All CWE identifiers are mapped to their [CWE-1000 Research View](https://cwe.mitre.org/data/definitions/1000.html) pillar class before comparison.

---

## Project Structure

```
.
├── src/
│   ├── testers/
│   │   ├── base_tester.py          # Shared evaluation logic, CWE pillar mapping
│   │   ├── cache_mapper.py         # Maps CVEs to compiled JAR artifacts
│   │   ├── sast/                   # One file per SAST tool (9 tools)
│   │   └── llm/                    # LLM testers, patched tester, hybrid analyzer
│   │       └── llm_config.yaml     # Model IDs, API endpoints, prompt templates
│   ├── parsers/                    # One parser per dataset (real_world, cwe_bench,
│   │                               #   juliet, securibench, qwiet, corgea)
│   ├── runners/                    # One runner per benchmark
│   │   ├── real_world_runner.py
│   │   ├── cwe_bench_runner.py
│   │   ├── juliet_runner.py
│   │   └── securibench_runner.py
│   └── scripts/                    # Dataset preparation and analysis utilities
│       ├── real_world_method_diff_git.py
│       ├── cwebench_method_diff.py
│       └── hybrid_analysis.py
├── datasets/
│   ├── get_repos/                  # Repository fetching and compilation pipeline
│   └── Real_world_vulnerability_dataset/  # CVE metadata, method-level ground truth
├── paper/
│   └── paper_results.ipynb       # Main analysis notebook (all paper tables/figures)
├── results/
│   ├── sast/                       # Per-benchmark SAST results
│   ├── llm/                        # Per-benchmark LLM results + prompt study
│   └── hybrid/                     # Hybrid SAST+LLM analysis results
├── reproduce.sh
└── pyproject.toml
```

---

## Reviewer Quick Start

All pre-computed results are included. No API keys, SAST tools, or model downloads are needed to reproduce the paper tables.

### Option A - Local

```bash
git lfs pull                     # fetch pre-computed result files (~LFS)
pip install -e ".[notebooks]"
jupyter notebook paper/paper_results.ipynb
```

Open `paper_results.ipynb` and run all cells. For the full extended breakdown (all 90 prompt combinations, per-CVE matrices, FPR analysis), open `paper/extended_results.ipynb`.

### Option B - Docker

```bash
git lfs pull                     # must run BEFORE docker build so results/ is populated
docker build -t neat-artifact .

# Mount an output directory - the executed notebook will appear there
docker run --rm -v "$(pwd)/output":/artifact/output neat-artifact
```

The executed notebook is written to `./output/executed_paper_results.ipynb` on the host. Spot-check results (PASS/FAIL for four key paper claims) print to the terminal during the run.

> **Note:** if you omit the `-v` flag the notebook stays inside the container. Retrieve it with `docker cp <container_id>:/artifact/output/executed_paper_results.ipynb .`

---

## Installation

Requires Python ≥ 3.9. For reviewing the artifact, Option A above is sufficient. Full installation (needed only to re-run experiments) additionally requires the SAST tools and LLM API keys below.

```bash
git lfs pull                    # fetch pre-computed result files
pip install -e .
pip install -e ".[notebooks]"   # for Jupyter
```

### SAST tool requirements

All SAST tools must be installed separately and available on `PATH`:

| Tool | Notes |
|------|-------|
| Semgrep | Installed as Python dependency |
| CodeQL | [CodeQL CLI](https://github.com/github/codeql-cli-binaries) |
| SpotBugs | [SpotBugs](https://spotbugs.github.io/) + FindSecBugs plugin; requires compiled JARs |
| SonarQube | Running server at `localhost:9000` (Community Edition) |
| Horusec | [Horusec CLI](https://github.com/ZupIT/horusec) |
| Insider | [Insider CLI](https://github.com/insidersec/insider) |
| Snyk Code | [Snyk CLI](https://snyk.io/product/snyk-code/) with authentication |
| Qwiet | [Qwiet CLI](https://docs.qwiet.ai/) with authentication |
| Corgea | [Corgea CLI](https://docs.corgea.app/) with authentication |

### LLM configuration

API keys go in `src/testers/llm/.env` or as environment variables. Model IDs, API endpoints, and all prompt templates are in `src/testers/llm/llm_config.yaml`.

The five models evaluated:

| Model | Version | Access |
|-------|---------|--------|
| Claude | claude-sonnet-4-5-20250929 | Closed (Anthropic API) |
| GPT | gpt-5.2 | Closed (OpenAI API) |
| DeepSeek | deepseek-coder-instruct (33B) | Open (RITS / local) |
| Granite | granite3.3 (8B) | Open (Ollama) |
| Qwen | qwen2.5-coder (32B) | Open (Ollama) |

---

## Reproducing the Experiments

### SAST - Real-World CVEs (Section 3.2)

```bash
sast-test [tool1 tool2 ...]   # defaults to all 9 tools
# or
python -m src.runners.real_world_runner [tool1 tool2 ...]
```

Requires repositories compiled and cached under `datasets/get_repos/compiled_jars_cache/` for bytecode tools (SpotBugs). See Dataset Preparation below. Results are written to `results/sast/real_world/`.

### SAST - CWE-Bench-Java (Section 3.3)

```bash
python -m src.runners.cwe_bench_runner
```

Results written to `results/sast/cwe_bench/`.

### SAST - OWASP Benchmark

OWASP raw tool output is pre-computed in `results/sast/owasp/`. Re-running requires the [OWASP Benchmark v1.2](https://github.com/OWASP-Benchmark/BenchmarkJava) source tree.

### SAST - Juliet and SecuriBench

```bash
python -m src.runners.juliet_runner
python -m src.runners.securibench_runner
```

Results written to `results/sast/juliet/` and `results/sast/securibench/`.

### LLM - Baseline (Sections 4.2–4.4)

```bash
llm-test claude gpt deepseek granite qwen
# or
python -m src.testers.llm.llm_tester claude gpt deepseek granite qwen
```

Runs the specified models on the Real-World CVE dataset using the original real-world prompt (method body only, no strategy flag). Results are written to `results/llm/prompt_study/original/nc/`.

### LLM - Prompt engineering study (Section 4.5)

Six strategies × three context levels, via `llm_patched_tester.py`:

```bash
python -m src.testers.llm.llm_patched_tester <model> --prompt <strategy> --context <level> --dataset real_world
```

**`--prompt`:** `baseline`, `role`, `zs_cot`, `ape_cot`, `costar`, `dynamic`

**`--context`:** `nc` (method body only), `sc` (surrounding file context), `fc` (full file)

Results are written to `results/llm/prompt_study/{strategy}/{context}/`.

### LLM - CWE-Bench, Juliet, OWASP, SecuriBench

```bash
# CWE-Bench-Java (same entry point as real-world, different --dataset flag)
python -m src.testers.llm.llm_tester claude gpt deepseek granite qwen --dataset cwe_bench

# Juliet, OWASP, SecuriBench have dedicated testers (model names required)
python -m src.testers.llm.llm_juliet_tester claude gpt deepseek granite qwen
python -m src.testers.llm.llm_owasp_tester claude gpt deepseek granite qwen
python -m src.testers.llm.llm_securibench_tester claude gpt deepseek granite qwen
```

### Hybrid SAST + LLM (Section 5)

```bash
hybrid-analyze
# or
python -m src.testers.llm.llm_hybrid_analyzer
```

Uses a CWE-adaptive SAST ensemble (best tool per CWE class by empirical TPR_SM-C minus FPR) combined with LLM validation. Results are written to `results/hybrid/real_world/`.

### Patch diff analysis

```bash
# Real-World CVEs: compare vulnerable vs patched method bodies across version tags
python -m src.scripts.real_world_method_diff_git

# CWE-Bench: compare method bodies at buggy vs fix commit
python -m src.scripts.cwebench_method_diff
```

---

## Dataset Preparation

### Real-World CVE dataset

The dataset reconstructs the 165 Java CVEs from Li et al. (2023). Repositories are fetched, checked out at vulnerable and patched version tags, and compiled. Compiled JARs are cached for bytecode tools (SpotBugs).

```bash
python datasets/get_repos/01_fetch_repos.py
python datasets/get_repos/02_download_repos.py
python datasets/get_repos/03_extract_tags.py
python datasets/get_repos/04_repo_compiler.py
```

### External datasets

Four benchmarks must be cloned as siblings of this directory:

| Dataset | Expected path | Source |
|---------|--------------|--------|
| CWE-Bench-Java | `../cwe-bench-java/` | [IRIS repo](https://github.com/iris-sast/iris) |
| Juliet Java 1.3 | `../Juliet-Java/` | [NIST SARD](https://samate.nist.gov/SARD/test-suites/111) |
| sv-benchmarks (SecuriBench) | `../sv-benchmarks/` | [sosy-lab/sv-benchmarks](https://gitlab.com/sosy-lab/benchmarking/sv-benchmarks/-/tree/main/java/securibench) |
| BenchmarkJava (OWASP) | `../BenchmarkJava/` | [OWASP-Benchmark/BenchmarkJava](https://github.com/OWASP-Benchmark/BenchmarkJava) |

---

## Pre-computed Results

All results used in the paper are included in `results/`. The analysis notebook `paper/paper_results.ipynb` loads these directly and reproduces all tables and figures.

```
results/
├── sast/
│   ├── real_world/          # Per-tool JSON results on 165 CVEs
│   ├── cwe_bench/           # Per-tool JSON results on 110 CWE-Bench CVEs
│   ├── owasp/               # Raw tool output on OWASP Benchmark v1.2
│   ├── juliet/              # Per-tool results on Juliet Java 1.3
│   └── securibench/         # Per-tool results on SecuriBench Micro
├── llm/
│   ├── real_world/          # Per-model results, original real-world prompt (hybrid + FPR analysis)
│   ├── prompt_study/        # 6 strategies × 3 context levels
│   ├── cwe_bench/           # Per-model results on CWE-Bench-Java
│   ├── juliet/              # Per-model results on Juliet Java 1.3
│   ├── owasp/               # Per-model results on OWASP Benchmark
│   └── securibench/         # Per-model results on SecuriBench Micro
└── hybrid/
    └── real_world/           # Hybrid results, CWE-adaptive SAST ensemble
```

---

## License

MIT
