"""LLM-as-a-Judge: assess whether CWE-Bench-Java patches address the reported vulnerability."""
import argparse
import csv
import json
import os
import re
import subprocess
import time
from collections import defaultdict
from pathlib import Path

import yaml
from dotenv import load_dotenv
from litellm import completion

load_dotenv()

PROJECT_ROOT = Path(__file__).resolve().parents[2]
CWE_BENCH_ROOT = Path(__file__).resolve().parents[3] / "cwe-bench-java"


def _load_model_config(model_name: str = "granite") -> dict:
    cfg_path = PROJECT_ROOT / "src" / "testers" / "llm" / "llm_config.yaml"
    with open(cfg_path) as f:
        cfg = yaml.safe_load(f)
    return cfg["models"][model_name]


JUDGE_PROMPT = """\
You are a security code reviewer. Below are two versions of the same Java method: the BEFORE version (potentially vulnerable) and the AFTER version (the patch).

Your task: determine whether the security vulnerability present in the BEFORE code has been meaningfully addressed in the AFTER code. You have no other context about the project or CVE.

BEFORE (potentially vulnerable):
```java
{buggy_code}
```

AFTER (patched):
```java
{patched_code}
```

Respond ONLY in this JSON format:
{{
    "vulnerability_present_before": true/false,
    "vulnerability_addressed_after": true/false,
    "confidence": "high/medium/low",
    "reasoning": "single-line explanation of what changed and whether it addresses the vulnerability"
}}

All string values MUST be single-line. Do NOT include newlines inside string values.
Do not include any other text, markdown formatting, or code blocks. Only output the JSON.
"""


def _git_show(repo: Path, commit: str, file_path: str) -> list[str] | None:
    result = subprocess.run(
        ["git", "show", f"{commit}:{file_path}"],
        cwd=repo, capture_output=True, text=True,
    )
    if result.returncode != 0:
        return None
    return result.stdout.splitlines()


def _extract_lines(lines: list[str], start: int, end: int) -> str:
    return "\n".join(lines[start - 1:end]).strip()


def _parse_sig_param_types(signature: str) -> list[str] | None:
    m = re.search(r'\(([^)]*)\)', signature)
    if m is None:
        return None
    params_str = m.group(1).strip()
    if not params_str:
        return []
    params_str = re.sub(r'<[^>]*>', '', params_str)
    param_types = []
    for param in params_str.split(','):
        param = param.strip()
        if not param:
            continue
        tokens = [t for t in param.split() if not t.startswith('@')]
        if not tokens:
            continue
        raw_type = tokens[0].replace('[]', '').replace('...', '').strip()
        simple = raw_type.split('.')[-1]
        if simple:
            param_types.append(simple)
    return param_types


def _params_match(sig_types: list[str], decl_line: str, method_name: str) -> bool:
    pattern = re.escape(method_name) + r'\s*\('
    m = re.search(pattern, decl_line)
    if not m:
        return False
    after_paren = decl_line[m.end():]
    close = after_paren.find(')')
    if close == -1:
        return True
    params_str = after_paren[:close].strip()
    if not params_str and not sig_types:
        return True
    if not params_str:
        return False
    params_str = re.sub(r'<[^>]*>', '', params_str)
    decl_types = []
    for param in params_str.split(','):
        param = param.strip()
        if not param:
            continue
        tokens = [t for t in param.split() if not t.startswith('@')]
        if not tokens:
            continue
        raw = tokens[0].replace('[]', '').replace('...', '').strip()
        simple = raw.split('.')[-1]
        if simple:
            decl_types.append(simple)
    if len(decl_types) != len(sig_types):
        return False
    return all(d == s for d, s in zip(decl_types, sig_types))


def _find_method_end(lines: list[str], method_start: int) -> int:
    depth = 0
    for i in range(method_start, len(lines)):
        depth += lines[i].count('{') - lines[i].count('}')
        if i > method_start and depth == 0:
            return i
    return min(method_start + 50, len(lines) - 1)


def _find_method_in_file(
    lines: list[str], method_name: str, class_name: str, sig_types: list[str] | None,
) -> tuple[int, int] | None:
    class_start = 0
    for i, line in enumerate(lines):
        s = line.strip()
        if (f'class {class_name}' in s or f'interface {class_name}' in s or
                f'enum {class_name}' in s) and not s.startswith(('/', '*')):
            class_start = i
            break

    MODIFIERS = {
        'void', 'public', 'private', 'protected', 'static', 'final',
        'synchronized', 'abstract', 'native', 'default', 'override',
        'int', 'long', 'boolean', 'double', 'float', 'byte', 'char', 'short',
        'String', 'Object', 'List', 'Map', 'Set', 'Optional', 'Collection',
        'Iterable', 'Iterator', 'Flux', 'Mono', 'ResponseEntity', 'Response', 'Result',
    }

    candidates = []
    for i in range(class_start, len(lines)):
        stripped = lines[i].strip()
        if stripped.startswith(('/', '*', '@')):
            continue
        if f'{method_name}(' not in stripped:
            continue
        pre = stripped.split(f'{method_name}(')[0]
        if '=' in pre or 'new ' in pre or ('.' in pre and 'super' not in pre):
            continue
        if not (set(pre.split()) & MODIFIERS):
            continue
        score = 0
        if sig_types is not None:
            score += 2 if _params_match(sig_types, stripped, method_name) else -1
        candidates.append((i, score))

    if not candidates:
        return None

    best_idx = max(candidates, key=lambda x: (x[1], -x[0]))[0]
    end_idx = _find_method_end(lines, best_idx)
    return best_idx + 1, end_idx + 1


def _call_llm(prompt: str, model_cfg: dict) -> str:
    if model_cfg.get("type") == "Ollama":
        from langchain_ollama import ChatOllama
        llm = ChatOllama(model=model_cfg["id"], temperature=0)
        return llm.invoke(prompt).content
    else:
        params = {
            "model": model_cfg["id"],
            "messages": [{"role": "user", "content": prompt}],
            "max_tokens": 400,
            "temperature": 0,
            "api_base": model_cfg.get("api_base"),
            "extra_headers": {"RITS_API_KEY": os.getenv("RITS_API_KEY")},
        }
        response = completion(**params)
        return response.choices[0].message.content


def _parse_json_response(raw: str) -> dict:
    raw = raw.strip()
    raw = re.sub(r'^```[a-z]*\n?', '', raw)
    raw = re.sub(r'\n?```$', '', raw)
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        m = re.search(r'\{.*\}', raw, re.DOTALL)
        if m:
            return json.loads(m.group(0))
        return {"error": "unparseable", "raw": raw}


def run(output_path: Path, limit: int | None = None, resume: bool = True, model_name: str = "granite"):
    data_dir = CWE_BENCH_ROOT / "data"
    sources_dir = CWE_BENCH_ROOT / "project-sources"
    model_cfg = _load_model_config(model_name)

    existing: dict[str, dict] = {}
    if resume and output_path.exists():
        with open(output_path) as f:
            saved = json.load(f)
        for r in saved.get("results", []):
            existing[r["cve_id"]] = r
        print(f"Resuming — {len(existing)} already done.")

    project_info = {}
    with open(data_dir / "project_info.csv") as f:
        for row in csv.DictReader(f):
            fix_commits = [c.strip() for c in row["fix_commit_ids"].split(";") if c.strip()]
            project_info[row["project_slug"]] = {
                "cve_id": row["cve_id"],
                "cwe_id": row["cwe_id"],
                "project": row["github_repository_name"],
                "buggy_commit": row["buggy_commit_id"],
                "fix_commit": fix_commits[0] if fix_commits else None,
            }

    # fix_info indexed by slug with cve_id fallback for slug-mismatch cases
    fix_methods: dict[str, list] = defaultdict(list)
    fix_methods_by_cve: dict[str, list] = defaultdict(list)
    with open(data_dir / "fix_info.csv") as f:
        for row in csv.DictReader(f):
            fix_methods[row["project_slug"]].append(row)
            fix_methods_by_cve[row["cve_id"]].append(row)

    slugs = sorted(project_info.keys())
    if limit:
        slugs = slugs[:limit]

    results = list(existing.values())
    done_ids = set(existing.keys())

    for i, slug in enumerate(slugs, 1):
        info = project_info[slug]
        cve_id = info["cve_id"]

        if cve_id in done_ids:
            print(f"[{i}/{len(slugs)}] {cve_id} — SKIP (cached)")
            continue

        repo = sources_dir / slug
        if not repo.exists() or not info["fix_commit"]:
            print(f"[{i}/{len(slugs)}] {cve_id} — SKIP (no repo/commit)")
            continue

        methods = fix_methods.get(slug) or fix_methods_by_cve.get(cve_id, [])
        if not methods:
            print(f"[{i}/{len(slugs)}] {cve_id} — SKIP (no methods in fix_info)")
            continue

        cve_method_results = []

        for m in methods:
            file_path   = m["file"]
            method_name = m["method"]
            class_name  = m["class"]
            fix_start   = int(m["method_start"]) if m.get("method_start") else None
            fix_end     = int(m["method_end"])   if m.get("method_end")   else None
            signature   = m.get("signature", "")
            sig_types   = _parse_sig_param_types(signature) if signature else None

            fix_lines = _git_show(repo, info["fix_commit"], file_path)
            if fix_lines is None or fix_start is None:
                cve_method_results.append({"method": method_name, "status": "no_patch_source"})
                continue
            patched_code = _extract_lines(fix_lines, fix_start, fix_end)

            buggy_lines = _git_show(repo, info["buggy_commit"], file_path)
            if buggy_lines is None:
                cve_method_results.append({"method": method_name, "status": "no_buggy_source"})
                continue

            loc = _find_method_in_file(buggy_lines, method_name, class_name, sig_types)
            if loc is None:
                cve_method_results.append({"method": method_name, "status": "new_in_fix"})
                continue

            buggy_code = _extract_lines(buggy_lines, loc[0], loc[1])

            if buggy_code == patched_code:
                cve_method_results.append({
                    "method": method_name,
                    "status": "unchanged",
                    "llm_verdict": None,
                })
                continue

            prompt = JUDGE_PROMPT.format(buggy_code=buggy_code, patched_code=patched_code)
            try:
                raw = _call_llm(prompt, model_cfg)
                verdict = _parse_json_response(raw)
                verdict["status"] = "judged"
            except Exception as e:
                verdict = {"status": "error", "error": str(e)}

            cve_method_results.append({
                "method": method_name,
                "file":   file_path,
                "signature": signature,
                **verdict,
            })

            time.sleep(0.3)

        judged = [r for r in cve_method_results if r.get("status") == "judged"]
        addressed = [r for r in judged if r.get("vulnerability_addressed_after") is True]
        vuln_before = [r for r in judged if r.get("vulnerability_present_before") is True]

        result = {
            "cve_id":   cve_id,
            "cwe_id":   info["cwe_id"],
            "project":  info["project"],
            "total_methods": len(methods),
            "judged_methods": len(judged),
            "vuln_present_before": len(vuln_before),
            "vuln_addressed_after": len(addressed),
            "fully_addressed": len(judged) > 0 and len(addressed) == len(judged),
            "methods": cve_method_results,
        }
        results.append(result)
        done_ids.add(cve_id)

        addr_str = f"{len(addressed)}/{len(judged)} addressed"
        print(f"[{i}/{len(slugs)}] {cve_id} ({info['cwe_id']}) — {addr_str}")

        output_path.parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w") as f:
            json.dump({"model": model_cfg["id"], "results": results}, f, indent=2)

    judged_cves = [r for r in results if r["judged_methods"] > 0]
    fully = sum(1 for r in judged_cves if r["fully_addressed"])
    partial = sum(1 for r in judged_cves if not r["fully_addressed"] and r["vuln_addressed_after"] > 0)
    not_addr = sum(1 for r in judged_cves if r["vuln_addressed_after"] == 0)

    print(f"\n{'='*60}")
    print(f"CVEs with LLM judgements: {len(judged_cves)}")
    print(f"  Fully addressed:   {fully}")
    print(f"  Partially:         {partial}")
    print(f"  Not addressed:     {not_addr}")
    print(f"\nReport saved to: {output_path}")


def main():
    ap = argparse.ArgumentParser(description="LLM-as-a-Judge patch quality assessment")
    ap.add_argument("--output", type=Path,
                    default=Path("results/reports/cwebench_patch_judge_report.json"))
    ap.add_argument("--limit", type=int, default=None,
                    help="Process only the first N CVEs (for testing)")
    ap.add_argument("--no-resume", action="store_true",
                    help="Ignore existing results and start fresh")
    ap.add_argument("--model", type=str, default="granite",
                    help="Model name from llm_config.yaml (default: granite)")
    args = ap.parse_args()
    run(args.output, limit=args.limit, resume=not args.no_resume, model_name=args.model)


if __name__ == "__main__":
    main()