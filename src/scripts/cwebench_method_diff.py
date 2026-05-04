"""Compare vulnerable vs patched method source across CWE-Bench-Java CVEs."""
import csv
import difflib
import json
import re
import subprocess
import argparse
from collections import defaultdict
from pathlib import Path

CWE_BENCH_ROOT = Path(__file__).resolve().parents[3] / "cwe-bench-java"


def _git_show(repo: Path, commit: str, file_path: str) -> list[str] | None:
    """Return file contents at a commit as a list of lines, or None on failure."""
    result = subprocess.run(
        ["git", "show", f"{commit}:{file_path}"],
        cwd=repo, capture_output=True, text=True,
    )
    if result.returncode != 0:
        return None
    return result.stdout.splitlines()


def _extract_lines(lines: list[str], start: int, end: int) -> str:
    """Extract 1-indexed line range from a list of lines."""
    return "\n".join(lines[start - 1:end]).strip()


def _parse_sig_param_types(signature: str) -> list[str] | None:
    """Extract simple parameter type names from a fix_info.csv signature string."""
    m = re.search(r'\(([^)]*)\)', signature)
    if m is None:
        return None
    params_str = m.group(1).strip()
    if not params_str:
        return []

    params_str = re.sub(r'<[^>]*>', '', params_str)  # strip generic type arguments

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
    """
    Check whether a declaration line's parameter types match sig_types.
    Falls back to True if extraction fails (accept tentatively).
    """
    pattern = re.escape(method_name) + r'\s*\('
    m = re.search(pattern, decl_line)
    if not m:
        return False

    after_paren = decl_line[m.end():]
    close = after_paren.find(')')
    if close == -1:
        return True  # multi-line signature — accept tentatively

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
    """Count braces from method_start to find the closing line (0-indexed)."""
    depth = 0
    for i in range(method_start, len(lines)):
        depth += lines[i].count('{') - lines[i].count('}')
        if i > method_start and depth == 0:
            return i
    return min(method_start + 50, len(lines) - 1)


def _find_method_in_file(
    lines: list[str],
    method_name: str,
    class_name: str,
    sig_types: list[str] | None,
) -> tuple[int, int] | None:
    """
    Locate the best-matching method declaration in a Java source file.

    Matching priority:
      1. Name + class + signature param types  (exact overload)
      2. Name + class only                     (fallback if sig_types is None)

    Returns (start_line, end_line) 1-indexed, or None if not found.
    """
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
        'Iterable', 'Iterator', 'Flux', 'Mono', 'ResponseEntity', 'Response',
        'Result',
    }

    candidates = []

    for i in range(class_start, len(lines)):
        stripped = lines[i].strip()

        if stripped.startswith(('/', '*', '@')):
            continue

        if f'{method_name}(' not in stripped:
            continue

        # Skip call sites (assignments, chained calls, constructors)
        pre = stripped.split(f'{method_name}(')[0]
        if '=' in pre or 'new ' in pre or ('.' in pre and 'super' not in pre):
            continue

        if not (set(pre.split()) & MODIFIERS):
            continue

        score = 0
        if sig_types is not None:
            if _params_match(sig_types, stripped, method_name):
                score += 2
            else:
                score -= 1  # wrong overload — penalise but keep as fallback

        candidates.append((i, score))

    if not candidates:
        return None

    # Best score wins; ties broken by earliest occurrence
    best_idx = max(candidates, key=lambda x: (x[1], -x[0]))[0]
    end_idx = _find_method_end(lines, best_idx)

    return best_idx + 1, end_idx + 1  # convert to 1-indexed


def compare_cve(
    repo: Path,
    buggy_commit: str,
    fix_commit: str,
    methods: list[dict],
) -> dict:
    """Compare each method between buggy and fix commit."""
    results = []
    counts = {
        "changed": 0,
        "unchanged": 0,
        "no_patch_counterpart": 0,
        "no_buggy_counterpart": 0,
    }

    for m in methods:
        file_path   = m["file"]
        method_name = m["method"]
        class_name  = m["class"]
        fix_start   = int(m["method_start"]) if m["method_start"] else None
        fix_end     = int(m["method_end"])   if m["method_end"]   else None
        signature   = m.get("signature", "")

        sig_types = _parse_sig_param_types(signature) if signature else None

        entry = {
            "file_path":   file_path,
            "method_name": method_name,
            "signature":   signature,
            "status":      None,
            "diff_lines":  0,
        }

        fix_lines = _git_show(repo, fix_commit, file_path)
        if fix_lines is None or fix_start is None:
            entry["status"] = "no_patch_counterpart"
            counts["no_patch_counterpart"] += 1
            results.append(entry)
            continue

        patch_source = _extract_lines(fix_lines, fix_start, fix_end)

        buggy_lines = _git_show(repo, buggy_commit, file_path)
        if buggy_lines is None:
            entry["status"] = "no_buggy_counterpart"
            counts["no_buggy_counterpart"] += 1
            results.append(entry)
            continue

        loc = _find_method_in_file(buggy_lines, method_name, class_name, sig_types)
        if loc is None:
            # Method didn't exist in buggy version — newly added by the fix
            entry["status"] = "no_buggy_counterpart"
            counts["no_buggy_counterpart"] += 1
            results.append(entry)
            continue

        buggy_source = _extract_lines(buggy_lines, loc[0], loc[1])

        if buggy_source == patch_source:
            entry["status"] = "unchanged"
            counts["unchanged"] += 1
        else:
            diff = list(difflib.unified_diff(
                buggy_source.splitlines(),
                patch_source.splitlines(),
                lineterm="",
            ))
            diff_lines = sum(1 for l in diff if l.startswith(('+', '-')))
            entry["status"]     = "changed"
            entry["diff_lines"] = diff_lines
            counts["changed"]  += 1

        results.append(entry)

    return {"methods": results, **counts}


def run(output_path: Path):
    data_dir    = CWE_BENCH_ROOT / "data"
    sources_dir = CWE_BENCH_ROOT / "project-sources"

    project_info = {}
    with open(data_dir / "project_info.csv") as f:
        for row in csv.DictReader(f):
            fix_commits = [c.strip() for c in row["fix_commit_ids"].split(";") if c.strip()]
            project_info[row["project_slug"]] = {
                "cve_id":       row["cve_id"],
                "cwe_id":       row["cwe_id"],
                "project":      row["github_repository_name"],
                "buggy_commit": row["buggy_commit_id"],
                "fix_commit":   fix_commits[0] if fix_commits else None,
            }

    # fix_info indexed by slug with cve_id fallback for slug-mismatch cases
    fix_methods: dict[str, list] = defaultdict(list)
    fix_methods_by_cve: dict[str, list] = defaultdict(list)
    with open(data_dir / "fix_info.csv") as f:
        for row in csv.DictReader(f):
            fix_methods[row["project_slug"]].append(row)
            fix_methods_by_cve[row["cve_id"]].append(row)

    totals = {
        "vuln_methods": 0,
        "changed": 0,
        "unchanged": 0,
        "no_patch_counterpart": 0,
        "no_buggy_counterpart": 0,
    }
    per_cve = []
    skipped = []

    slugs = sorted(project_info.keys())
    print(f"Analysing {len(slugs)} CVEs...\n")

    for i, slug in enumerate(slugs, 1):
        info   = project_info[slug]
        cve_id = info["cve_id"]
        repo   = sources_dir / slug

        if not repo.exists():
            print(f"[{i}/{len(slugs)}] {cve_id} — SKIP (repo not cloned)")
            skipped.append(cve_id)
            continue
        if not info["fix_commit"]:
            print(f"[{i}/{len(slugs)}] {cve_id} — SKIP (no fix commit)")
            skipped.append(cve_id)
            continue

        methods = fix_methods.get(slug) or fix_methods_by_cve.get(cve_id, [])
        if not methods:
            print(f"[{i}/{len(slugs)}] {cve_id} — SKIP (no methods in fix_info)")
            skipped.append(cve_id)
            continue

        result = compare_cve(
            repo=repo,
            buggy_commit=info["buggy_commit"],
            fix_commit=info["fix_commit"],
            methods=methods,
        )

        n = len(methods)
        totals["vuln_methods"]         += n
        totals["changed"]              += result["changed"]
        totals["unchanged"]            += result["unchanged"]
        totals["no_patch_counterpart"] += result["no_patch_counterpart"]
        totals["no_buggy_counterpart"] += result["no_buggy_counterpart"]

        per_cve.append({
            "cve_id":   cve_id,
            "cwe_id":   info["cwe_id"],
            "project":  info["project"],
            "vuln_methods":          n,
            "changed":               result["changed"],
            "unchanged":             result["unchanged"],
            "no_patch_counterpart":  result["no_patch_counterpart"],
            "no_buggy_counterpart":  result["no_buggy_counterpart"],
            "methods":               result["methods"],
        })

        status = (f"changed={result['changed']} unchanged={result['unchanged']} "
                  f"no_match={result['no_patch_counterpart'] + result['no_buggy_counterpart']}")
        print(f"[{i}/{len(slugs)}] {cve_id} ({n} methods) — {status}")

    report = {"totals": totals, "skipped": skipped, "cves": per_cve}

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w") as f:
        json.dump(report, f, indent=2)

    matched = totals["changed"] + totals["unchanged"]
    print(f"\n{'='*60}")
    print(f"CVEs analysed:       {len(per_cve)}  ({len(skipped)} skipped)")
    print(f"Total methods:       {totals['vuln_methods']}")
    print(f"  Changed:           {totals['changed']}  ({totals['changed']/max(matched,1)*100:.1f}%)")
    print(f"  Unchanged:         {totals['unchanged']}  ({totals['unchanged']/max(matched,1)*100:.1f}%)")
    print(f"  No patch match:    {totals['no_patch_counterpart']}")
    print(f"  New in fix:        {totals['no_buggy_counterpart']}")

    all_unchanged = [c for c in per_cve
                     if c["unchanged"] == c["vuln_methods"] and c["changed"] == 0]
    mixed = [c for c in per_cve if c["changed"] > 0 and c["unchanged"] > 0]
    print(f"\nCVE-level:")
    print(f"  All methods changed:    {sum(1 for c in per_cve if c['changed'] > 0 and c['unchanged'] == 0)}")
    print(f"  Mixed:                  {len(mixed)}")
    print(f"  All methods unchanged:  {len(all_unchanged)}")

    if all_unchanged:
        print(f"\nCVEs where NO method was changed:")
        for c in all_unchanged:
            print(f"  {c['cve_id']:<22}  {c['project']:<25}  methods={c['vuln_methods']}")

    diff_sizes = [m["diff_lines"] for cve in per_cve
                  for m in cve["methods"] if m["status"] == "changed"]
    if diff_sizes:
        diff_sizes.sort()
        print(f"\nDiff size (changed methods):")
        print(f"  Min={min(diff_sizes)}  Median={diff_sizes[len(diff_sizes)//2]}"
              f"  Mean={sum(diff_sizes)/len(diff_sizes):.1f}  Max={max(diff_sizes)}")

    print(f"\nReport saved to: {output_path}")


def main():
    ap = argparse.ArgumentParser(description="Method diff analysis for CWE-Bench-Java")
    ap.add_argument(
        "--output", type=Path,
        default=Path("results/reports/cwebench_method_diff_report.json"),
        help="Output JSON path",
    )
    args = ap.parse_args()
    run(args.output)


if __name__ == "__main__":
    main()