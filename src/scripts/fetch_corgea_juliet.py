"""Fetch Corgea scan issues via CLI and attribute them to Juliet test tasks."""
import json
import subprocess
import argparse
import time
from pathlib import Path
from collections import defaultdict

PROJECT_ROOT = Path(__file__).resolve().parents[2]
JULIET_ROOT = Path(__file__).resolve().parents[3] / "Juliet-Java"

from src.testers.sast.corgea_tester import CorgeaTester
from src.testers import Finding
from src.parsers.juliet_parser import JulietParser, DEFAULT_CWES


def fetch_all_issues(scan_id: str, page_size: int = 50) -> list[dict]:
    """Paginate through corgea list -i -s <scan_id> --json and collect all issues."""
    all_issues = []
    page = 1
    total_pages = None

    while True:
        cmd = [
            'corgea', 'list', '--issues',
            '--scan-id', scan_id,
            '--json',
            '--page', str(page),
            '--page-size', str(page_size),
        ]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if result.returncode != 0:
            print(f"  corgea list failed on page {page}: {result.stderr[:200]}")
            break

        try:
            data = json.loads(result.stdout)
        except json.JSONDecodeError as e:
            print(f"  JSON parse error on page {page}: {e}")
            break

        results = data.get('results', [])
        all_issues.extend(results)

        if total_pages is None:
            total_pages = data.get('total_pages', 1)
            print(f"  Total pages: {total_pages} (~{total_pages * page_size} issues)")

        print(f"  Page {page}/{total_pages}: {len(results)} issues (running total: {len(all_issues)})")

        if page >= total_pages or not results:
            break
        page += 1

    return all_issues


def findings_for_task(all_findings: list[Finding], task) -> list[Finding]:
    """Return findings that hit the task's source file within its method line range."""
    target = task.source_file
    has_range = task.method_start_line > 0 and task.method_end_line > 0
    matched = []
    for f in all_findings:
        fp = Path(f.file_path or '')
        if fp != target and fp.name != target.name:
            continue
        if has_range and f.line_number:
            if not (task.method_start_line <= f.line_number <= task.method_end_line):
                continue
        matched.append(f)
    return matched


def finding_to_dict(f: Finding) -> dict:
    return {
        'file_path': f.file_path,
        'start_line': f.line_number,
        'end_line': f.end_line,
        'rule_id': f.rule_id,
        'cwe_id': f.cwe_id,
        'message': f.message,
        'severity': f.severity,
    }


def attribute_to_tasks(all_findings: list[Finding], tasks: list, elapsed: float) -> list[dict]:
    results = []
    for task in tasks:
        task_findings = findings_for_task(all_findings, task)
        detected = bool(task_findings)
        if task.is_vulnerable:
            tp, fn, fp, tn = detected, not detected, False, False
        else:
            tp, fn, fp, tn = False, False, detected, not detected
        results.append({
            'task_id': task.task_id,
            'cwe_id': task.cwe_id,
            'cwe_name': task.cwe_name,
            'flow_variant': task.flow_variant,
            'is_vulnerable': task.is_vulnerable,
            'source_file': str(task.source_file),
            'detected': detected,
            'tp': tp,
            'fn': fn,
            'fp': fp,
            'tn': tn,
            'findings': [finding_to_dict(f) for f in task_findings],
            'findings_count': len(task_findings),
            'scan_time': round(elapsed, 2),
        })
    return results


def compute_metrics(results: list[dict]) -> dict:
    def rate(n, d): return round(n / d * 100, 2) if d else 0.0

    tp = sum(1 for r in results if r['tp'])
    fn = sum(1 for r in results if r['fn'])
    fp = sum(1 for r in results if r['fp'])
    tn = sum(1 for r in results if r['tn'])
    pos = tp + fn
    neg = fp + tn

    by_cwe: dict[str, dict] = defaultdict(lambda: {'tp': 0, 'fn': 0, 'fp': 0, 'tn': 0})
    for r in results:
        c = r['cwe_id']
        for k in ('tp', 'fn', 'fp', 'tn'):
            if r[k]:
                by_cwe[c][k] += 1

    return {
        'tp': tp, 'fn': fn, 'fp': fp, 'tn': tn,
        'tp_rate': rate(tp, pos),
        'fp_rate': rate(fp, neg),
        'by_cwe': {k: dict(v) for k, v in sorted(by_cwe.items())},
    }


def main():
    ap = argparse.ArgumentParser(description='Fetch Corgea Juliet results from web API')
    ap.add_argument('--scan-id', required=True, help='Corgea scan UUID')
    ap.add_argument('--page-size', type=int, default=50)
    ap.add_argument('--dry-run', action='store_true', help='Fetch and parse but do not save')
    args = ap.parse_args()

    output_file = PROJECT_ROOT / 'results' / 'sast' / 'juliet' / 'corgea_juliet_results.json'

    # 1. Check scan status
    print(f'Inspecting scan {args.scan_id}...')
    r = subprocess.run(['corgea', 'inspect', args.scan_id, '--json'],
                       capture_output=True, text=True, timeout=15)
    if r.returncode == 0:
        info = json.loads(r.stdout)
        status = info.get('status', 'unknown')
        print(f'  Status: {status}  Engine: {info.get("engine")}  Created: {info.get("created_at")}')
        if status == 'processing':
            print('  Scan still in progress — results will be partial. Re-run when complete.')
    else:
        print(f'  Could not inspect scan: {r.stderr[:200]}')

    # 2. Fetch all issues
    print(f'\nFetching issues (page_size={args.page_size})...')
    t0 = time.time()
    raw_issues = fetch_all_issues(args.scan_id, page_size=args.page_size)
    fetch_elapsed = time.time() - t0
    print(f'\nFetched {len(raw_issues)} issues in {fetch_elapsed:.1f}s')

    # 3. Parse into Finding objects using existing Corgea parser
    print('\nParsing findings...')
    tester = CorgeaTester()
    findings = tester.parse_json_output({'issues': raw_issues})
    print(f'  {len(findings)} findings after parsing/filtering')

    # 4. Load Juliet tasks
    print('\nLoading Juliet tasks...')
    parser = JulietParser(JULIET_ROOT)
    tasks = parser.parse_all_tasks(cwe_filter=DEFAULT_CWES)
    print(f'  {len(tasks)} tasks ({sum(1 for t in tasks if t.is_vulnerable)} vulnerable, '
          f'{sum(1 for t in tasks if not t.is_vulnerable)} safe)')

    # 5. Compute scan duration from created_at to now
    scan_elapsed = fetch_elapsed
    try:
        from datetime import datetime, timezone
        created_at = info.get('created_at', '')
        if created_at:
            created_dt = datetime.fromisoformat(created_at.replace('Z', '+00:00'))
            scan_elapsed = (datetime.now(timezone.utc) - created_dt).total_seconds()
    except Exception:
        pass
    print(f'Scan duration (created_at -> now): {scan_elapsed:.0f}s ({scan_elapsed/3600:.1f}h)')

    # 6. Attribute findings to tasks
    print('\nAttributing findings to tasks...')
    results = attribute_to_tasks(findings, tasks, scan_elapsed)

    # 7. Compute metrics
    metrics = compute_metrics(results)
    pos = metrics['tp'] + metrics['fn']
    neg = metrics['fp'] + metrics['tn']
    print(f'\n{"─"*45}')
    print(f'  CORGEA — Juliet Java 1.3 (via web API)')
    print(f'{"─"*45}')
    print(f'  Vulnerable tasks: {pos}  |  Safe tasks: {neg}')
    print(f'  TP: {metrics["tp"]}  FN: {metrics["fn"]}  TPR: {metrics["tp_rate"]:.1f}%')
    print(f'  FP: {metrics["fp"]}  TN: {metrics["tn"]}  FPR: {metrics["fp_rate"]:.1f}%')
    print(f'\n  By CWE (TPR / FPR):')
    VUL_CWE = {'CWE-23':444,'CWE-36':444,'CWE-601':333,'CWE-643':444,'CWE-78':444,
                'CWE-80':666,'CWE-81':333,'CWE-83':333,'CWE-89':2220,'CWE-90':444}
    SAFE_CWE = {'CWE-23':264,'CWE-36':264,'CWE-601':198,'CWE-643':288,'CWE-78':264,
                'CWE-80':396,'CWE-81':198,'CWE-83':198,'CWE-89':1440,'CWE-90':264}
    for cwe, s in metrics['by_cwe'].items():
        p = VUL_CWE.get(cwe, s['tp']+s['fn'])
        n = SAFE_CWE.get(cwe, s['fp']+s['tn'])
        tpr = s['tp']/p*100 if p else 0
        fpr = s['fp']/n*100 if n else 0
        print(f'    {cwe}: TPR {tpr:.0f}%  FPR {fpr:.0f}%')
    print(f'{"─"*45}')

    # 8. Save — exact format as juliet_sast_runner._save_results
    output = {
        'tool': 'Corgea',
        'dataset': 'Juliet-Java-1.3',
        'total_tasks': len(results),
        'metrics': metrics,
        'results': results,
    }

    if args.dry_run:
        print('\nDry run — not saving.')
    else:
        output_file.parent.mkdir(parents=True, exist_ok=True)
        output_file.write_text(json.dumps(output, indent=2))
        print(f'\nSaved -> {output_file}')


if __name__ == '__main__':
    main()