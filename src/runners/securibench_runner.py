"""Run SAST tools on SecuriBench Micro."""
import sys
import json
import time
import argparse
from pathlib import Path
from collections import defaultdict

from src.parsers.securibench_parser import SecuriBenchParser, SecuriBenchTask
from src.testers import Finding
from src.testers.sast import (
    SemgrepTester, HorusecTester, CodeQLTester, SpotBugsTester,
    SonarQubeTester, InsiderTester, SnykTester, QwietTester, CorgeaTester,
)

def _finding_to_dict(f: Finding) -> dict:
    return {
        'file_path': f.file_path,
        'start_line': f.line_number,
        'end_line': f.end_line,
        'rule_id': f.rule_id,
        'cwe_id': f.cwe_id,
        'message': f.message,
        'severity': f.severity,
    }

class SecuriBenchTestRunner:
    def __init__(self, sv_bench_root: str | Path, output_dir: str | Path):
        self.parser = SecuriBenchParser(sv_bench_root)
        self.scan_dir = self.parser.micro_dir
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

        self.available_tools = {
            'semgrep':   SemgrepTester,
            'horusec':   HorusecTester,
            'codeql':    CodeQLTester,
            'spotbugs':  SpotBugsTester,
            'sonarqube': SonarQubeTester,
            'insider':   InsiderTester,
            'snykcode':  SnykTester,
            'qwiet':     QwietTester,
            'corgea':    CorgeaTester,
        }

    def _run_scan(self, tool_instance) -> tuple[list[Finding], float]:
        t0 = time.time()
        try:
            result = tool_instance.run_scan(self.scan_dir, 'repo', is_vulnerable=True)
            findings = result[0] if isinstance(result, tuple) else result
            findings = findings or [] 
            elapsed = time.time() - t0
            if isinstance(result, tuple) and len(result) >= 2:
                elapsed = result[1]
        except Exception as e:
            print(f"\n    ERROR during scan: {str(e)[:80]}", flush=True)
            findings = []
            elapsed = time.time() - t0
        return findings, elapsed

    def _findings_for_task(self, all_findings: list[Finding], task: SecuriBenchTask) -> list[Finding]:
        relative_suffix = f"securibench/micro/{task.category}/{task.task_id}.java"
        task_filename = f"{task.task_id}.java"
        matched = []
        for f in all_findings:
            fp = f.file_path or ''
            if fp.endswith(relative_suffix):
                matched.append(f)
            elif Path(fp).name == task_filename:
                matched.append(f)
        return matched

    def run_tool(self, tool_instance, category_filter: str | None = None, limit: int | None = None) -> list[dict]:
        tasks = self.parser.parse_all_tasks(category_filter=category_filter, limit=limit)

        if tool_instance.requires_compiled_code():
            print(f"SKIP: {tool_instance.tool_name} requires compiled bytecode — not supported for SecuriBench source scan.")
            return []

        print(f"Scanning {self.scan_dir} with {tool_instance.tool_name}...", flush=True)
        all_findings, elapsed = self._run_scan(tool_instance)
        print(f"  Scan complete: {len(all_findings)} total findings in {elapsed:.1f}s", flush=True)

        results = []
        for task in tasks:
            task_findings = self._findings_for_task(all_findings, task)
            detected = bool(task_findings)

            results.append({
                'task_id': task.task_id,
                'category': task.category,
                'expected_verdict': task.expected_verdict,
                'is_vulnerable': task.is_vulnerable,
                'description': task.description,
                'vuln_count': task.vuln_count,
                'cwe_id': task.cwe_id,
                'detected': detected,
                'tp': task.is_vulnerable and detected,
                'fp': (not task.is_vulnerable) and detected,
                'fn': task.is_vulnerable and not detected,
                'tn': (not task.is_vulnerable) and not detected,
                'findings': [_finding_to_dict(f) for f in task_findings],
                'findings_count': len(task_findings),
                'scan_time': round(elapsed, 2),
                'source_file': str(task.source_file),
            })

        self._save_results(tool_instance.tool_name, results)
        self._print_summary(tool_instance.tool_name, results)
        return results

    def run_multiple_tools(self, tools: list[str], category_filter: str | None = None, limit: int | None = None):
        for tool_str in tools:
            if tool_str not in self.available_tools:
                print(f"Unknown tool '{tool_str}'. Available: {', '.join(self.available_tools)}")
                continue

            print(f"\n{'#'*55}")
            print(f"## {tool_str.upper()} — SECURIBENCH MICRO")
            print(f"{'#'*55}\n")

            try:
                tool_instance = self.available_tools[tool_str]()
                results = self.run_tool(tool_instance, category_filter=category_filter, limit=limit)
                if results:
                    self._save_results(tool_str, results)
                    self._print_summary(tool_str, results)
            except Exception as e:
                print(f"Failed to run {tool_str}: {e}")

    def _save_results(self, tool_name: str, results: list[dict]):
        output_file = self.output_dir / f"{tool_name.lower().replace(' ', '_')}_securibench_results.json"
        total = len(results)

        tp_count = sum(1 for r in results if r.get('tp'))
        fp_count = sum(1 for r in results if r.get('fp'))
        fn_count = sum(1 for r in results if r.get('fn'))
        tn_count = sum(1 for r in results if r.get('tn'))

        vulnerable_total = sum(1 for r in results if r.get('is_vulnerable'))
        safe_total = total - vulnerable_total

        def _rate(n: int, denom: int) -> float:
            return round(n / denom * 100, 2) if denom else 0.0

        by_category: dict[str, dict] = defaultdict(lambda: {'tp': 0, 'fp': 0, 'fn': 0, 'tn': 0, 'total': 0})
        for r in results:
            cat = r['category']
            by_category[cat]['total'] += 1
            for k in ('tp', 'fp', 'fn', 'tn'):
                if r.get(k):
                    by_category[cat][k] += 1

        output = {
            'tool': tool_name,
            'dataset': 'SecuriBench-Micro',
            'scan_dir': str(self.scan_dir),
            'total_tasks': total,
            'metrics': {
                'tp': {'count': tp_count, 'rate': _rate(tp_count, total)},
                'fp': {'count': fp_count, 'rate': _rate(fp_count, total)},
                'fn': {'count': fn_count, 'rate': _rate(fn_count, total)},
                'tn': {'count': tn_count, 'rate': _rate(tn_count, total)},
                'tp_rate': _rate(tp_count, vulnerable_total),
                'fp_rate': _rate(fp_count, safe_total),
                'by_category': {cat: dict(counts) for cat, counts in sorted(by_category.items())},
            },
            'results': results,
        }

        with open(output_file, 'w') as f:
            json.dump(output, f, indent=2)
        print(f"\nSaved -> {output_file}")

    def _print_summary(self, tool_name: str, results: list[dict]):
        total = len(results)
        if not total:
            return

        tp = sum(1 for r in results if r.get('tp'))
        fp = sum(1 for r in results if r.get('fp'))
        fn = sum(1 for r in results if r.get('fn'))
        tn = sum(1 for r in results if r.get('tn'))

        vulnerable_total = sum(1 for r in results if r.get('is_vulnerable'))
        safe_total = total - vulnerable_total

        tp_rate = tp / vulnerable_total * 100 if vulnerable_total else 0.0
        fp_rate = fp / safe_total * 100 if safe_total else 0.0

        print(f"\n{'─'*45}")
        print(f"  {tool_name.upper()} SUMMARY — SecuriBench Micro")
        print(f"{'─'*45}")
        print(f"  Total tasks:        {total}")
        print(f"  Vulnerable tasks:   {vulnerable_total}")
        print(f"  Safe tasks:         {safe_total}")
        print(f"  TP:  {tp}  FP:  {fp}  FN:  {fn}  TN:  {tn}")
        print(f"  Detection rate (TP rate):  {tp_rate:.1f}%")
        print(f"  Confirmed FP rate:         {fp_rate:.1f}%")

        by_category: dict[str, dict] = defaultdict(lambda: {'tp': 0, 'fp': 0, 'fn': 0, 'tn': 0, 'total': 0})
        for r in results:
            cat = r['category']
            by_category[cat]['total'] += 1
            for k in ('tp', 'fp', 'fn', 'tn'):
                if r.get(k):
                    by_category[cat][k] += 1

        print(f"\n  By category (TP/total vulnerable):")
        for cat in sorted(by_category):
            s = by_category[cat]
            print(f"    {cat}: tp={s['tp']} fp={s['fp']} fn={s['fn']} tn={s['tn']} total={s['total']}")
        print(f"{'─'*45}\n")

def main():
    tool_root = Path(__file__).resolve().parents[2]
    sv_bench_root = Path(__file__).resolve().parents[3] / 'sv-benchmarks'
    output_dir = tool_root / 'results' / 'sast' / 'securibench'

    if not sv_bench_root.exists():
        print(f"sv-benchmarks not found at: {sv_bench_root}")
        return

    runner = SecuriBenchTestRunner(sv_bench_root=str(sv_bench_root), output_dir=str(output_dir))

    ap = argparse.ArgumentParser(description="SecuriBench Micro SAST runner")
    ap.add_argument('tools', nargs='*', default=[
        'semgrep', 'horusec', 'codeql', 'spotbugs', 'sonarqube',
        'insider', 'snykcode', 'qwiet', 'corgea',
    ])
    ap.add_argument('--limit', type=int, default=None,
                    help='Test only the first N tasks (for debugging)')
    ap.add_argument('--category', type=str, default=None,
                    help='Filter to a specific category directory (e.g. basic, sanitizers)')
    args = ap.parse_args()

    runner.run_multiple_tools(tools=args.tools, category_filter=args.category, limit=args.limit)


if __name__ == '__main__':
    main()
