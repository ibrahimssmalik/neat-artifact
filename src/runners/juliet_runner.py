"""Run SAST tools on Juliet Java 1.3 test suite."""
import json
import time
import argparse
from pathlib import Path
from collections import defaultdict

from src.parsers.juliet_parser import JulietParser, JulietTask, DEFAULT_CWES
from src.testers import Finding
from src.testers.sast import (
    SemgrepTester, HorusecTester, CodeQLTester, SpotBugsTester,
    SonarQubeTester, InsiderTester, SnykTester, QwietTester, CorgeaTester,
)

JULIET_ROOT = Path(__file__).resolve().parents[3] / "Juliet-Java"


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


class JulietSASTRunner:
    def __init__(self, output_dir: str | Path, juliet_root: str | Path = JULIET_ROOT, codeql_db_path: str | Path | None = None):
        self.parser = JulietParser(juliet_root)
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.codeql_db_path = Path(codeql_db_path) if codeql_db_path else None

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

    def _findings_for_task(self, all_findings: list[Finding], task: JulietTask) -> list[Finding]:
        """Return findings that hit the task's source file within its method's line range.

        If line range information is available, a finding must fall within
        [method_start_line, method_end_line] to be attributed to this task.
        This allows bad() and good() methods in the same file to be scored
        independently, giving proper TP/FP/TN/FN on Juliet.

        If a finding has no line number, it is attributed to whichever task's
        file it matches (conservative: counted for both bad and good tasks).
        """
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

    def _build_cwe_jar(self, cwe_dir: Path, jar_path: Path) -> bool:
        """Build a JAR from the antbuild class files for a single CWE directory."""
        import shutil, subprocess, tempfile
        tmp = Path(tempfile.mkdtemp())
        try:
            classes = list(cwe_dir.rglob('*.class'))
            if not classes:
                return False
            for cls in classes:
                parts = cls.parts
                if 'antbuild' not in parts:
                    continue
                idx = parts.index('antbuild')
                rel = Path(*parts[idx + 1:])
                dest = tmp / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(cls, dest)
            r = subprocess.run(['jar', 'cf', str(jar_path), '-C', str(tmp), '.'],
                               capture_output=True)
            return r.returncode == 0
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def _run_spotbugs_juliet(self, tool_instance, cwe_filter: set[str]) -> tuple[list, float]:
        """Scan Juliet per-CWE JAR files with SpotBugs and aggregate findings."""
        import shutil, tempfile
        all_findings: list = []
        total_time = 0.0
        testcases_dir = self.parser.testcases_dir

        for cwe_dir in sorted(testcases_dir.iterdir()):
            if not cwe_dir.is_dir():
                continue
            short = cwe_dir.name.split('_')[0]
            if short not in cwe_filter:
                continue

            # Collect sub-directories that contain antbuild (may be flat or nested)
            antbuilds = list(cwe_dir.rglob('antbuild'))
            if not antbuilds:
                print(f"  {short}: no compiled classes, skipping", flush=True)
                continue

            jar_path = Path(tempfile.mktemp(suffix='.jar'))
            try:
                ok = self._build_cwe_jar(cwe_dir, jar_path)
                if not ok or not jar_path.exists():
                    print(f"  {short}: JAR build failed", flush=True)
                    continue
                print(f"  Scanning {short} JAR ({jar_path.stat().st_size // 1024} KB)...", flush=True)
                findings, elapsed = tool_instance.scan_jar(jar_path, is_vulnerable=True)
                print(f"    {len(findings)} findings in {elapsed:.1f}s", flush=True)
                all_findings.extend(findings)
                total_time += elapsed
            except Exception as e:
                print(f"  {short}: ERROR {e}", flush=True)
            finally:
                jar_path.unlink(missing_ok=True)

        return all_findings, total_time

    def run_tool(self, tool_instance, cwe_filter: set[str], limit: int | None = None) -> list[dict]:
        # Process all tasks (both bad and good) — line-range matching distinguishes them.
        all_tasks = self.parser.parse_all_tasks(cwe_filter=cwe_filter, limit=limit)

        if tool_instance.requires_compiled_code():
            # SpotBugs: scan per-CWE compiled JARs instead of source directory
            print(f"Scanning Juliet with {tool_instance.tool_name} (per-CWE JARs)...", flush=True)
            t0 = time.time()
            try:
                all_findings, elapsed = self._run_spotbugs_juliet(tool_instance, cwe_filter)
            except Exception as e:
                print(f"  ERROR: {e}", flush=True)
                all_findings, elapsed = [], time.time() - t0
            print(f"  Total: {len(all_findings)} findings in {elapsed:.1f}s", flush=True)
        elif hasattr(tool_instance, 'scan_prebuilt_db') and self.codeql_db_path and self.codeql_db_path.exists():
            # CodeQL: use pre-built database if available
            print(f"Scanning Juliet with {tool_instance.tool_name} (pre-built DB: {self.codeql_db_path})...", flush=True)
            t0 = time.time()
            try:
                all_findings, elapsed = tool_instance.scan_prebuilt_db(
                    self.codeql_db_path, self.parser.testcases_dir, is_vulnerable=True
                )
            except Exception as e:
                print(f"  ERROR: {e}", flush=True)
                all_findings, elapsed = [], time.time() - t0
            print(f"  Total: {len(all_findings)} findings in {elapsed:.1f}s", flush=True)
        else:
            scan_dir = self.parser.testcases_dir
            print(f"Scanning {scan_dir} with {tool_instance.tool_name}...", flush=True)

            t0 = time.time()
            try:
                result = tool_instance.run_scan(scan_dir, 'repo', is_vulnerable=True)
                all_findings = result[0] if isinstance(result, tuple) else (result or [])
                elapsed = result[1] if isinstance(result, tuple) and len(result) >= 2 else time.time() - t0
            except Exception as e:
                print(f"  ERROR: {e}", flush=True)
                all_findings, elapsed = [], time.time() - t0

            print(f"  Scan complete: {len(all_findings)} total findings in {elapsed:.1f}s", flush=True)

        results = []
        for task in all_tasks:
            task_findings = self._findings_for_task(all_findings, task)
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
                'findings': [_finding_to_dict(f) for f in task_findings],
                'findings_count': len(task_findings),
                'scan_time': round(elapsed, 2),
            })

        self._save_results(tool_instance.tool_name, results)
        self._print_summary(tool_instance.tool_name, results)
        return results

    def run_multiple_tools(self, tools: list[str], cwe_filter: set[str], limit: int | None = None):
        for tool_str in tools:
            if tool_str not in self.available_tools:
                print(f"Unknown tool '{tool_str}'. Available: {', '.join(self.available_tools)}")
                continue
            print(f"\n{'#'*55}\n## {tool_str.upper()} — JULIET JAVA 1.3\n{'#'*55}\n")
            try:
                tool = self.available_tools[tool_str]()
                self.run_tool(tool, cwe_filter=cwe_filter, limit=limit)
            except Exception as e:
                print(f"Failed to run {tool_str}: {e}")

    def _save_results(self, tool_name: str, results: list[dict]):
        output_file = self.output_dir / f"{tool_name.lower()}_juliet_results.json"

        def _rate(n, d): return round(n / d * 100, 2) if d else 0.0

        tp = sum(1 for r in results if r['tp'])
        fn = sum(1 for r in results if r['fn'])
        fp = sum(1 for r in results if r['fp'])
        tn = sum(1 for r in results if r['tn'])
        pos = tp + fn   # total vulnerable tasks
        neg = fp + tn   # total safe tasks

        by_cwe: dict[str, dict] = defaultdict(
            lambda: {'tp': 0, 'fn': 0, 'fp': 0, 'tn': 0}
        )
        for r in results:
            c = r['cwe_id']
            for k in ('tp', 'fn', 'fp', 'tn'):
                if r[k]:
                    by_cwe[c][k] += 1

        output = {
            'tool': tool_name,
            'dataset': 'Juliet-Java-1.3',
            'total_tasks': len(results),
            'metrics': {
                'tp': tp,
                'fn': fn,
                'fp': fp,
                'tn': tn,
                'tp_rate': _rate(tp, pos),
                'fp_rate': _rate(fp, neg),
                'by_cwe': {k: dict(v) for k, v in sorted(by_cwe.items())},
            },
            'results': results,
        }
        output_file.write_text(json.dumps(output, indent=2))
        print(f"Saved -> {output_file}")

    def _print_summary(self, tool_name: str, results: list[dict]):
        if not results:
            return
        tp = sum(1 for r in results if r['tp'])
        fn = sum(1 for r in results if r['fn'])
        fp = sum(1 for r in results if r['fp'])
        tn = sum(1 for r in results if r['tn'])
        pos = tp + fn
        neg = fp + tn
        tpr = tp / pos * 100 if pos else 0.0
        fpr = fp / neg * 100 if neg else 0.0
        print(f"\n{'─'*45}")
        print(f"  {tool_name.upper()} — Juliet Java 1.3")
        print(f"{'─'*45}")
        print(f"  Vulnerable tasks: {pos}  |  Safe tasks: {neg}")
        print(f"  TP: {tp}  FN: {fn}  TPR: {tpr:.1f}%")
        print(f"  FP: {fp}  TN: {tn}  FPR: {fpr:.1f}%")
        by_cwe: dict[str, dict] = defaultdict(lambda: {'tp': 0, 'fn': 0, 'fp': 0, 'tn': 0})
        for r in results:
            c = r['cwe_id']
            for k in ('tp', 'fn', 'fp', 'tn'):
                if r[k]:
                    by_cwe[c][k] += 1
        print("\n  By CWE (TPR / FPR):")
        for cwe in sorted(by_cwe):
            s = by_cwe[cwe]
            p, n = s['tp'] + s['fn'], s['fp'] + s['tn']
            cwe_tpr = s['tp'] / p * 100 if p else 0.0
            cwe_fpr = s['fp'] / n * 100 if n else 0.0
            print(f"    {cwe}: TPR {cwe_tpr:.0f}%  FPR {cwe_fpr:.0f}%")
        print(f"{'─'*45}\n")


def main():
    output_dir = Path(__file__).resolve().parents[2] / 'results' / 'sast' / 'juliet'

    ap = argparse.ArgumentParser(description='Juliet Java 1.3 SAST runner')
    ap.add_argument('tools', nargs='*', default=['semgrep', 'horusec', 'codeql', 'sonarqube', 'insider', 'snykcode', 'qwiet', 'corgea'], help='Tools to run (default: all)')
    ap.add_argument('--cwe', nargs='+', default=None, help='CWE dirs to include e.g. CWE89 CWE78')
    ap.add_argument('--limit', type=int, default=None, help='Cap on tasks (for debugging)')
    ap.add_argument('--codeql-db', default=None, help='Path to pre-built CodeQL database (skips DB creation)')
    args = ap.parse_args()

    cwe_filter = set(args.cwe) if args.cwe else DEFAULT_CWES

    runner = JulietSASTRunner(output_dir=output_dir, codeql_db_path=args.codeql_db)
    runner.run_multiple_tools(tools=args.tools, cwe_filter=cwe_filter, limit=args.limit)


if __name__ == '__main__':
    main()
