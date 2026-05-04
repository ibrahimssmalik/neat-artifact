"""Run SAST tools on CWE-Bench-Java, scanning both buggy and fix commits."""
import sys
import json
import re
import subprocess
import time
import argparse
from pathlib import Path

from src.parsers import CWEBenchParser
from src.parsers.cwe_bench_parser import CWEBenchCVE
from src.testers import BaseTester, Finding
from src.testers.base_tester import _map_cwe_to_pillar
from src.testers.sast import (
    SemgrepTester, HorusecTester, CodeQLTester, SpotBugsTester,
    SonarQubeTester, InsiderTester, SnykTester, QwietTester, CorgeaTester,
)


def _git_checkout(repo: Path, commit: str) -> bool:
    """Checkout a specific commit. Returns True on success."""
    result = subprocess.run(
        ['git', 'checkout', commit],
        cwd=repo, capture_output=True, text=True,
    )
    return result.returncode == 0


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


class CWEBenchTestRunner:
    """Run SAST tools on CWE-Bench-Java, scanning both buggy and fix commits."""

    def __init__(self, cwe_bench_root: str, output_dir: str, compiled_jars_dir: str = None):
        self.parser = CWEBenchParser(cwe_bench_root)
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.compiled_jars_dir = Path(compiled_jars_dir) if compiled_jars_dir else None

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

    def _find_jar_for_slug(self, slug: str) -> Path | None:
        if not self.compiled_jars_dir:
            return None
        slug_dir = self.compiled_jars_dir / slug
        if not slug_dir.exists():
            return None
        for jar in slug_dir.rglob('*.jar'):
            if not any(s in jar.name for s in ['sources', 'javadoc', 'tests', 'test-']):
                return jar
        return None

    def _compile_patched_jar(self, cve: CWEBenchCVE, fix_commit: str) -> Path | None:
        """Checkout fix commit, compile with Maven, return path to output JAR (or None on failure)."""
        repo = cve.project_source_dir
        if not _git_checkout(repo, fix_commit):
            print(f"\n    WARNING: git checkout {fix_commit[:8]} (fix) failed", end='')
            return None
        try:
            r = subprocess.run(
                ['mvn', 'package', '-DskipTests', '-q', '--batch-mode'],
                cwd=repo, capture_output=True, text=True, timeout=300,
            )
            if r.returncode != 0:
                combined = r.stderr + r.stdout
                err_lines = [l for l in combined.split('\n') if l.strip()]
                err_tail = err_lines[-3:] if err_lines else ['(no output)']
                print(f"\n    WARNING: mvn package failed at fix commit: {'; '.join(err_tail)}", end='')
                return None
            # Find the main JAR (exclude sources/javadoc/tests)
            target_dir = repo / 'target'
            if not target_dir.exists():
                # Multi-module: look deeper
                jars = [j for j in repo.rglob('target/*.jar')
                        if not any(s in j.name for s in ['sources', 'javadoc', 'tests', 'test-'])]
            else:
                jars = [j for j in target_dir.glob('*.jar')
                        if not any(s in j.name for s in ['sources', 'javadoc', 'tests', 'test-'])]
            return jars[0] if jars else None
        except subprocess.TimeoutExpired:
            print(f"\n    WARNING: mvn package timed out at fix commit", end='')
            return None
        except FileNotFoundError:
            print(f"\n    WARNING: mvn not found — cannot compile patched JAR", end='')
            return None

    def _scan_at_commit(self, tool_instance: BaseTester, cve: CWEBenchCVE, commit: str,
                        is_vulnerable: bool, scan_target: Path, scan_type: str) -> tuple[list[Finding], float]:
        """Checkout commit (for source scans), run tool, return (findings, elapsed)."""
        if scan_type == 'repo':
            if not _git_checkout(cve.project_source_dir, commit):
                print(f"\n    WARNING: git checkout {commit[:8]} failed", end='')
                return [], 0.0

        t0 = time.time()
        try:
            result = tool_instance.run_scan(scan_target, scan_type, is_vulnerable=is_vulnerable)
            findings = result[0] if isinstance(result, tuple) else result
            findings = findings or []
        except Exception as e:
            print(f"\n    ERROR: {str(e)[:80]}", end='')
            findings = []
        return findings, time.time() - t0

    @staticmethod
    def _normalize_cwe(cwe: str) -> str:
        """Remove leading zeros from CWE number: CWE-022 -> CWE-22."""
        if not cwe:
            return cwe
        m = re.match(r'CWE-0*(\d+)', cwe.strip().upper())
        return f'CWE-{m.group(1)}' if m else cwe.strip().upper()

    @staticmethod
    def _cwe_to_pillar(cwe: str) -> str | None:
        """Normalize CWE and map to CWE-1000 pillar."""
        normalized = CWEBenchTestRunner._normalize_cwe(cwe)
        return _map_cwe_to_pillar(normalized)

    def _evaluate_sf_sm(self, findings: list[Finding], cve: CWEBenchCVE, tool_instance: BaseTester) -> tuple[bool, bool, bool, bool]:
        """Compute SF_A, SF_C, SM_A, SM_C against CWE-Bench ground truth."""
        fixed_files = set(cve.fixed_files)
        # Map expected CWE to its pillar class (normalize leading zeros first)
        expected_cwe_pillar = self._cwe_to_pillar(cve.cwe_id) or self._normalize_cwe(cve.cwe_id)
        sf_a = sf_c = sm_a = sm_c = False

        for f in findings:
            id_passed = f.cwe_id if tool_instance.tool_name.lower() == 'snykcode' else f.rule_id
            finding_cwe_class = tool_instance.get_cwe_class_from_rule(id_passed)
            if not finding_cwe_class and f.cwe_id:
                if isinstance(f.cwe_id, list):
                    flattened = []
                    for c in f.cwe_id:
                        if not c:
                            continue
                        m = _map_cwe_to_pillar(self._normalize_cwe(c))
                        if isinstance(m, list):
                            flattened.extend(m)
                        elif m:
                            flattened.append(m)
                    finding_cwe_class = flattened or None
                else:
                    finding_cwe_class = _map_cwe_to_pillar(self._normalize_cwe(f.cwe_id))

            # File-level (SF)
            if tool_instance._file_matches_any_expected(f.file_path, fixed_files):
                sf_a = True
                if tool_instance.cwe_tp(finding_cwe_class, expected_cwe_pillar):
                    sf_c = True

            # Method-level (SM)
            for method in cve.vulnerable_methods:
                if method.start_line is None or method.end_line is None:
                    continue
                if tool_instance._files_match(f.file_path, method.file_path):
                    if tool_instance.lines_overlap(
                        f.line_number, f.end_line or f.line_number,
                        method.start_line, method.end_line,
                    ):
                        sm_a = True
                        if tool_instance.cwe_tp(finding_cwe_class, expected_cwe_pillar):
                            sm_c = True

        return sf_a, sf_c, sm_a, sm_c

    @staticmethod
    def _is_failed_result(r: dict) -> bool:
        """True if the result looks like a scan failure rather than a genuine zero-finding run."""
        vul_time = r.get('scan_time_vulnerable', 0)
        pat_time = r.get('scan_time_patched', 0)
        any_det = any(r.get(k) for k in ('SF_A', 'SF_C', 'SM_A', 'SM_C'))
        # Failed = both scan times near zero AND no detections AND has an error key
        return 'error' in r or (vul_time < 0.5 and pat_time < 0.5 and not any_det)

    def _load_cached_results(self, output_file: Path) -> dict[str, dict]:
        """Load previously saved results for this tool, keyed by cve_id. Excludes failures."""
        if not output_file.exists():
            return {}
        try:
            with open(output_file) as f:
                data = json.load(f)
            return {
                r['cve_id']: r
                for r in data.get('results', [])
                if r.get('cve_id') and not self._is_failed_result(r)
            }
        except Exception:
            return {}

    @staticmethod
    def _error_result(cve: CWEBenchCVE, reason: str) -> dict:
        return {
            'cve_id': cve.cve_id,
            'project_slug': cve.project_slug,
            'cwe_id': cve.cwe_id,
            'detected_in_vulnerable': False,
            'detected_in_patched': False,
            'SF_A': False,
            'SF_C': False,
            'SM_A': False,
            'SM_C': False,
            'vulnerable_findings': [],
            'patched_findings': [],
            'findings_count_vulnerable': 0,
            'findings_count_patched': 0,
            'scan_time_vulnerable': 0.0,
            'scan_time_patched': 0.0,
            'error': reason,
        }

    def run_tool(self, tool_instance: BaseTester, cwe_filter: list[str] = None,
                 limit: int = None, no_resume: bool = False) -> list[dict]:
        cves = self.parser.parse_all_cves(cwe_filter=cwe_filter, limit=limit)
        needs_bytecode = tool_instance.requires_compiled_code()

        if needs_bytecode and not self.compiled_jars_dir:
            print(f"ERROR: {tool_instance.tool_name} requires compiled JARs but none provided.")
            return []

        # Resume: load previously completed results
        output_file = self.output_dir / f"{tool_instance.tool_name}_cwe_bench_results.json"
        cached = {} if no_resume else self._load_cached_results(output_file)
        if cached:
            print(f"Resume: {len(cached)} cached results found, skipping those CVEs.")

        print(f"Testing {len(cves)} CVEs")
        if needs_bytecode:
            print("Note: bytecode tool — patched scan will compile fix-commit JAR via mvn")

        results = list(cached.values())

        for idx, cve in enumerate(cves, 1):
            if cve.cve_id in cached:
                print(f"[{idx}/{len(cves)}] {cve.cve_id} — SKIP (cached)")
                continue

            print(f"[{idx}/{len(cves)}] {cve.cve_id} ({cve.cwe_id})", flush=True)

            # --- Guards ---
            if not cve.project_source_dir.exists():
                print("✗ SKIP (repo not found)")
                results.append(self._error_result(cve, "Repo not found"))
                continue

            fix_commit = next((c.strip() for c in cve.fix_commits if c.strip()), None)
            if not fix_commit and not needs_bytecode:
                print("✗ SKIP (no fix commit)")
                results.append(self._error_result(cve, "No fix commit"))
                continue

            # --- Scan target ---
            if needs_bytecode:
                jar = self._find_jar_for_slug(cve.project_slug)
                if not jar:
                    print("✗ SKIP (no JAR)")
                    results.append(self._error_result(cve, "No compiled JAR"))
                    continue
                scan_target, scan_type = jar, 'jar'
            else:
                scan_target, scan_type = cve.project_source_dir, 'repo'

            # --- Vulnerable scan ---
            vul_findings, vul_time = self._scan_at_commit(
                tool_instance, cve, cve.buggy_commit, True, scan_target, scan_type,
            )

            # --- Patched scan ---
            if needs_bytecode:
                if not fix_commit:
                    patch_findings, patch_time = [], 0.0
                else:
                    t0 = time.time()
                    patch_jar = self._compile_patched_jar(cve, fix_commit)
                    if patch_jar:
                        try:
                            result = tool_instance.run_scan(patch_jar, 'jar', is_vulnerable=False)
                            patch_findings = result[0] if isinstance(result, tuple) else (result or [])
                        except Exception as e:
                            print(f"\n    ERROR scanning patched JAR: {str(e)[:80]}", end='')
                            patch_findings = []
                    else:
                        patch_findings = []
                    patch_time = time.time() - t0
                    # Restore repo to buggy commit
                    _git_checkout(cve.project_source_dir, cve.buggy_commit)
            else:
                patch_findings, patch_time = self._scan_at_commit(
                    tool_instance, cve, fix_commit, False, scan_target, scan_type,
                )
                # Restore to buggy commit
                _git_checkout(cve.project_source_dir, cve.buggy_commit)

            # --- Evaluate ---
            sf_a, sf_c, sm_a, sm_c = self._evaluate_sf_sm(vul_findings, cve, tool_instance)

            print(
                f"  {'✓' if sf_a else '✗'} "
                f"vul={len(vul_findings)} patch={len(patch_findings)} "
                f"SF_A={sf_a} SF_C={sf_c} SM_A={sm_a} SM_C={sm_c}"
            )

            results.append({
                'cve_id': cve.cve_id,
                'project_slug': cve.project_slug,
                'cwe_id': cve.cwe_id,
                'detected_in_vulnerable': bool(vul_findings),
                'detected_in_patched': bool(patch_findings),
                'SF_A': sf_a,
                'SF_C': sf_c,
                'SM_A': sm_a,
                'SM_C': sm_c,
                'vulnerable_findings':  [_finding_to_dict(f) for f in vul_findings],
                'patched_findings':     [_finding_to_dict(f) for f in patch_findings],
                'findings_count_vulnerable': len(vul_findings),
                'findings_count_patched':    len(patch_findings),
                'scan_time_vulnerable': round(vul_time, 2),
                'scan_time_patched':    round(patch_time, 2),
            })

            # Incremental save after every CVE
            self._save_results(tool_instance.tool_name, results)

        return results

    def run_multiple_tools(
        self, tools: list[str], cwe_filter: list[str] = None, limit: int = None,
        no_resume: bool = False,
    ):
        for tool_str in tools:
            if tool_str not in self.available_tools:
                print(f"Unknown tool '{tool_str}'. Available: {', '.join(self.available_tools)}")
                continue

            print(f"\n{'#'*55}")
            print(f"## {tool_str.upper()} — CWE-BENCH-JAVA")
            print(f"{'#'*55}\n")

            try:
                tool_instance = self.available_tools[tool_str]()
                results = self.run_tool(tool_instance, cwe_filter=cwe_filter, limit=limit, no_resume=no_resume)
                self._save_results(tool_str, results)
                self._print_summary(tool_str, results)
            except Exception as e:
                print(f"Failed to run {tool_str}: {e}")

    def _save_results(self, tool_name: str, results: list[dict]):
        output_file = self.output_dir / f"{tool_name.lower().replace(' ', '_')}_cwe_bench_results.json"
        total = len(results)

        def _rate(key: str) -> dict:
            n = sum(1 for r in results if r.get(key))
            return {'count': n, 'rate': round(n / total * 100, 2) if total else 0}

        by_cwe: dict[str, dict] = {}
        for r in results:
            cwe = r['cwe_id']
            if cwe not in by_cwe:
                by_cwe[cwe] = {
                    'total': 0,
                    'SF_A': 0, 'SF_C': 0, 'SM_A': 0, 'SM_C': 0,
                    'detected_in_vulnerable': 0, 'detected_in_patched': 0,
                }
            by_cwe[cwe]['total'] += 1
            for k in ('SF_A', 'SF_C', 'SM_A', 'SM_C', 'detected_in_vulnerable', 'detected_in_patched'):
                if r.get(k):
                    by_cwe[cwe][k] += 1

        output = {
            'tool':    tool_name,
            'dataset': 'CWE-Bench-Java',
            'total_cves': total,
            'metrics': {
                'SF_A': _rate('SF_A'),
                'SF_C': _rate('SF_C'),
                'SM_A': _rate('SM_A'),
                'SM_C': _rate('SM_C'),
                'detected_in_vulnerable': _rate('detected_in_vulnerable'),
                'detected_in_patched':    _rate('detected_in_patched'),
            },
            'by_cwe':  by_cwe,
            'results': results,
        }

        with open(output_file, 'w') as f:
            json.dump(output, f, indent=2)
        print(f"\nSaved → {output_file}")

    def _print_summary(self, tool_name: str, results: list[dict]):
        total = len(results)
        sf_a      = sum(1 for r in results if r.get('SF_A'))
        sm_c      = sum(1 for r in results if r.get('SM_C'))
        det_patch = sum(1 for r in results if r.get('detected_in_patched'))

        print(f"\n{'─'*45}")
        print(f"  {tool_name.upper()} SUMMARY")
        print(f"{'─'*45}")
        print(f"  Total CVEs:              {total}")
        print(f"  SF_A (file, any CWE):    {sf_a}  ({sf_a/total*100:.1f}%)")
        print(f"  SM_C (method, correct):  {sm_c}  ({sm_c/total*100:.1f}%)")
        print(f"  Detected in patched:     {det_patch}  ({det_patch/total*100:.1f}%)")

        by_cwe: dict[str, dict] = {}
        for r in results:
            cwe = r['cwe_id']
            by_cwe.setdefault(cwe, {'total': 0, 'SF_A': 0})
            by_cwe[cwe]['total'] += 1
            if r.get('SF_A'):
                by_cwe[cwe]['SF_A'] += 1

        print(f"\n  By CWE (SF_A / total):")
        for cwe in sorted(by_cwe):
            s = by_cwe[cwe]
            print(f"    {cwe}: {s['SF_A']}/{s['total']}")
        print(f"{'─'*45}\n")

def main():
    project_head = Path(__file__).resolve().parents[3]
    tool_root = Path(__file__).resolve().parents[2]

    cwe_bench_root   = project_head / 'cwe-bench-java'
    output_dir       = tool_root / 'results' / 'sast' / 'cwe_bench'
    compiled_jars_dir = tool_root / 'datasets' / 'cwe_bench_compiled'

    if not cwe_bench_root.exists():
        print(f"CWE-Bench not found at: {cwe_bench_root}")
        return

    runner = CWEBenchTestRunner(
        cwe_bench_root=str(cwe_bench_root),
        output_dir=str(output_dir),
        compiled_jars_dir=str(compiled_jars_dir) if compiled_jars_dir.exists() else None,
    )

    ap = argparse.ArgumentParser(description="CWE-Bench SAST runner")
    ap.add_argument('tools', nargs='*', default=[
        'semgrep', 'horusec', 'codeql', 'spotbugs', 'sonarqube',
        'insider', 'snykcode', 'qwiet', 'corgea',
    ])
    ap.add_argument('--no-resume', action='store_true',
                    help='Ignore cached results and re-scan all CVEs')
    ap.add_argument('--limit', type=int, default=None,
                    help='Test only the first N CVEs (for debugging)')
    args = ap.parse_args()

    runner.run_multiple_tools(tools=args.tools, limit=args.limit, no_resume=args.no_resume)


if __name__ == '__main__':
    main()
