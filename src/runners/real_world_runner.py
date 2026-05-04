"""Run SAST tools on the Real-World Vulnerability Dataset."""
import sys
import json
from pathlib import Path
from typing import List, Dict, Optional

from src.parsers import RealWorldCVEParser
from src.testers.sast import SemgrepTester, HorusecTester, CodeQLTester, SpotBugsTester, SonarQubeTester, InsiderTester, SnykTester, QwietTester, CorgeaTester
from src.testers import BaseTester
from src.testers import CVETestResult
from src.testers.cache_mapper import CacheMapper
from src.testers import Finding

class RealWorldTestRunner:
    def __init__(self, dataset_path: str, project_head: str):
        self.parser = RealWorldCVEParser(str(dataset_path))
        self.project_head = Path(project_head)
        self.cve_cwe_mapping = self.load_cve_mapping()

        cache_dir = self.project_head / "datasets" / "get_repos" / "compiled_jars_cache"
        repos_dir = self.project_head / "datasets" / "get_repos" / "repositories"
        ready_csv = self.project_head / "datasets" / "get_repos" / "ready_to_test.csv"
        
        self.cache_mapper = CacheMapper(cache_dir, repos_dir, ready_csv)

        self.available_tools = {
            'semgrep': SemgrepTester,
            'horusec': HorusecTester,
            'codeql': CodeQLTester,
            'spotbugs': SpotBugsTester,
            'sonarqube': SonarQubeTester,
            'insider': InsiderTester,
            'snykcode': SnykTester,
            'qwiet': QwietTester,
            'corgea': CorgeaTester
        }
    
    def load_cve_mapping(self) -> dict[str, str]:
        mapping_file = self.project_head / "datasets" / "Real_world_vulnerability_dataset" / "cve_to_class_official.json"
        
        if mapping_file.exists():
            with open(mapping_file) as f:
                mapping = json.load(f)
                multi = sum(1 for v in mapping.values() if ',' in v)
                print(f"Loaded {len(mapping)} CVE mappings ({multi} with multiple classes)\n")
                return mapping
        
        print("Warning: cve_to_class_official.json not found\n")
        return {}
    
    def _load_cached_results(self, tool_name: str) -> dict | None:
        """Load existing results file for a tool if it exists."""
        output_path = self.project_head / "results" / "sast" / "real_world"
        output_file = output_path / f"{tool_name.lower()}_test_results.json"
        if output_file.exists():
            try:
                with open(output_file) as f:
                    return json.load(f)
            except (json.JSONDecodeError, Exception):
                return None
        return None

    @staticmethod
    def _is_failed_result(result_dict: dict) -> bool:
        """
        Detect a result that failed during scanning (tool error / rate limit).
        A failed result has: very short scan times on both versions, zero findings and no detection at any level.
        """
        vul_time = result_dict.get('scan_time_vulnerable', 0)
        pat_time = result_dict.get('scan_time_patched', 0)
        vul_count = result_dict.get('findings_count_vulnerable', 0)
        pat_count = result_dict.get('findings_count_patched', 0)
        any_detection = (result_dict.get('SF_A', False) or result_dict.get('SF_C', False)
                         or result_dict.get('SM_A', False) or result_dict.get('SM_C', False))

        # Failed if both scans were suspiciously fast (<0.5s), no findings, no detection
        return (vul_time < 0.5 and pat_time < 0.5 and vul_count == 0 and pat_count == 0 and not any_detection)

    def run_single_tool(self, tester: BaseTester, limit: Optional[int] = None, resume: bool = False) -> dict:
        """Run tests with a single tool. If resume=True, skip CVEs with good cached results."""
        cves = self.parser.parse_all_cves(limit=limit, verbose=False)

        # Filter to only testable CVEs based on tool requirements
        if tester.requires_compiled_code():
            testable_cves = []
            for cve in cves:
                artifacts = self.cache_mapper.get_compiled_artifacts(cve, verbose=True)
                if artifacts['vulnerable'].has_jar and artifacts['patched'].has_jar:
                    testable_cves.append(cve)

            print(f"\n{tester.tool_name} requires compiled JARs")
            print(f"Testable CVEs: {len(testable_cves)}/{len(cves)}")
        else:
            testable_cves = []
            for cve in cves:
                artifacts = self.cache_mapper.get_compiled_artifacts(cve, verbose=True)
                if artifacts['vulnerable'].has_repo:
                    testable_cves.append(cve)

            print(f"\n{tester.tool_name} works with source code")
            print(f"Testable CVEs: {len(testable_cves)}/{len(cves)}")

        if not testable_cves:
            print(f"⚠️  No testable CVEs for {tester.tool_name}")
            return {
                'tool': tester.tool_name,
                'total_cves': 0,
                'results': [],
                'metrics': {}
            }

        cached_good: dict[str, dict] = {}  # cve_id -> result dict
        if resume:
            cached_data = self._load_cached_results(tester.tool_name)
            if cached_data and cached_data.get('results'):
                for r in cached_data['results']:
                    cve_id = r.get('cve_id')
                    if cve_id and not self._is_failed_result(r):
                        cached_good[cve_id] = r

                total_cached = len(cached_data['results'])
                failed_count = total_cached - len(cached_good)
                print(f"\nResume mode: {len(cached_good)} cached results OK, "
                      f"{failed_count} failed — will re-test those")
            else:
                print("\nResume mode: no existing results found, running from scratch")

        print(f"\nTesting {len(testable_cves)} CVEs with {tester.tool_name}")
        print("="*30)

        results = []

        try:
            for idx, cve in enumerate(testable_cves, 1):
                if cve.cve_id in cached_good:
                    print(f"[{idx}/{len(testable_cves)}] {cve.cve_id} ({cve.project_name}) — Cached *")
                    results.append(self._dict_to_cve_test_result(cached_good[cve.cve_id]))
                    continue

                expected_cwe = self.cve_cwe_mapping.get(cve.cve_id)
                result = tester.test_cve(
                    cve,
                    self.cache_mapper,
                    expected_cwe=expected_cwe,
                    current=idx,
                    total=len(testable_cves)
                )
                results.append(result)

        except KeyboardInterrupt:
            print("\n\nTesting interrupted by user.")

        metrics = self.calculate_metrics(results, tester.tool_name)
        return {
            'tool': tester.tool_name,
            'total_cves': len(testable_cves),
            'results': [self.result_to_dict(r, tester.tool_name) for r in results],
            'metrics': metrics
        }

    @staticmethod
    def _dict_to_cve_test_result(d: dict) -> CVETestResult:
        """Convert a cached result dict back to a CVETestResult for metrics calculation."""
        def _to_finding(f: dict) -> Finding:
            return Finding(
                file_path=f.get('file_path', ''),
                line_number=f.get('line_number', 0),
                end_line=f.get('end_line'),
                rule_id=f.get('rule_id', ''),
                cwe_id=f.get('cwe_id', ''),
                message=f.get('message', ''),
                severity=f.get('severity', '')
            )
        return CVETestResult(
            cve_id=d.get('cve_id', ''),
            project_name=d.get('project_name', ''),
            detected_in_vulnerable=d.get('detected_in_vulnerable', False),
            detected_in_patched=d.get('detected_in_patched', False),
            SF_A=d.get('SF_A', False),
            SF_C=d.get('SF_C', False),
            SM_A=d.get('SM_A', False),
            SM_C=d.get('SM_C', False),
            vulnerable_findings=[_to_finding(f) for f in d.get('vulnerable_findings', [])],
            patched_findings=[_to_finding(f) for f in d.get('patched_findings', [])],
            expected_cwe=d.get('expected_cwe'),
            scan_time_vulnerable=d.get('scan_time_vulnerable', 0.0),
            scan_time_patched=d.get('scan_time_patched', 0.0)
        )
        
    def run_multiple_tools(self, tool_names: List[str], limit: Optional[int] = None, resume: bool = False) -> Dict[str, dict]:
        all_results = {}

        for tool_name in tool_names:
            if tool_name not in self.available_tools:
                print(f"\nWarning: Unknown tool '{tool_name}'. Available: {list(self.available_tools.keys())}")
                continue

            print(f"\n##### TESTING WITH {tool_name.upper()} #####\n")

            tester = self.available_tools[tool_name]()
            results = self.run_single_tool(tester, limit=limit, resume=resume)
            all_results[tool_name] = results

            if limit is None or limit == 165:
                self.save_results(results, tool_name)

            self.tool_summary(tool_name, results)

        return all_results

    def result_to_dict(self, result: CVETestResult, tool_name: str) -> dict:
        return {
            'cve_id': result.cve_id,
            'project_name': result.project_name,
            'expected_cwe': result.expected_cwe,
            'detected_in_vulnerable': result.detected_in_vulnerable,
            'detected_in_patched': result.detected_in_patched,
            'SF_A': result.SF_A,
            'SF_C': result.SF_C,
            'SM_A': result.SM_A,
            'SM_C': result.SM_C,
            
            'vulnerable_findings': [
                {
                    'file_path': f.file_path,
                    'line_number': f.line_number,
                    'end_line': f.end_line,
                    'rule_id': f.rule_id,
                    'cwe_id': f.cwe_id,
                    'message': f.message,
                    'severity': f.severity
                }
                for f in result.vulnerable_findings
            ],
            
            'patched_findings': [
                {
                    'file_path': f.file_path,
                    'line_number': f.line_number,
                    'end_line': f.end_line,
                    'rule_id': f.rule_id,
                    'cwe_id': f.cwe_id,
                    'message': f.message,
                    'severity': f.severity
                }
                for f in result.patched_findings
            ],
            
            'findings_count_vulnerable': len(result.vulnerable_findings),
            'findings_count_patched': len(result.patched_findings),
            'scan_time_vulnerable': result.scan_time_vulnerable,
            'scan_time_patched': result.scan_time_patched
        }

    def calculate_metrics(self, results: List[CVETestResult], tool_name: str) -> dict:
        total = len(results)
        if total == 0:
            return {}

        avg_scan_time = sum(r.scan_time_vulnerable for r in results) / total

        # Build per-scenario metrics with FP, Precision, and F1
        scenario_names = ['SF_A', 'SF_C', 'SM_A', 'SM_C']
        scenarios = {}
        for scenario in scenario_names:
            detected = sum(1 for r in results if getattr(r, scenario))
            fp = sum(1 for r in results if getattr(r, scenario) and r.detected_in_patched)
            recall = (detected / total) * 100
            precision = ((detected - fp) / detected * 100) if detected > 0 else 0
            f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0
            scenarios[scenario] = {
                'detected': detected,
                'total': total,
                'rate': round(recall, 2),
                'false_positives': fp,
                'precision': round(precision, 2),
                'f1': round(f1, 2)
            }

        sm_c_detected = scenarios['SM_C']['detected']
        false_positives = scenarios['SM_C']['false_positives']
        cve_r = (sm_c_detected / total) * 100
        cve_r_patch = (false_positives / max(sm_c_detected, 1)) * 100

        return {
            'tool': tool_name,
            'CVE_R_percent': round(cve_r, 2),
            'CVE_Rpatch_percent': round(cve_r_patch, 2),
            'avg_scan_time_seconds': round(avg_scan_time, 2),
            'scenarios': scenarios,
            'false_positives': false_positives,
            'total_detections': sm_c_detected
        }
    
    def save_results(self, results: dict, tool_name: str):
        output_path = self.project_head / "results" / "sast" / "real_world"
        output_path.mkdir(parents=True, exist_ok=True)

        output_file = output_path / f"{tool_name.lower()}_test_results.json"
        with output_file.open("w") as f:
            json.dump(results, f, indent=2)

        print(f"\n✓ Saved: {output_file}")
    
    def tool_summary(self, tool_name: str, results: dict):
        print("\n")
        print(f"{tool_name.upper()} SUMMARY")
        print(f"\n{'Tool':<15} {'SM-C':<15} {'SF-C':<15} {'SM-A':<15} {'SF-A':<15} {'Avg Time':<10}")
        print("-"*90)
          
        metrics = results['metrics']
        
        if not metrics:
            print(f"{tool_name:<15} {'No testable CVEs':<60}")
            return
        
        scenarios = metrics['scenarios']
        
        sm_c = f"{scenarios['SM_C']['detected']}/{scenarios['SM_C']['total']} ({scenarios['SM_C']['rate']}%)"
        sf_c = f"{scenarios['SF_C']['detected']}/{scenarios['SF_C']['total']} ({scenarios['SF_C']['rate']}%)"
        sm_a = f"{scenarios['SM_A']['detected']}/{scenarios['SM_A']['total']} ({scenarios['SM_A']['rate']}%)"
        sf_a = f"{scenarios['SF_A']['detected']}/{scenarios['SF_A']['total']} ({scenarios['SF_A']['rate']}%)"
        avg_time = f"{metrics['avg_scan_time_seconds']}s"
        
        print(f"{tool_name:<15} {sm_c:<15} {sf_c:<15} {sm_a:<15} {sf_a:<15} {avg_time:<10}")

    def print_summary(self, all_results: Dict[str, dict], verbose: bool = False):
        """Print comparison summary of all tools"""
        print("\n")
        print("-"*90)
        print("SUMMARY - ALL TOOLS")
        print("-"*90)
        print(f"\n{'Tool':<15} {'SM-C':<15} {'SF-C':<15} {'SM-A':<15} {'SF-A':<15} {'Avg Time':<10}")
        print("-"*90)

        for tool_name, results in all_results.items():
            metrics = results['metrics']
            
            if not metrics:
                print(f"{tool_name:<15} {'No testable CVEs':<60}")
                continue
            
            scenarios = metrics['scenarios']
            
            sm_c = f"{scenarios['SM_C']['detected']}/{scenarios['SM_C']['total']} ({scenarios['SM_C']['rate']}%)"
            sf_c = f"{scenarios['SF_C']['detected']}/{scenarios['SF_C']['total']} ({scenarios['SF_C']['rate']}%)"
            sm_a = f"{scenarios['SM_A']['detected']}/{scenarios['SM_A']['total']} ({scenarios['SM_A']['rate']}%)"
            sf_a = f"{scenarios['SF_A']['detected']}/{scenarios['SF_A']['total']} ({scenarios['SF_A']['rate']}%)"
            avg_time = f"{metrics['avg_scan_time_seconds']}s"
            
            print(f"{tool_name:<15} {sm_c:<15} {sf_c:<15} {sm_a:<15} {sf_a:<15} {avg_time:<10}")
        
        print("-"*90)

        if verbose:
            print("\n")
            print("KEY: SM-C = Method-level Correct CWE (primary metric)")
            print("     SF-C = File-level Correct CWE")
            print("     SM-A = Method-level Any CWE")
            print("     SF-A = File-level Any CWE")
            print()

def main():
    project_head_path = Path(__file__).resolve().parents[2]
    dataset_path = project_head_path / "datasets" / "Real_world_vulnerability_dataset"

    runner = RealWorldTestRunner(str(dataset_path), str(project_head_path))
    
    tools = ['semgrep', 'horusec', 'codeql', 'spotbugs', 'sonarqube', 'insider', 'snykcode', 'qwiet', 'corgea']

    args = sys.argv[1:]
    resume = '--resume' in args
    if resume:
        args.remove('--resume')
        print("Resume mode enabled: will reuse cached results for successful CVEs\n")

    if args:
        tools = args
        print(f"Using tools from command-line arguments: {tools}")

    if tools == []:
        print("\nNo tools specified for testing. Exiting...")
        return

    results = runner.run_multiple_tools(tools, limit=None, resume=resume)

    if len(tools) > 1:
        runner.print_summary(results, verbose=True)

if __name__ == "__main__":
    main()
