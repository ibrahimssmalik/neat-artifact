import json
import subprocess
import time
import pandas as pd
from pathlib import Path

from src.testers import BaseTester
from src.testers import Finding

class SemgrepTester(BaseTester):
    def __init__(self):
        super().__init__("Semgrep")
        self.semgrep_cwe_mapping = self.load_semgrep_cwe_mapping()
        
        if self.check_semgrep_installed():
            print("✓ Semgrep CLI found\n")
        else:
            print("⚠️  Semgrep CLI not found - install with: pip install semgrep\n")
    
    def requires_compiled_code(self) -> bool:
        return False

    def run_scan(self, target: Path, target_type: str, is_vulnerable: bool) -> tuple[list[Finding], float]:
        if target_type == 'jar':
            print(f"  ⚠️  Semgrep requires source code, not JARs")
            return [], 0.0
        return self.scan_repository(target, is_vulnerable)

    def scan_repository(self, repo_path: Path, is_vulnerable: bool) -> tuple[list[Finding], float]:
        start_time = time.time()

        source_dirs = self.find_source_directories(repo_path)
        
        try:
            scan_target = source_dirs[0] if source_dirs else repo_path

            cmd = [
                "semgrep",
                "--config=p/security-audit",  # Security-focused ruleset
                "--config=p/java",             # Java-specific rules
                "--json",                      # JSON output
                "--no-git-ignore",             # Scan all files
                "--metrics=off",               # Disable telemetry
                str(scan_target)
            ]
            
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=600 # 10 minute timeout
            )
            
            scan_time = time.time() - start_time
            
            # Semgrep returns:
            # 0 = no findings
            # 1 = findings found
            # 2+ = error
            if result.returncode > 1:
                print(f"  ⚠️  Semgrep failed with code {result.returncode}")
                if result.stderr:
                    print(f"     Error: {result.stderr[:200]}")
                return [], scan_time
            
            if result.stdout:
                try:
                    output = json.loads(result.stdout)
                    findings = self.parse_json_output(output, repo_path)

                    scope = "[VUL]" if is_vulnerable else "[PAT]"
                    
                    if findings:
                        print(f"  ✓ {scope} Found {len(findings)} potential issues ({scan_time:.1f}s)")
                    else:
                        print(f"  ✓ {scope} No issues found ({scan_time:.1f}s)")
                    
                    return findings, scan_time
                
                except json.JSONDecodeError as e:
                    print(f"  ⚠️  JSON parse error: {e}")
                    return [], scan_time
            else:
                print(f"  ✓ {scope} No issues found ({scan_time:.1f}s)")
                return [], scan_time
        
        except subprocess.TimeoutExpired:
            print(f"  ⚠️  Semgrep timeout after 10 minutes")
            return [], 600.0
        except FileNotFoundError:
            print(f"  ❌ Semgrep not found - is it installed?")
            return [], 0.0
        except Exception as e:
            print(f"  ❌ Semgrep error: {e}")
            return [], time.time() - start_time
    
    def parse_json_output(self, output: dict, repo_path: Path) -> list[Finding]:
        findings = []
        
        for result in output.get('results', []):
            rule_id = result.get('check_id', '')
            cwe_id = self.get_cwe_class_from_rule(rule_id)

            if not cwe_id:
                metadata = result.get('extra', {}).get('metadata', {})
                cwe_list = metadata.get('cwe', [])

                if cwe_list:
                    cwe_str = cwe_list[0]
                    # Format: "CWE-89: SQL Injection" → "CWE-89"
                    if ':' in cwe_str:
                        cwe_id = cwe_str.split(':')[0].strip()
                    else:
                        cwe_id = cwe_str.strip()

                    if cwe_id and not cwe_id.startswith('CWE-'):
                        if cwe_id.isdigit():
                            cwe_id = f"CWE-{cwe_id}"

            abs_path = Path(result.get('path', ''))
            try:
                rel_path = abs_path.relative_to(repo_path)
            except ValueError:
                rel_path = abs_path

            if not self.is_source_file(str(rel_path)):
                continue

            start_line = result.get('start', {}).get('line', 0)
            end_line = result.get('end', {}).get('line', start_line)

            metadata = result.get('extra', {}).get('metadata', {})
            message = result.get('extra', {}).get('message', '')
            severity = metadata.get('severity', 'WARNING').upper()
            
            finding = Finding(
                file_path=str(rel_path),
                line_number=start_line,
                end_line=end_line,
                rule_id=rule_id,
                cwe_id=cwe_id,
                message=message,
                severity=severity
            )
            findings.append(finding)
        
        return findings
    
    def load_semgrep_cwe_mapping(self) -> dict[str, str]:
        git_dataset_path = Path(__file__).resolve().parents[3]
        csv_path = (git_dataset_path / 'datasets' / 'Real_world_vulnerability_dataset' / 'CWE_mapping' / 'Semgrep_CWE-1000.csv')
        
        if not csv_path.exists():
            print(f"⚠️  Warning: CWE mapping not found at {csv_path}")
            return {}
        
        try:
            df = pd.read_csv(csv_path, encoding='utf-8-sig')
            mapping = {}
            
            for _, row in df.iterrows():
                rule_id = row['rule']
                cwe_class = row['cwe-1000']
                
                if pd.notna(rule_id) and pd.notna(cwe_class):
                    classes = str(cwe_class).split(',')
                    first_class = classes[0].strip()

                    if first_class.isdigit():
                        mapping[rule_id] = f"CWE-{first_class}"
                    elif first_class.startswith('CWE-'):
                        mapping[rule_id] = first_class
            
            print(f"✓ Loaded {len(mapping)} Semgrep CWE mappings\n")
            return mapping
        
        except Exception as e:
            print(f"⚠️  Error loading Semgrep CWE mapping: {e}")
            return {}
    
    def get_cwe_class_from_rule(self, rule_id: str) -> str | None:
        return self.semgrep_cwe_mapping.get(rule_id)

    def check_semgrep_installed(self) -> bool:
        try:
            result = subprocess.run(
                ['semgrep', '--version'],
                capture_output=True,
                timeout=5
            )
            return result.returncode == 0
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return False
