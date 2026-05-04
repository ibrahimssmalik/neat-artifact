import json
import subprocess
import tempfile
import time
from pathlib import Path
import pandas as pd

from src.testers import BaseTester
from src.testers import Finding

class HorusecTester(BaseTester):
    def __init__(self):
        super().__init__("Horusec")
        self.horusec_cwe_mapping = self.load_horusec_cwe_mapping()
        
        if self.check_horusec_installed():
            print("✓ Horusec CLI found\n")
        else:
            print("⚠️  Horusec CLI not found - install from https://horusec.io\n")
    
    def requires_compiled_code(self) -> bool:
        return False

    def run_scan(self, target: Path, target_type: str, is_vulnerable: bool) -> tuple[list[Finding], float]:
        if target_type == 'jar':
            print(f"  ⚠️  Horusec requires source code, not JARs")
            return [], 0.0
        return self.scan_repository(target, is_vulnerable)

    def scan_repository(self, repo_path: Path, is_vulnerable: bool) -> tuple[list[Finding], float]:
        start_time = time.time()

        source_dirs = self.find_source_directories(repo_path)

        if not source_dirs:
            print(f"  ⚠️  No source directories found")
            return [], time.time() - start_time

        scan_target = source_dirs[0]
        
        try:
            with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as tmp:
                output_file = Path(tmp.name)

            cmd = [
                "horusec", "start",
                "-p", str(repo_path),      # Project path
                "-D",                      # Disable Docker (faster)
                "-o", "json",              # JSON output format
                "-O", str(output_file)     # Output file path
            ]
            
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=600 # 10 minute timeout
            )
            
            scan_time = time.time() - start_time
            
            # Horusec returns:
            # 0 = success
            # 1 = vulnerabilities found (also success)
            # 2+ = error
            if result.returncode > 1:
                print(f"  ⚠️  Horusec failed with code {result.returncode}")
                if result.stderr:
                    print(f"     Error: {result.stderr[:200]}")
                return [], scan_time
            
            if output_file.exists():
                try:
                    with open(output_file, 'r') as f:
                        output = json.load(f)

                    output_file.unlink()

                    status = output.get('status')
                    if status == 'error':
                        errors = output.get('errors', 'Unknown error')
                        print(f"  ⚠️  Horusec error: {errors}")
                        return [], scan_time

                    findings = self.parse_json_output(output)

                    scope = "[VUL]" if is_vulnerable else "[PAT]"
                    
                    if findings:
                        print(f"  ✓ {scope} Found {len(findings)} potential issues ({scan_time:.1f}s)")
                    else:
                        print(f"  ✓ {scope} No issues found ({scan_time:.1f}s)")
                    
                    return findings, scan_time
                
                except json.JSONDecodeError as e:
                    print(f"  ⚠️  JSON parse error: {e}")
                    return [], scan_time
                except Exception as e:
                    print(f"  ⚠️  Error reading output: {e}")
                    return [], scan_time
            else:
                print(f"  ⚠️  Output file not created")
                return [], scan_time
        
        except subprocess.TimeoutExpired:
            print(f"  ⚠️  Horusec timeout after 10 minutes")
            return [], 600.0
        except FileNotFoundError:
            print(f"  ❌ Horusec not found - is it installed?")
            return [], 0.0
        except Exception as e:
            print(f"  ❌ Horusec error: {e}")
            return [], time.time() - start_time
        finally:
            if 'output_file' in locals() and output_file.exists():
                try:
                    output_file.unlink()
                except:
                    pass
    
    def parse_json_output(self, output: dict) -> list[Finding]:
        findings = []
        
        analysis_vulns = output.get('analysisVulnerabilities', [])
        if not analysis_vulns:
            return []
        
        for analysis_vuln in analysis_vulns:
            vuln = analysis_vuln.get('vulnerabilities', {})
            if not vuln:
                continue
            
            file_path = vuln.get('file', '')

            if file_path and not self.is_source_file(file_path):
                continue

            line_str = vuln.get('line', '0')
            try:
                line_number = int(line_str)
            except (ValueError, TypeError):
                line_number = 0

            rule_id = vuln.get('rule_id', '')
            cwe_id = self.get_cwe_class_from_rule(rule_id)
            severity = vuln.get('severity', 'UNKNOWN').upper()
            message = vuln.get('details', '')
            
            finding = Finding(
                file_path=file_path,
                line_number=line_number,
                end_line=None, # Horusec only provides single line
                rule_id=rule_id,
                cwe_id=cwe_id,
                message=message,
                severity=severity
            )
            findings.append(finding)
        
        return findings
    
    def load_horusec_cwe_mapping(self) -> dict[str, str]:
        git_dataset_path = Path(__file__).resolve().parents[3]
        csv_path = (git_dataset_path / 'datasets' / 'Real_world_vulnerability_dataset' / 'CWE_mapping' / 'Horusec_cwe.csv')
        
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
            
            print(f"✓ Loaded {len(mapping)} Horusec CWE mappings\n")
            return mapping
        
        except Exception as e:
            print(f"⚠️  Error loading Horusec CWE mapping: {e}")
            return {}
    
    def get_cwe_class_from_rule(self, rule_id: str) -> str | None:
        return self.horusec_cwe_mapping.get(rule_id)

    def check_horusec_installed(self) -> bool:
        try:
            result = subprocess.run(
                ['horusec', 'version'],
                capture_output=True,
                timeout=5
            )
            return result.returncode == 0
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return False
