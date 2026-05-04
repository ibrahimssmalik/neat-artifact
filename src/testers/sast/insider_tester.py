import subprocess
import tempfile
import json
import time
import pandas as pd
from pathlib import Path

from src.testers import BaseTester
from src.testers import Finding

class InsiderTester(BaseTester):
    def __init__(self):
        super().__init__("Insider")
        self.insider_cwe_mapping = self.load_insider_cwe_mapping()
        
        if self.check_insider_installed():
            print("✓ Insider CLI found\n")
        else:
            print("⚠️  Insider CLI not found")
            print("   Install: https://github.com/insidersec/insider\n")
    
    def requires_compiled_code(self) -> bool:
        return False

    def run_scan(self, target: Path, target_type: str, is_vulnerable: bool) -> tuple[list[Finding], float]:
        if target_type == 'jar':
            print(f"  ⚠️  Insider requires source code, not JARs")
            return [], 0.0
        return self.scan_repository(target, is_vulnerable)

    def scan_repository(self, repo_path: Path, is_vulnerable: bool) -> tuple[list[Finding], float]:
        start_time = time.time()

        source_dirs = self.find_source_directories(repo_path)
        
        try:
            # Create temp directory for report output
            with tempfile.TemporaryDirectory() as temp_dir:
                output_dir = Path(temp_dir)

                scan_target = source_dirs[0]

                cmd = [
                    "insider",
                    "-tech", "java",                    # Technology
                    "-target", str(scan_target.absolute()),  # Target directory
                    "-no-html",                         # Skip HTML report
                    "-security", "0"                    # Security level (0-100)
                ]
                
                result = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=3600, # 1 hour timeout
                    cwd=str(output_dir) # Run in temp dir so report.json goes there
                )
                
                scan_time = time.time() - start_time
                
                # Insider returns 0 even with findings
                if result.returncode not in [0, 1]:
                    print(f"  ⚠️  Insider failed with code {result.returncode}")
                    if result.stderr:
                        print(f"     Error: {result.stderr[:300]}")
                    return [], scan_time
                
                report_file = output_dir / "report.json"
                
                if report_file.exists():
                    with open(report_file, 'r') as f:
                        report_data = json.load(f)
                    
                    findings = self.parse_json_output(report_data, repo_path)
                    
                    scope = "[VUL]" if is_vulnerable else "[PAT]"

                    if findings:
                        print(f"  ✓ {scope} Found {len(findings)} potential issues ({scan_time:.1f}s)")
                    else:
                        print(f"  ✓ {scope} No issues found ({scan_time:.1f}s)")
                    
                    return findings, scan_time
                else:
                    print(f"  ⚠️  Insider report.json not found")
                    return [], scan_time
        
        except subprocess.TimeoutExpired:
            print(f"  ⚠️  Insider timeout after 1 hour")
            return [], 3600.0
        except FileNotFoundError:
            print(f"  ❌ Insider not found - is it installed?")
            return [], 0.0
        except Exception as e:
            print(f"  ❌ Insider error: {e}")
            return [], time.time() - start_time
    
    def parse_json_output(self, report_data: dict, repo_path: Path) -> list[Finding]:
        findings = []
        
        try:
            # Try different JSON structures
            vulnerabilities = []
            
            # Pattern 1: "vulnerabilities" key
            if "vulnerabilities" in report_data:
                vulnerabilities = report_data["vulnerabilities"]
            # Pattern 2: "issues" key
            elif "issues" in report_data:
                vulnerabilities = report_data["issues"]
            # Pattern 3: Direct array
            elif isinstance(report_data, list):
                vulnerabilities = report_data
            # Pattern 4: Nested in results
            elif "results" in report_data:
                vulnerabilities = report_data["results"]
            
            for vuln in vulnerabilities:
                # Extract fields
                cwe = vuln.get("cwe", vuln.get("CWE", vuln.get("cweId", "")))
                description = vuln.get("description", vuln.get("title", vuln.get("name", "")))
                line = vuln.get("line", vuln.get("startLine", vuln.get("lineNumber", 0)))
                
                # Extract file path from 'classMessage' or 'class' or 'file'
                file_path = (vuln.get("classMessage", "") or 
                           vuln.get("class", "") or 
                           vuln.get("file", "") or
                           vuln.get("filePath", ""))
                
                if not file_path:
                    continue

                # Format: "target/reports/apidocs/...html (124:85)" or "MockHttpServletRequest.class (59:174)"
                if ' (' in file_path:
                    file_path = file_path.split(' (')[0]

                if not self.is_source_file(file_path):
                    continue

                if cwe:
                    cwe = str(cwe).strip()
                    if not cwe.startswith('CWE-'):
                        if cwe.isdigit():
                            cwe = f"CWE-{cwe}"
                
                # Convert severity from cvss score (if present)
                cvss = vuln.get("cvss", 0)
                if cvss >= 9.0:
                    severity_level = "HIGH"
                elif cvss >= 7.0:
                    severity_level = "HIGH"
                elif cvss >= 4.0:
                    severity_level = "MEDIUM"
                else:
                    severity_level = "LOW"
                
                if file_path:
                    file_path_obj = Path(file_path)
                    try:
                        if file_path_obj.is_absolute():
                            file_path = str(file_path_obj.relative_to(repo_path))
                        else:
                            file_path = str(file_path_obj)
                    except ValueError:
                        file_path = str(file_path_obj)

                rule_id = cwe if cwe else description
                
                finding = Finding(
                    file_path=file_path,
                    line_number=int(line) if line else 0,
                    end_line=int(line) if line else 0,
                    rule_id=rule_id,
                    cwe_id=cwe,
                    message=description,
                    severity=severity_level
                )
                findings.append(finding)
        
        except Exception as e:
            print(f"  ⚠️  Error parsing Insider output: {e}")
        
        return findings
    
    def load_insider_cwe_mapping(self) -> dict[str, str]:
        git_dataset_path = Path(__file__).resolve().parents[3]
        csv_path = (git_dataset_path / 'datasets' / 'Real_world_vulnerability_dataset' / 'CWE_mapping' / 'Insider.csv')
        
        if not csv_path.exists():
            print(f"⚠️  Warning: CWE mapping not found at {csv_path}")
            return {}
        
        try:
            df = pd.read_csv(csv_path, encoding='utf-8-sig')
            mapping = {}
            
            for _, row in df.iterrows():
                cwe_id = row['CWE ID']
                cwe_1000 = row['CWE-1000']
                
                if pd.notna(cwe_id) and pd.notna(cwe_1000):
                    cwe_str = str(cwe_id).strip()
                    if not cwe_str.startswith('CWE-'):
                        cwe_str = f"CWE-{cwe_str}"

                    cwe_1000_str = str(cwe_1000).strip()
                    if ',' in cwe_1000_str:
                        cwe_1000_str = cwe_1000_str.split(',')[0].strip()

                    if cwe_1000_str.isdigit():
                        mapping[cwe_str] = f"CWE-{cwe_1000_str}"
                    elif cwe_1000_str.startswith('CWE-'):
                        mapping[cwe_str] = cwe_1000_str
            
            print(f"✓ Loaded {len(mapping)} Insider CWE mappings\n")
            return mapping
        
        except Exception as e:
            print(f"⚠️  Error loading Insider CWE mapping: {e}")
            return {}
    
    def get_cwe_class_from_rule(self, rule_id: str) -> str | None:
        if rule_id and not rule_id.startswith('CWE-'):
            rule_id = f"CWE-{rule_id}"
        
        return self.insider_cwe_mapping.get(rule_id)
    
    def check_insider_installed(self) -> bool:
        try:
            result = subprocess.run(
                ['insider', '--version'],
                capture_output=True,
                timeout=5
            )
            return result.returncode == 0
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return False
