import json
import subprocess
import time
from pathlib import Path
import pandas as pd

from src.testers import BaseTester
from src.testers import Finding


class CorgeaTester(BaseTester):
    def __init__(self):
        super().__init__("Corgea")
        self.corgea_cwe_mapping = self.load_corgea_cwe_mapping()

        if self.check_corgea_installed():
            print("✓ Corgea CLI found\n")
        else:
            print("⚠️  Corgea CLI not found - install with: pip install corgea-cli\n")

    def requires_compiled_code(self) -> bool:
        return False

    def run_scan(self, target: Path, target_type: str, is_vulnerable: bool) -> tuple[list[Finding], float]:
        if target_type == 'jar':
            print(f"  ⚠️  Corgea requires source code, not JARs")
            return [], 0.0
        return self.scan_repository(target, is_vulnerable)

    def scan_repository(self, repo_path: Path, is_vulnerable: bool) -> tuple[list[Finding], float]:
        start_time = time.time()

        # Output file path (outside repo to avoid interference)
        output_file = repo_path / ".corgea_output.json"

        try:
            cmd = [
                "corgea", "scan",
                "--out-format=json",
                f"--out-file={output_file}"
            ]

            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                cwd=str(repo_path),
                timeout=7200
            )

            scan_time = time.time() - start_time

            if result.returncode != 0:
                print(f"  ⚠️  Corgea scan failed with code {result.returncode}")
                if result.stderr:
                    print(f"     Error: {result.stderr[:300]}")
                return [], scan_time

            if output_file.exists():
                try:
                    with open(output_file, 'r') as f:
                        output = json.load(f)

                    output_file.unlink()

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
            print(f"  ⚠️  Corgea timeout after 2 hours")
            return [], time.time() - start_time
        except FileNotFoundError:
            print(f"  ❌ Corgea CLI not found - is it installed?")
            return [], 0.0
        except Exception as e:
            print(f"  ❌ Corgea error: {e}")
            return [], time.time() - start_time
        finally:
            if output_file.exists():
                try:
                    output_file.unlink()
                except:
                    pass

    def parse_json_output(self, output: dict) -> list[Finding]:
        findings = []

        issues = output.get('issues', [])
        if not issues:
            return []

        for issue in issues:
            classification = issue.get('classification', {})
            location = issue.get('location', {})
            file_info = location.get('file', {})

            file_path = file_info.get('path', '')
            if not file_path:
                file_path = file_info.get('name', '')

            if not file_path:
                continue

            if not self.is_source_file(file_path):
                continue

            line_number = location.get('line_number', 0)
            if isinstance(line_number, str):
                try:
                    line_number = int(line_number)
                except ValueError:
                    line_number = 0

            cwe_id_raw = classification.get('id', '')
            message = classification.get('description', '') or classification.get('name', '')

            urgency = issue.get('urgency', 'ME').upper()
            urgency_map = {
                'CR': 'CRITICAL',
                'HI': 'HIGH',
                'ME': 'MEDIUM',
                'LO': 'LOW'
            }
            severity = urgency_map.get(urgency, 'MEDIUM')

            rule_id = cwe_id_raw
            cwe_class = self.get_cwe_class_from_rule(cwe_id_raw)
            if not cwe_class:
                cwe_class = cwe_id_raw  # Fall back to raw CWE

            finding = Finding(
                file_path=file_path,
                line_number=line_number,
                end_line=None, # Corgea only reports single line
                rule_id=rule_id,
                cwe_id=cwe_class,
                message=message,
                severity=severity
            )
            findings.append(finding)

        return findings

    def load_corgea_cwe_mapping(self) -> dict[str, str]:
        git_dataset_path = Path(__file__).resolve().parents[3]
        csv_path = (git_dataset_path / 'datasets' / 'Real_world_vulnerability_dataset' / 'CWE_mapping' / 'CodeQL.xlsx')

        if not csv_path.exists():
            print(f"⚠️  Warning: Corgea CWE mapping not found at {csv_path}")
            print(f"   Will use CWE IDs directly from scan output\n")
            return {}

        mapping = {}

        try:
            df = pd.read_excel(csv_path, sheet_name=0)
            
            # Find CWE columns
            cwe_col = None
            cwe1000_col = None
            
            for col in df.columns:
                col_lower = str(col).lower()
                if 'cwe' in col_lower and '1000' not in col_lower and cwe_col is None:
                    cwe_col = col
                elif 'cwe' in col_lower and '1000' in col_lower and cwe1000_col is None:
                    cwe1000_col = col
            
            if cwe_col and cwe1000_col:
                for _, row in df.iterrows():
                    cwe = row[cwe_col]
                    cwe_class = row[cwe1000_col]

                    if pd.notna(cwe) and pd.notna(cwe_class):
                        # Normalize: replace en-dash (U+2011) with hyphen, ensure CWE- prefix
                        cwe_str = str(cwe).strip().replace('\u2011', '-').replace('\u2010', '-')
                        if not cwe_str.startswith('CWE-'):
                            cwe_str = f"CWE-{cwe_str}"

                        classes = str(cwe_class).split(',')
                        first_class = classes[0].strip().replace('\u2011', '-').replace('\u2010', '-')
                        if first_class.isdigit():
                            mapping[cwe_str] = f"CWE-{first_class}"
                        elif first_class.startswith('CWE-'):
                            mapping[cwe_str] = first_class

            print(f"✓ Loaded {len(mapping)} Corgea CWE mappings (from CodeQL baseline)\n")
        except Exception as e:
            print(f"⚠️  Error loading Qwiet CWE mapping: {e}")
            return {}
        
        return mapping

    def get_cwe_class_from_rule(self, rule_id: str) -> str | None:
        return self.corgea_cwe_mapping.get(rule_id)

    def check_corgea_installed(self) -> bool:
        try:
            result = subprocess.run(
                ['corgea', '--version'],
                capture_output=True,
                timeout=5
            )
            return result.returncode == 0
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return False
