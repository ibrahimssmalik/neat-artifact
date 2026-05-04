import json
import subprocess
import tempfile
import time
from pathlib import Path
import pandas as pd

from src.testers import BaseTester
from src.testers import Finding

class QwietTester(BaseTester):
    def __init__(self):
        super().__init__("Qwiet")
        self.qwiet_cwe_mapping = self.load_qwiet_cwe_mapping()

        if self.check_sl_installed():
            print("✓ Qwiet (sl) CLI found\n")
        else:
            print("⚠️  Qwiet (sl) CLI not found - install from https://docs.shiftleft.io\n")

    def requires_compiled_code(self) -> bool:
        return False

    def run_scan(self, target: Path, target_type: str, is_vulnerable: bool) -> tuple[list[Finding], float]:
        if target_type == 'jar':
            print(f"  ⚠️  Qwiet requires source code, not JARs")
            return [], 0.0
        return self.scan_repository(target, is_vulnerable)

    def scan_repository(self, repo_path: Path, is_vulnerable: bool) -> tuple[list[Finding], float]:
        start_time = time.time()

        app_name = f"sast-test-{repo_path.name}"

        try:
            analyze_cmd = [
                "sl", "analyze",
                "--app", app_name,
                "--javasrc",
                str(repo_path)
            ]

            result = subprocess.run(
                analyze_cmd,
                capture_output=True,
                text=True,
                timeout=3600 # 1 hour timeout
            )

            if result.returncode != 0:
                print(f"  ⚠️  sl analyze failed with code {result.returncode}")
                if result.stderr:
                    print(f"     stderr: {result.stderr[:300]}")
                if result.stdout:
                    print(f"     stdout: {result.stdout[:300]}")
                return [], time.time() - start_time

            if result.stdout:
                print(f"  [analyze] {result.stdout.strip()[:200]}")
            if result.stderr:
                print(f"  [analyze stderr] {result.stderr.strip()[:200]}")

            time.sleep(60)

            tmp_dir = tempfile.mkdtemp()
            sarif_file = Path(tmp_dir) / "output.sarif"

            export_cmd = [
                "sl", "sarif", "export",
                "-a", app_name,
                "--report-file", str(sarif_file)
            ]

            result = None

            for attempt in range(5):
                result = subprocess.run(
                    export_cmd,
                    capture_output=True,
                    text=True,
                    timeout=120
                )
                if result.returncode == 0 and sarif_file.exists() and sarif_file.stat().st_size > 0:
                    break
                error_body = result.stdout + result.stderr
                if 'APP_NOT_FOUND' in error_body or 'SCAN_NOT_FOUND' in error_body:
                    wait = 300 * (attempt + 1)
                    print(f"  ⚠️  Export not ready (attempt {attempt+1}/5), retrying in {wait}s...")
                    time.sleep(wait) # exponential-ish backoff

            scan_time = time.time() - start_time

            if result.returncode != 0:
                print(f"  ⚠️  sl sarif export failed with code {result.returncode}")
                if result.stderr:
                    print(f"     Error: {result.stderr[:300]}")
                return [], scan_time

            if sarif_file.exists() and sarif_file.stat().st_size > 0:
                findings = self.parse_sarif_output(sarif_file)
                sarif_file.unlink()

                scope = "[VUL]" if is_vulnerable else "[PAT]"

                if findings:
                    print(f"  ✓ {scope} Found {len(findings)} potential issues ({scan_time:.1f}s)")
                else:
                    print(f"  ✓ {scope} No issues found ({scan_time:.1f}s)")

                return findings, scan_time
            else:
                if sarif_file.exists():
                    print(f"  ⚠️  SARIF file is empty ({sarif_file.stat().st_size} bytes)")
                    if result.stdout:
                        print(f"     sl stdout (first 200 chars): {result.stdout[:200]}")
                else:
                    print(f"  ⚠️  SARIF output file not created")
                    if result.stdout:
                        print(f"     sl stdout (first 200 chars): {result.stdout[:200]}")
                return [], scan_time

        except subprocess.TimeoutExpired:
            print(f"  ⚠️  Qwiet timeout")
            return [], time.time() - start_time
        except FileNotFoundError:
            print(f"  ❌ sl CLI not found - is it installed?")
            return [], 0.0
        except Exception as e:
            print(f"  ❌ Qwiet error: {e}")
            return [], time.time() - start_time
        finally:
            if 'sarif_file' in locals() and sarif_file.exists():
                try:
                    sarif_file.unlink()
                except:
                    pass
            if 'tmp_dir' in locals():
                try:
                    Path(tmp_dir).rmdir()
                except:
                    pass

    def parse_sarif_output(self, sarif_file: Path) -> list[Finding]:
        findings = []

        try:
            with open(sarif_file, 'r') as f:
                sarif = json.load(f)

            # Qwiet tags use "CWE 611" format (space, no dash)
            rule_cwe_map = {}
            for run in sarif.get('runs', []):
                driver = run.get('tool', {}).get('driver', {})
                for rule in driver.get('rules', []):
                    rule_id = rule.get('id', '')
                    properties = rule.get('properties', {})
                    tags = properties.get('tags', [])
                    for tag in tags:
                        # Handle "CWE 611" (Qwiet format) and "CWE-611" (standard)
                        if tag.startswith('CWE ') or tag.startswith('CWE-'):
                            normalized = tag.replace('CWE ', 'CWE-')
                            if rule_id not in rule_cwe_map:
                                rule_cwe_map[rule_id] = normalized
                            break
                    if rule_id not in rule_cwe_map:
                        for rel in rule.get('relationships', []):
                            target = rel.get('target', {})
                            target_id = target.get('id', '')
                            if target_id.startswith('CWE-'):
                                rule_cwe_map[rule_id] = target_id
                                break

            for run in sarif.get('runs', []):
                for result in run.get('results', []):
                    rule_id = result.get('ruleId', '')
                    message = result.get('message', {}).get('text', '')
                    level = result.get('level', 'warning').upper()

                    # Map SARIF level to severity
                    severity_map = {
                        'ERROR': 'HIGH',
                        'WARNING': 'MEDIUM',
                        'NOTE': 'LOW',
                        'NONE': 'INFO'
                    }
                    severity = severity_map.get(level, 'MEDIUM')

                    # Get location
                    locations = result.get('locations', [])
                    if not locations:
                        continue

                    for loc in locations:
                        phys = loc.get('physicalLocation', {})
                        artifact = phys.get('artifactLocation', {})
                        file_path = artifact.get('uri', '')
                        region = phys.get('region', {})
                        start_line = region.get('startLine', 0)
                        end_line = region.get('endLine', start_line)

                        if not file_path:
                            continue

                        # Filter non-source files
                        if not self.is_source_file(file_path):
                            continue

                        cwe_id = rule_cwe_map.get(rule_id)
                        if not cwe_id:
                            props = result.get('properties', {})
                            for tag in props.get('tags', []):
                                if tag.startswith('CWE-') or tag.startswith('CWE '):
                                    cwe_id = tag.replace('CWE ', 'CWE-')
                                    break

                        cwe_class = self.get_cwe_class_from_rule(cwe_id) if cwe_id else None
                        if not cwe_class:
                            cwe_class = cwe_id  # Fall back to raw CWE

                        finding = Finding(
                            file_path=file_path,
                            line_number=start_line,
                            end_line=end_line,
                            rule_id=rule_id,
                            cwe_id=cwe_class,
                            message=message,
                            severity=severity
                        )
                        findings.append(finding)

        except json.JSONDecodeError as e:
            print(f"  ⚠️  SARIF JSON parse error: {e}")
        except Exception as e:
            print(f"  ⚠️  Error parsing SARIF output: {e}")

        return findings

    def load_qwiet_cwe_mapping(self) -> dict[str, str]:
        git_dataset_path = Path(__file__).resolve().parents[3]
        csv_path = (git_dataset_path / 'datasets' / 'Real_world_vulnerability_dataset' / 'CWE_mapping' / 'CodeQL.xlsx')

        if not csv_path.exists():
            print(f"⚠️  Warning: Qwiet CWE mapping not found at {csv_path}")
            print(f"   Will use CWE IDs directly from SARIF output\n")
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

            print(f"✓ Loaded {len(mapping)} Qwiet CWE mappings (from CodeQL baseline)\n")
        except Exception as e:
            print(f"⚠️  Error loading Qwiet CWE mapping: {e}")
            return {}
        
        return mapping

    def get_cwe_class_from_rule(self, rule_id: str) -> str | None:
        return self.qwiet_cwe_mapping.get(rule_id)

    def check_sl_installed(self) -> bool:
        try:
            result = subprocess.run(
                ['sl', '--version'],
                capture_output=True,
                timeout=5
            )
            return result.returncode == 0
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return False
