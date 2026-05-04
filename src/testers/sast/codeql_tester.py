import json
import subprocess
import tempfile
import time
import pandas as pd
from pathlib import Path

from src.testers import BaseTester
from src.testers import Finding

class CodeQLTester(BaseTester):
    def __init__(self):
        super().__init__("CodeQL")
        self.codeql_cwe_mapping = self.load_codeql_cwe_mapping()
        
        if self.check_codeql_installed():
            print("✓ CodeQL CLI found\n")
        else:
            print("⚠️  CodeQL CLI not found")
            print("   Install: https://github.com/github/codeql-cli-binaries/releases\n")
    
    def requires_compiled_code(self) -> bool:
        return False

    def run_scan(self, target: Path, target_type: str, is_vulnerable: bool) -> tuple[list[Finding], float]:
        if target_type == 'jar':
            print(f"  ⚠️  CodeQL requires source code, not JARs")
            return [], 0.0
        return self.scan_repository(target, is_vulnerable)

    def scan_repository(self, repo_path: Path, is_vulnerable: bool) -> tuple[list[Finding], float]:
        start_time = time.time()
        
        try:
            with tempfile.TemporaryDirectory() as temp_dir:
                db_path = Path(temp_dir) / "codeql-db"
                sarif_output = Path(temp_dir) / "results.sarif"
                
                create_cmd = [
                    "codeql", "database", "create",
                    str(db_path),
                    "--language=java",
                    "--source-root", str(repo_path),
                    "--build-mode=none",
                    "--threads=0"
                ]
                
                create_result = subprocess.run(
                    create_cmd,
                    capture_output=True,
                    text=True,
                    timeout=600 # 10 minute timeout for DB creation
                )
                
                if create_result.returncode != 0:
                    print(f"  ⚠️  CodeQL database creation failed")
                    if create_result.stderr:
                        stderr_lines = create_result.stderr.split('\n')
                        print(f"     Error: {stderr_lines[-3] if len(stderr_lines) > 3 else create_result.stderr[:200]}")
                    return [], time.time() - start_time

                analyze_cmd = [
                    "codeql", "database", "analyze",
                    str(db_path),
                    "codeql/java-queries:codeql-suites/java-security-extended.qls",
                    "--format=sarif-latest",
                    "--output", str(sarif_output),
                    "--threads=0",
                    "--ram=8192" # 8GB RAM limit
                ]
                
                analyze_result = subprocess.run(
                    analyze_cmd,
                    capture_output=True,
                    text=True,
                    timeout=600 # 10 minute timeout for analysis
                )
                
                scan_time = time.time() - start_time
                
                if analyze_result.returncode != 0:
                    print(f"  ⚠️  CodeQL analysis failed")
                    if analyze_result.stderr:
                        stderr_lines = analyze_result.stderr.split('\n')
                        relevant_error = [l for l in stderr_lines if l.strip()]
                        if relevant_error:
                            print(f"     Error: {relevant_error[-1][:200]}")
                    return [], scan_time
                
                if sarif_output.exists():
                    with open(sarif_output, 'r') as f:
                        sarif_data = json.load(f)
                    
                    findings = self.parse_sarif_output(sarif_data, repo_path)

                    scope = "[VUL]" if is_vulnerable else "[PAT]"
                    
                    if findings:
                        print(f"  ✓ {scope} Found {len(findings)} potential issues ({scan_time:.1f}s)")
                    else:
                        print(f"  ✓ {scope} No issues found ({scan_time:.1f}s)")
                    
                    return findings, scan_time
                else:
                    print(f"  ⚠️  SARIF output file not found")
                    return [], scan_time
        
        except subprocess.TimeoutExpired:
            print(f"  ⚠️  CodeQL timeout")
            return [], time.time() - start_time
        except FileNotFoundError:
            print(f"  ❌ CodeQL not found - is it installed?")
            return [], 0.0
        except Exception as e:
            print(f"  ❌ CodeQL error: {e}")
            return [], time.time() - start_time
    
    def scan_prebuilt_db(self, db_path: Path, source_root: Path, is_vulnerable: bool) -> tuple[list[Finding], float]:
        import tempfile
        start_time = time.time()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                sarif_output = Path(tmp) / "results.sarif"
                qbase = Path.home() / '.codeql/packages/codeql/java-queries'
                qvers = sorted(qbase.iterdir())[-1] if qbase.exists() else None
                target_queries = []
                if qvers:
                    for cwe, qfiles in [
                        ('CWE-022', ['TaintedPath.ql']),
                        ('CWE-078', ['ExecTainted.ql']),
                        ('CWE-079', ['XSS.ql']),
                        ('CWE-089', ['SqlTainted.ql', 'SqlConcatenated.ql']),
                        ('CWE-090', ['LdapInjection.ql']),
                        ('CWE-601', ['UrlRedirect.ql']),
                        ('CWE-643', ['XPathInjection.ql']),
                    ]:
                        for qf in qfiles:
                            q = qvers / 'Security' / cwe / qf
                            if q.exists():
                                target_queries.append(str(q))
                queries = target_queries if target_queries else ['codeql/java-queries:codeql-suites/java-security-extended.qls']
                analyze_cmd = [
                    "codeql", "database", "analyze",
                    str(db_path),
                    *queries,
                    "--format=sarif-latest",
                    "--output", str(sarif_output),
                    "--threads=0",
                    "--ram=8192",
                ]
                result = subprocess.run(analyze_cmd, capture_output=True, text=True, timeout=86400)
                scan_time = time.time() - start_time
                if result.returncode != 0:
                    print(f"  ⚠️  CodeQL analysis failed")
                    lines = [l for l in result.stderr.split('\n') if l.strip()]
                    if lines:
                        print(f"     {lines[-1][:200]}")
                    return [], scan_time
                if sarif_output.exists():
                    with open(sarif_output) as f:
                        sarif_data = json.load(f)
                    findings = self.parse_sarif_output(sarif_data, source_root)
                    scope = "[VUL]" if is_vulnerable else "[PAT]"
                    print(f"  ✓ {scope} Found {len(findings)} issues ({scan_time:.1f}s)")
                    return findings, scan_time
                return [], scan_time
        except subprocess.TimeoutExpired:
            print(f"  ⚠️  CodeQL analysis timeout")
            return [], time.time() - start_time
        except Exception as e:
            print(f"  ❌ CodeQL error: {e}")
            return [], time.time() - start_time

    def parse_sarif_output(self, sarif_data: dict, repo_path: Path) -> list[Finding]:
        findings = []

        for run in sarif_data.get('runs', []):
            rule_cwe_map = {}
            for rule in run.get('tool', {}).get('driver', {}).get('rules', []):
                rid = rule.get('id', '')
                tags = rule.get('properties', {}).get('tags', [])
                for tag in tags:
                    if tag.startswith('external/cwe/cwe-'):
                        cwe_num = tag.split('cwe-')[1]
                        cwe_num = str(int(cwe_num))
                        rule_cwe_map[rid] = f"CWE-{cwe_num}"
                        break

            for result in run.get('results', []):
                rule_id = result.get('ruleId', '')

                locations = result.get('locations', [])
                if not locations:
                    continue

                physical_location = locations[0].get('physicalLocation', {})
                artifact = physical_location.get('artifactLocation', {})
                region = physical_location.get('region', {})

                file_uri = artifact.get('uri', '')

                # CodeQL URIs can be:
                # - "file:///absolute/path/to/file.java"
                # - "path/to/file.java" (relative)
                if file_uri.startswith('file://'):
                    file_path = Path(file_uri[7:])
                else:
                    file_path = Path(file_uri)

                if not self.is_source_file(file_path):
                    continue

                try:
                    rel_path = file_path.relative_to(repo_path)
                except ValueError:
                    rel_path = file_path

                start_line = region.get('startLine', 0)
                end_line = region.get('endLine', start_line)

                cwe_weakness = None
                tags = result.get('properties', {}).get('tags', [])
                for tag in tags:
                    if tag.startswith('external/cwe/cwe-'):
                        cwe_num = tag.split('cwe-')[1]
                        cwe_num = str(int(cwe_num))
                        cwe_weakness = f"CWE-{cwe_num}"
                        break

                if not cwe_weakness:
                    cwe_weakness = rule_cwe_map.get(rule_id)

                finding_rule_id = cwe_weakness if cwe_weakness else rule_id

                message_obj = result.get('message', {})
                message = message_obj.get('text', '')

                level = result.get('level', 'warning')
                severity_map = {
                    'error': 'HIGH',
                    'warning': 'MEDIUM',
                    'note': 'LOW'
                }
                severity = severity_map.get(level, 'MEDIUM')

                finding = Finding(
                    file_path=str(rel_path),
                    line_number=start_line,
                    end_line=end_line,
                    rule_id=finding_rule_id,
                    cwe_id=cwe_weakness,
                    message=message,
                    severity=severity
                )
                findings.append(finding)

        return findings
    
    def load_codeql_cwe_mapping(self) -> dict[str, str]:
        git_dataset_path = Path(__file__).resolve().parents[3]
        xlsx_path = (git_dataset_path / 'datasets' / 'Real_world_vulnerability_dataset' / 'CWE_mapping' / 'CodeQL.xlsx')
        
        if not xlsx_path.exists():
            print(f"⚠️  Warning: CWE mapping not found at {xlsx_path}")
            return {}
        
        try:
            df = pd.read_excel(xlsx_path, sheet_name=0)
            mapping = {}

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
                        cwe_str = str(cwe).strip()
                        if not cwe_str.startswith('CWE-'):
                            cwe_str = f"CWE-{cwe_str}"

                        classes = str(cwe_class).split(',')
                        first_class = classes[0].strip()
                        if first_class.isdigit():
                            mapping[cwe_str] = f"CWE-{first_class}"
                        elif first_class.startswith('CWE-'):
                            mapping[cwe_str] = first_class
            
            print(f"✓ Loaded {len(mapping)} CodeQL CWE mappings\n")
            return mapping
        
        except Exception as e:
            print(f"⚠️  Error loading CodeQL CWE mapping: {e}")
            return {}
    
    def get_cwe_class_from_rule(self, rule_id: str) -> str | None:
        if rule_id and not rule_id.startswith('CWE-'):
            rule_id = f"CWE-{rule_id}"
        
        return self.codeql_cwe_mapping.get(rule_id)
    
    def check_codeql_installed(self) -> bool:
        try:
            result = subprocess.run(
                ['codeql', '--version'],
                capture_output=True,
                timeout=5
            )
            return result.returncode == 0
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return False
