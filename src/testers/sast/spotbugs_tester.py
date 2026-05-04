import os
import subprocess
import time
import xml.etree.ElementTree as ET
import pandas as pd
from pathlib import Path
import tempfile

from src.testers import BaseTester
from src.testers import Finding

class SpotBugsTester(BaseTester):
    def __init__(self):
        super().__init__("SpotBugs")
        self.spotbugs_cwe_mapping = self.load_spotbugs_cwe_mapping()

        self.spotbugs_jar = self.find_spotbugs_jar()
        self.findsecbugs_jar = self.find_findsecbugs_jar()

        if not self.spotbugs_jar:
            print("⚠️  SpotBugs JAR not found. Set SPOTBUGS_HOME or install SpotBugs")
        elif not self.findsecbugs_jar:
            print("⚠️  FindSecBugs plugin not found in SpotBugs plugin directory")
        else:
            print(f"✓ SpotBugs found: {Path(self.spotbugs_jar).name}")
            print(f"✓ FindSecBugs found: {Path(self.findsecbugs_jar).name}\n")

    def requires_compiled_code(self) -> bool:
        return True

    def run_scan(self, target: Path, target_type: str, is_vulnerable: bool) -> tuple[list[Finding], float]:
        if target_type == 'jar':
            return self.scan_jar(target, is_vulnerable)
        else:
            print(f"  ⚠️  SpotBugs requires compiled JARs, not source code")
            return [], 0.0

    def scan_jar(self, jar_path: Path, is_vulnerable: bool) -> tuple[list[Finding], float]:
        start_time = time.time()

        if not self.spotbugs_jar or not self.findsecbugs_jar:
            return [], 0.0

        if not jar_path.exists():
            print(f"  ❌ JAR not found: {jar_path}")
            return [], 0.0
        
        try:
            with tempfile.NamedTemporaryFile(mode='w', suffix='.xml', delete=False) as tmp:
                output_file = Path(tmp.name)

            cmd = [
                "java", "-jar", str(self.spotbugs_jar),
                "-textui",                          # Text UI mode
                "-pluginList", str(self.findsecbugs_jar), # Load FindSecBugs
                "-xml:withMessages",                # XML output with messages
                "-output", str(output_file),        # Output file
                "-effort:default",                  # Default analysis effort
                "-low",                             # Report low priority bugs
                str(jar_path)                       # Target JAR
            ]
            
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=600 # 10 minute timeout
            )
            
            scan_time = time.time() - start_time
            
            # SpotBugs returns:
            # 0 = success (even with findings)
            # 1 = some errors but results may be valid
            # 2+ = fatal error
            if result.returncode > 1:
                print(f"  ❌ SpotBugs failed with code {result.returncode}")
                if result.stderr:
                    print(f"     Error: {result.stderr[:300]}")
                return [], scan_time
            
            if output_file.exists():
                findings = self.parse_xml_output(output_file)
                output_file.unlink()
                
                scope = "[VUL]" if is_vulnerable else "[PAT]"

                if findings:
                    print(f"  ✓ {scope} Found {len(findings)} potential issues ({scan_time:.1f}s)")
                else:
                    print(f"  ✓ {scope} No issues found ({scan_time:.1f}s)")
                
                return findings, scan_time
            else:
                print(f"  ⚠️  SpotBugs output file not created")
                return [], scan_time
        
        except subprocess.TimeoutExpired:
            print(f"  ⚠️  SpotBugs timeout after 10 minutes")
            return [], 300.0
        except FileNotFoundError:
            print(f"  ❌ Java not found - is Java installed?")
            return [], 0.0
        except Exception as e:
            print(f"  ❌ SpotBugs error: {e}")
            return [], time.time() - start_time
        finally:
            if 'output_file' in locals() and output_file.exists():
                try:
                    output_file.unlink()
                except:
                    pass
    
    def parse_xml_output(self, xml_file: Path) -> list[Finding]:
        findings = []
        
        try:
            tree = ET.parse(xml_file)
            root = tree.getroot()
            
            for bug in root.findall('.//BugInstance'):
                bug_type = bug.get('type', '')
                priority = bug.get('priority', '2')

                short_msg = bug.find('ShortMessage')
                message = short_msg.text if short_msg is not None else bug_type

                source_line = bug.find('SourceLine')
                if source_line is None:
                    continue

                source_path = source_line.get('sourcepath', '')
                start_line = int(source_line.get('start', 0))
                end_line = int(source_line.get('end', start_line))

                severity_map = {'1': 'HIGH', '2': 'MEDIUM', '3': 'LOW'}
                severity = severity_map.get(priority, 'MEDIUM')

                cwe_id = self.get_cwe_class_from_rule(bug_type)
                
                finding = Finding(
                    file_path=source_path,
                    line_number=start_line,
                    end_line=end_line,
                    rule_id=bug_type,
                    cwe_id=cwe_id,
                    message=message,
                    severity=severity
                )
                findings.append(finding)
        
        except Exception as e:
            print(f"  ⚠️  Error parsing SpotBugs XML: {e}")
        
        return findings
    
    def find_spotbugs_jar(self) -> str | None:
        spotbugs_home = os.environ.get('SPOTBUGS_HOME')
        if spotbugs_home:
            jar_path = Path(spotbugs_home) / 'lib' / 'spotbugs.jar'
            if jar_path.exists():
                return str(jar_path)

        common_paths = [
            Path.home() / 'spotbugs' / 'lib' / 'spotbugs.jar',
            Path('/usr/local/spotbugs/lib/spotbugs.jar'),
            Path('/opt/spotbugs/lib/spotbugs.jar'),
            Path(__file__).parents[4] / 'spotbugs/spotbugs-4.9.8/lib/spotbugs.jar',
        ]
        
        for path in common_paths:
            if path.exists():
                return str(path)
        
        return None
    
    def find_findsecbugs_jar(self) -> str | None:
        spotbugs_home = os.environ.get('SPOTBUGS_HOME')
        if spotbugs_home:
            plugin_path = Path(spotbugs_home) / 'plugin' / 'findsecbugs-plugin.jar'
            if plugin_path.exists():
                return str(plugin_path)

        specific_path = Path(__file__).parents[4] / 'spotbugs/spotbugs-4.9.8/plugin/findsecbugs-plugin-1.14.0.jar'
        if specific_path.exists():
            return str(specific_path)

        if spotbugs_home:
            plugin_dir = Path(spotbugs_home) / 'plugin'
            if plugin_dir.exists():
                for jar in plugin_dir.glob('findsecbugs-plugin-*.jar'):
                    return str(jar)
        
        return None
    
    def load_spotbugs_cwe_mapping(self) -> dict[str, str]:
        csv_path = (Path(__file__).parent.parent.parent.parent /
                   'datasets' / 'Real_world_vulnerability_dataset' / 
                   'CWE_mapping' / 'SBwFSB_cwe.csv')
        
        if not csv_path.exists():
            print(f"⚠️  Warning: CWE mapping not found at {csv_path}")
            return {}
        
        try:
            df = pd.read_csv(csv_path, encoding='utf-8-sig')
            mapping = {}
            
            for _, row in df.iterrows():
                rule = row['rule']
                cwe_class = row['cwe-1000']
                
                if pd.notna(rule) and pd.notna(cwe_class):
                    # Format: "Description (BUG_TYPE)"
                    if '(' in rule and ')' in rule:
                        bug_type = rule.split('(')[-1].split(')')[0].strip()
                    else:
                        bug_type = rule.strip()

                    cwe_str = str(cwe_class).strip()
                    if cwe_str.isdigit():
                        mapping[bug_type] = f"CWE-{cwe_str}"
                    elif cwe_str.startswith('CWE-'):
                        mapping[bug_type] = cwe_str
            
            print(f"✓ Loaded {len(mapping)} SpotBugs/FindSecBugs CWE mappings\n")
            return mapping
        
        except Exception as e:
            print(f"⚠️  Error loading SpotBugs CWE mapping: {e}")
            return {}
    
    def get_cwe_class_from_rule(self, rule_id: str) -> str | None:
        return self.spotbugs_cwe_mapping.get(rule_id)
