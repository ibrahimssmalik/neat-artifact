"""NOTE: SonarQube requires a running server at localhost:9000"""
import subprocess
import os
import time
import requests
import pandas as pd
from pathlib import Path
import xml.etree.ElementTree as ET

from src.testers import BaseTester
from src.testers import Finding

class SonarQubeTester(BaseTester):
    def __init__(self):
        super().__init__("SonarQube")
        self.sonar_cwe_mapping = self.load_sonar_cwe_mapping()
        
        self.sonar_host = os.environ.get('SONAR_HOST_URL', 'http://localhost:9000')
        self.sonar_token = os.environ.get('SONAR_TOKEN')
        if self.check_sonarqube_availability():
            print(f"✓ SonarQube server is running at {self.sonar_host}")
            if self.sonar_token:
                print("✓ SONAR_TOKEN configured\n")
            else:
                print("⚠️  SONAR_TOKEN not set - export SONAR_TOKEN='your-token'\n")
        else:
            print(f"⚠️  SonarQube server not reachable at {self.sonar_host}")
            print("   Start server or set SONAR_HOST_URL\n")
    
    def requires_compiled_code(self) -> bool:
        return False

    def run_scan(self, target: Path, target_type: str, is_vulnerable: bool) -> tuple[list[Finding], float]:
        if target_type == 'repo':
            return self.scan_repository(target, is_vulnerable)
        else:
            print(f"  ⚠️  SonarQube requires source repositories")
            return [], 0.0

    def find_all_poms(self, repo_path: Path) -> list[Path]:
        pom_files = []

        for pom in repo_path.rglob("pom.xml"):
            path_str = str(pom)
            if any(skip in path_str for skip in ['/target/', '/build/', '/test/', '/.git/']):
                continue
            pom_files.append(pom)
        
        return pom_files

    def detect_java_version(self, pom_path: Path) -> str:
        if not pom_path.exists():
            return "17"

        try:
            tree = ET.parse(pom_path)
            root = tree.getroot()

            for plugin in root.findall(".//plugin"):
                artifactId = plugin.find("artifactId")
                if artifactId is not None and artifactId.text == "maven-compiler-plugin":
                    configuration = plugin.find("configuration")
                    if configuration is not None:
                        source = configuration.find("source")
                        if source is not None:
                            return source.text.strip()
            properties = root.find(".//properties")
            if properties is not None:
                java_version = properties.find("maven.compiler.source")
                if java_version is not None and java_version.text:
                    return java_version.text.strip()
        except Exception:
            pass

        return "17"
    
    def scan_module(self, module_path: Path, project_key: str, env: dict) -> bool:
        try:
            cmd = [
                "sonar-scanner",
                f"-Dsonar.projectKey={project_key}",
                f"-Dsonar.sources=.",
                f"-Dsonar.host.url={self.sonar_host}",
                f"-Dsonar.token={self.sonar_token}",
                "-Dsonar.java.binaries=.",  # Required for Java scanning
                "-Dsonar.scm.disabled=true",
                "-Dsonar.scanner.force-deprecated-java-version=true" # Useful for old code
            ]
            
            result = subprocess.run(
                cmd,
                cwd=module_path,
                capture_output=True,
                text=True,
                env=env,
                timeout=3600 # 10 min per module
            )
            
            if result.returncode == 0 or "ANALYSIS SUCCESSFUL" in result.stdout:
                return True
            else:
                print(f"      STDOUT: {result.stdout[-500:]}") # Last 500 chars
                print(f"      STDERR: {result.stderr[-500:]}")
            
            return False
            
        except subprocess.TimeoutExpired:
            return False
        except Exception:
            return False
    
    def scan_repository(self, repo_path: Path, is_vulnerable: bool) -> tuple[list[Finding], float]:
        start_time = time.time()
        
        if not self.sonar_token:
            print(f"  ⚠️  SONAR_TOKEN not configured")
            return [], 0.0

        pom_files = self.find_all_poms(repo_path)
        
        if not pom_files:
            print(f"  ⚠️  No pom.xml files found")
            return [], time.time() - start_time
        
        print(f"    Found {len(pom_files)} pom.xml file(s)")

        java_version = self.detect_java_version(pom_files[0])
        env = os.environ.copy()
        
        try:
            java_home = subprocess.check_output(
                ["/usr/libexec/java_home", "-v", java_version, "-a", "arm64"],
                text=True,
                stderr=subprocess.DEVNULL
            ).strip()
            env["JAVA_HOME"] = java_home
            env["PATH"] = f"{java_home}/bin:" + env["PATH"]
        except (subprocess.CalledProcessError, FileNotFoundError):
            java_home = env.get("JAVA_HOME", "")
        
        env["SONAR_TOKEN"] = self.sonar_token

        project_key = f"cve-test-{int(time.time() * 1000)}"
        all_findings = []
        
        try:
            # --- Attempt 1: scan from repo root ---
            print(f"    Trying root scan...")
            success = self.scan_module(repo_path, project_key, env)

            if success:
                wait_success = self.wait_for_analysis(project_key, timeout=120)
                if not wait_success:
                    print(f"    Analysis wait timed out, fetching anyway...")
                findings = self.fetch_results_from_api(project_key, repo_path)
                self.delete_project(project_key)

                if findings:
                    scan_time = time.time() - start_time
                    scope = "[VUL]" if is_vulnerable else "[PAT]"
                    print(f"  {scope} Root scan complete, found {len(findings)} issues ({scan_time:.1f}s)")
                    return findings, scan_time
                else:
                    print(f"    Root scan returned no findings, falling back to per-module...")
            else:
                print(f"    Root scan failed, falling back to per-module...")

            # --- Attempt 2: fallback, scan up to 3 submodules ---
            # Skip root pom (index 0) since we just tried it
            submodules = [p for p in pom_files if p.parent != repo_path][:3]
            print(f"    Scanning {len(submodules)} submodule(s)...")

            successful_scans = 0
            for idx, pom_file in enumerate(submodules):
                module_path = pom_file.parent
                module_name = module_path.relative_to(repo_path)
                module_key = f"{project_key}-sub{idx}"

                print(f"    Scanning module: {module_name}")
                success = self.scan_module(module_path, module_key, env)

                if success:
                    successful_scans += 1
                    wait_success = self.wait_for_analysis(module_key, timeout=120)
                    if not wait_success:
                        print(f"    Analysis wait timed out, fetching anyway...")
                    findings = self.fetch_results_from_api(module_key, repo_path)
                    all_findings.extend(findings)
                    if findings:
                        print(f"    ✓ Found {len(findings)} issue(s)")
                    self.delete_project(module_key)
                else:
                    print(f"    ✗ Module scan failed")

            scan_time = time.time() - start_time
            scope = "[VUL]" if is_vulnerable else "[PAT]"
            print(f"  {scope} Scanned {successful_scans}/{len(submodules)} submodules, found {len(all_findings)} total issues ({scan_time:.1f}s)")
            return all_findings, scan_time

        except Exception as e:
            print(f"  ❌ SonarQube error: {e}")
            return [], time.time() - start_time
    
    def wait_for_analysis(self, project_key: str, timeout: int = 120) -> bool:
        deadline = time.time() + timeout
        
        while time.time() < deadline:
            try:
                r = requests.get(
                    f"{self.sonar_host}/api/ce/component",
                    params={'component': project_key},
                    auth=(self.sonar_token, ''),
                    timeout=600
                )
                
                if r.status_code == 200:
                    data = r.json()
                    current = data.get('current')
                    
                    if current:
                        status = current.get('status')
                        if status == 'SUCCESS':
                            return True
                        elif status == 'FAILED':
                            return False
                
            except requests.exceptions.RequestException as e:
                pass
            
            time.sleep(10)

        return False
        
    def fetch_results_from_api(self, project_key: str, repo_path: Path) -> list[Finding]:
        findings = []
        
        try:
            url = f"{self.sonar_host}/api/issues/search"
            params = {
                'componentKeys': project_key,
                'ps': 500,
                'statuses': 'OPEN,CONFIRMED,REOPENED',
                'types': 'VULNERABILITY'
            }
            
            response = requests.get(
                url,
                params=params,
                auth=(self.sonar_token, ''),
                timeout=600
            )
            if response.status_code != 200:
                print(f"  ⚠️  API request failed: {response.status_code}")
                return []
            
            data = response.json()
            issues = data.get('issues', [])
            
            for issue in issues:
                rule_key = issue.get('rule', '')
                message = issue.get('message', '')
                severity = issue.get('severity', 'MAJOR')
                
                component = issue.get('component', '')
                file_path = component.split(':', 1)[1] if ':' in component else ''

                text_range = issue.get('textRange', {})
                start_line = text_range.get('startLine', issue.get('line', 0))
                end_line = text_range.get('endLine', start_line)

                severity_map = {
                    'BLOCKER': 'HIGH',
                    'CRITICAL': 'HIGH',
                    'MAJOR': 'MEDIUM',
                    'MINOR': 'LOW',
                    'INFO': 'LOW'
                }
                severity_level = severity_map.get(severity, 'MEDIUM')
                
                finding = Finding(
                    file_path=file_path,
                    line_number=start_line,
                    end_line=end_line,
                    rule_id=rule_key,
                    cwe_id=self.get_cwe_class_from_rule(rule_key),
                    message=message,
                    severity=severity_level
                )
                findings.append(finding)
        
        except Exception as e:
            print(f"  ⚠️  Error fetching results: {e}")
        
        return findings
    
    def delete_project(self, project_key: str) -> None:
        try:
            url = f"{self.sonar_host}/api/projects/delete"
            data = {'project': project_key}
            
            requests.post(
                url,
                data=data,
                auth=(self.sonar_token, ''),
                timeout=600
            )
        except:
            pass
    
    def load_sonar_cwe_mapping(self) -> dict[str, str]:
        git_dataset_path = Path(__file__).resolve().parents[3]
        csv_path = (git_dataset_path / 'datasets' / 'Real_world_vulnerability_dataset' / 'CWE_mapping' / 'sonar_secu.csv')
        
        if not csv_path.exists():
            print(f"⚠️  Warning: CWE mapping not found at {csv_path}")
            return {}
        
        try:
            df = pd.read_csv(csv_path, encoding='utf-8-sig')
            mapping = {}
            
            for _, row in df.iterrows():
                rule_key = row['key']
                cwe_class = row['cwe-1000']
                
                if pd.notna(rule_key) and pd.notna(cwe_class):
                    cwe_str = str(cwe_class).strip()
                    if cwe_str.isdigit():
                        mapping[rule_key] = f"CWE-{cwe_str}"
                    elif cwe_str.startswith('CWE-'):
                        mapping[rule_key] = cwe_str
            
            print(f"✓ Loaded {len(mapping)} SonarQube CWE mappings\n")
            return mapping
        
        except Exception as e:
            print(f"⚠️  Error loading SonarQube CWE mapping: {e}")
            return {}
    
    def get_cwe_class_from_rule(self, rule_id: str) -> str | None:
        return self.sonar_cwe_mapping.get(rule_id, 'CWE-0000')
    
    def check_sonarqube_availability(self) -> bool:
        try:
            response = requests.get(
                f"{self.sonar_host}/api/system/status",
                timeout=600
            )
            
            if response.status_code == 200:
                status = response.json().get('status')
                return status == 'UP'
            
            return False
        
        except requests.exceptions.RequestException:
            return False
