from abc import ABC, abstractmethod
from pathlib import Path
import subprocess

from src.testers import Finding, CVETestResult, CVEInfo, MethodInfo
from src.testers.cache_mapper import CacheMapper, CompiledArtifacts

# CWE-1000 pillar classes used for correct-CWE matching
_PILLAR_CLASSES = frozenset({
    "CWE-284", "CWE-435", "CWE-664", "CWE-682",
    "CWE-691", "CWE-693", "CWE-697", "CWE-703",
    "CWE-707", "CWE-710",
})

# Lazy-loaded leaf CWE → pillar mapping from CodeQL.xlsx
_CWE_PILLAR_MAP: dict[str, list[str]] | None = None


def _load_cwe_pillar_map() -> dict[str, list[str]]:
    """Lazy-load CWE leaf → CWE-1000 pillar mapping from CodeQL.xlsx."""
    global _CWE_PILLAR_MAP
    if _CWE_PILLAR_MAP is not None:
        return _CWE_PILLAR_MAP

    try:
        import openpyxl
        project_root = Path(__file__).resolve().parents[2]
        mapping_file = (project_root / "datasets" / "Real_world_vulnerability_dataset"
                        / "CWE_mapping" / "CodeQL.xlsx")

        wb = openpyxl.load_workbook(mapping_file, read_only=True, data_only=True)
        ws = wb.active

        mapping: dict[str, list[str]] = {}
        for row in ws.iter_rows(min_row=2, max_col=2, values_only=True):
            cwe_raw, pillar_raw = row
            if not cwe_raw or not pillar_raw:
                continue
            cwe_id = str(cwe_raw).replace("\u2011", "-").replace("\u2010", "-").strip().upper()
            pillar_str = str(pillar_raw).replace("\uff0c", ",")
            pillars = [f"CWE-{int(p.strip())}" for p in pillar_str.split(",") if p.strip()]
            mapping.setdefault(cwe_id, [])
            for p in pillars:
                if p not in mapping[cwe_id]:
                    mapping[cwe_id].append(p)

        wb.close()
        _CWE_PILLAR_MAP = mapping
        return mapping
    except Exception:
        _CWE_PILLAR_MAP = {}
        return {}


def _map_cwe_to_pillar(cwe_id: str) -> str | list[str] | None:
    """Map a leaf CWE to its CWE-1000 pillar class(es). Returns None if unmapped."""
    cwe = cwe_id.strip().upper().replace("\u2011", "-").replace("\u2010", "-")
    if ':' in cwe:
        cwe = cwe.split(':')[0].strip()
    cwe = cwe.replace(' ', '')

    if cwe in _PILLAR_CLASSES:
        return cwe

    pillar_map = _load_cwe_pillar_map()
    if cwe in pillar_map:
        pillars = pillar_map[cwe]
        return pillars if len(pillars) > 1 else pillars[0]

    return None

class BaseTester(ABC):
    def __init__(self, tool_name: str):
        self.tool_name = tool_name

    @abstractmethod
    def run_scan(self, target: Path, target_type: str, is_vulnerable: bool) -> tuple[list[Finding], float]:
        pass

    @abstractmethod
    def get_cwe_class_from_rule(self, rule_id: str) -> str | None:
        pass

    @abstractmethod
    def requires_compiled_code(self) -> bool:
        pass

    def find_source_directories(self, repo_path: Path) -> list[Path]:
        source_dirs = []

        # Priority order: most specific to least specific
        candidates = [
            repo_path / "src" / "main" / "java",  # Maven/Gradle standard
            repo_path / "src" / "java",            # Alternative
            repo_path / "src",                     # Generic src
            repo_path / "source",                  # Alternative naming
            repo_path / "java",                    # Root java dir
        ]
        
        for candidate in candidates:
            if candidate.exists() and candidate.is_dir():
                java_files = list(candidate.rglob("*.java"))
                if java_files:
                    source_dirs.append(candidate)

        if not source_dirs:  # fallback: scan entire repo
            source_dirs.append(repo_path)
        
        return source_dirs
    
    def is_source_file(self, file_path: str | Path) -> bool:
        if isinstance(file_path, Path):
            file_path = str(file_path)

        file_path_lower = file_path.lower()

        skip_patterns = [
            '.class',         # Compiled bytecode
            'target/',        # Maven build dir
            'build/',         # Gradle build dir
            'bin/',           # Binary dir
            '/test-classes/', # Test compiled code
            '/classes/',      # Compiled output
            '.jar',           # JAR files
            '.war',           # WAR files
        ]
        
        if any(pattern in file_path_lower for pattern in skip_patterns):
            return False

        source_extensions = ['.java', '.kt', '.scala', '.groovy']
        return any(file_path.endswith(ext) for ext in source_extensions)
    
    def test_cve(
        self,
        cve_info: CVEInfo,
        cache_mapper: CacheMapper,
        expected_cwe: str | None = None,
        current: int | None = None,
        total: int | None = None
    ) -> CVETestResult:
        if current is not None and total is not None:
            print(f"[{current}/{total}] Testing {cve_info.cve_id} ({cve_info.project_name})")
        else:
            print(f"Testing {cve_info.cve_id} ({cve_info.project_name})")
        
        artifacts = cache_mapper.get_compiled_artifacts(cve_info)

        vuln_artifacts = artifacts['vulnerable']
        patch_artifacts = artifacts['patched']

        if self.requires_compiled_code():
            if not vuln_artifacts.has_jar:
                print(f"  -----No compiled JAR for vulnerable version")
                return self._create_empty_result(cve_info, expected_cwe)
            
            if not patch_artifacts.has_jar:
                print(f"  -----No compiled JAR for patched version")
                return self._create_empty_result(cve_info, expected_cwe)

        else:
            if not vuln_artifacts.has_repo:
                print(f"  -----Repository not found for vulnerable version")
                return self._create_empty_result(cve_info, expected_cwe)
            
            if not patch_artifacts.has_repo:
                print(f"  -----Repository not found for patched version")
                return self._create_empty_result(cve_info, expected_cwe)
            
            if self.tool_name == "SonarQube":
                if not self.has_pom_files(vuln_artifacts.repo_path):
                    print(f"  -----No pom.xml found in vulnerable version")
                    return self._create_empty_result(cve_info, expected_cwe)
                
                if not self.has_pom_files(patch_artifacts.repo_path):
                    print(f"  -----No pom.xml found in patched version")
                    return self._create_empty_result(cve_info, expected_cwe)
        
        # Test VULNERABLE version
        vul_findings, vul_time = self._test_version(
            artifacts=vuln_artifacts, cve_info=cve_info, is_vulnerable=True
        )

        # Test PATCHED version
        patch_findings, patch_time = self._test_version(
            artifacts=patch_artifacts, cve_info=cve_info, is_vulnerable=False
        )

        expected_files = {m.file_path for m in cve_info.vulnerable_methods}

        vul_findings = self._filter_findings_to_target_files(vul_findings, expected_files)
        patch_findings = self._filter_findings_to_target_files(patch_findings, expected_files)

        result = self.evaluate_detection(
            cve_info=cve_info,
            vul_findings=vul_findings,
            patch_findings=patch_findings,
            expected_cwe=expected_cwe,
            vul_time=vul_time,
            patch_time=patch_time
        )
        
        return result
    
    def _test_version(self, artifacts: CompiledArtifacts, cve_info: CVEInfo, is_vulnerable: bool) -> tuple[list[Finding], float]:
        if self.requires_compiled_code():
            return self.run_scan(artifacts.jar_path, target_type='jar', is_vulnerable=is_vulnerable)

        else:
            repo = artifacts.repo_path
            tag = artifacts.git_tag

            result = subprocess.run(
                ['git', 'checkout', tag],
                cwd=repo,
                capture_output=True,
                text=True
            )
            
            if result.returncode != 0:
                print(f"  -----Failed to checkout {tag}, trying git tag directly...", end=' ')

                result = subprocess.run(
                f"git tag | grep -i {tag.split('-')[-1]} | head -n 1",
                    cwd=repo,
                    capture_output=True,
                    text=True,
                    shell=True
                )

                output = result.stdout.strip()

                result = subprocess.run(
                    ['git', 'checkout', output],
                    cwd=repo,
                    capture_output=True,
                    text=True
                )

                if result.returncode != 0:
                    print(f"Failed")
                    return [], 0.0
                
                print(f"✓ Success")
            
            if artifacts.submodule:
                scan_target = repo / artifacts.submodule
            else:
                scan_target = repo
            
            return self.run_scan(scan_target, target_type='repo', is_vulnerable=is_vulnerable)
    
    def _filter_findings_to_target_files(self, findings: list[Finding], target_files: set[str]) -> list[Finding]:
        filtered = []

        for finding in findings:
            # Handle both exact matches and path suffixes
            # (tool might report "src/main/java/Foo.java" vs just "Foo.java")
            for target_file in target_files:
                if (finding.file_path == target_file or 
                    finding.file_path.endswith(target_file) or
                    target_file.endswith(finding.file_path)):
                    filtered.append(finding)
                    break
        
        return filtered
    
    def _create_empty_result(self, cve_info: CVEInfo, expected_cwe: str | None) -> CVETestResult:
        return CVETestResult(
            cve_id=cve_info.cve_id,
            project_name=cve_info.project_name,
            detected_in_vulnerable=False,
            detected_in_patched=False,
            SF_A=False,
            SF_C=False,
            SM_A=False,
            SM_C=False,
            vulnerable_findings=[],
            patched_findings=[],
            expected_cwe=expected_cwe,
            scan_time_vulnerable=0.0,
            scan_time_patched=0.0
        )
    
    def lines_overlap(self, det_start: int, det_end: int, exp_start: int, exp_end: int) -> bool:
        # No overlap if detection starts after expected ends OR ends before expected starts
        return not (det_start > exp_end or det_end < exp_start)

    @staticmethod
    def cwe_tp(tool_cwe_class: str | list[str], expected_cwe_class: str) -> bool:
        if not tool_cwe_class or not expected_cwe_class:
            return False
        
        expected_cwe_class = str(expected_cwe_class).replace(' ', '')
        expected_set = set(expected_cwe_class.split(',')) if ',' in expected_cwe_class else {expected_cwe_class}

        if isinstance(tool_cwe_class, list):
            tool_set = set([c.replace(' ', '') for c in tool_cwe_class])
        else:
            tool_cwe_class = str(tool_cwe_class).replace(' ', '')
            tool_set = set(tool_cwe_class.split(',')) if ',' in tool_cwe_class else {tool_cwe_class}
        
        return len(tool_set & expected_set) > 0
    
    def evaluate_detection(
        self,
        cve_info: CVEInfo,
        vul_findings: list[Finding],
        patch_findings: list[Finding],
        expected_cwe: str | None,
        vul_time: float,
        patch_time: float
    ) -> CVETestResult:
        """SF-A/SF-C: file-level detection (any/correct CWE); SM-A/SM-C: method-level."""
        expected_files = {m.file_path for m in cve_info.vulnerable_methods}
        expected_methods = cve_info.vulnerable_methods
        expected_cwe_class = expected_cwe
        
        sf_a = False # File-level, any CWE
        sf_c = False # File-level, correct CWE
        sm_a = False # Method-level, any CWE
        sm_c = False # Method-level, correct CWE

        for finding in vul_findings:
            id_passed = finding.cwe_id if self.tool_name.lower() == 'snykcode' else finding.rule_id
            finding_cwe_class = self.get_cwe_class_from_rule(id_passed)

            if not finding_cwe_class and finding.cwe_id:  # fallback: map to pillar
                finding_cwe_class = _map_cwe_to_pillar(finding.cwe_id)
        
            # File-level detection (SF)
            if self._file_matches_any_expected(finding.file_path, expected_files):
                sf_a = True
                if self.cwe_tp(finding_cwe_class, expected_cwe_class):
                    sf_c = True

            # Method-level detection (SM)
            for method in expected_methods:
                if self._files_match(finding.file_path, method.file_path):
                    if self.lines_overlap(
                        finding.line_number, finding.end_line or finding.line_number,
                        method.start_line, method.end_line
                    ):
                        sm_a = True
                        if self.cwe_tp(finding_cwe_class, expected_cwe_class):
                            sm_c = True

        return CVETestResult(
            cve_id=cve_info.cve_id,
            project_name=cve_info.project_name,
            detected_in_vulnerable=len(vul_findings) > 0,
            detected_in_patched=len(patch_findings) > 0,
            SF_A=sf_a,
            SF_C=sf_c,
            SM_A=sm_a,
            SM_C=sm_c,
            vulnerable_findings=vul_findings,
            patched_findings=patch_findings,
            expected_cwe=expected_cwe,
            scan_time_vulnerable=vul_time,
            scan_time_patched=patch_time
        )

    def has_pom_files(self, repo_path: Path) -> bool:
        for pom in repo_path.rglob("pom.xml"):
            path_str = str(pom)
            if not any(skip in path_str for skip in ['/target/', '/build/', '/test/', '/.git/']):
                return True
        return False

    def _files_match(self, file1: str, file2: str) -> bool:
        file1 = file1.replace('\\', '/')
        file2 = file2.replace('\\', '/')

        if file1 == file2:
            return True

        # Suffix match (handles different path prefixes / submodule paths)
        if file1.endswith(file2) or file2.endswith(file1):
            return True

        # Last-resort: same filename + at least one matching path segment
        filename1 = file1.split('/')[-1]
        filename2 = file2.split('/')[-1]

        if filename1 == filename2:
            parts1 = file1.split('/')[-3:]
            parts2 = file2.split('/')[-3:]
            return any(p1 == p2 for p1, p2 in zip(parts1, parts2))

        return False


    def _file_matches_any_expected(self, finding_path: str, expected_files: set[str]) -> bool:
        for expected_file in expected_files:
            if self._files_match(finding_path, expected_file):
                return True
        return False
    