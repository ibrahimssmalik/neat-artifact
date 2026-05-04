"""
Parser for CWE-Bench-Java dataset
"""
import csv
import json
import subprocess
from pathlib import Path
from dataclasses import dataclass
from collections import Counter

from src.testers import CVEInfo, CWEMethodInfo


def _git_show(repo: Path, commit: str, file_path: str) -> list[str] | None:
    """Return file contents at a commit as a list of lines, or None on failure."""
    result = subprocess.run(
        ["git", "show", f"{commit}:{file_path}"],
        cwd=repo, capture_output=True, text=True,
    )
    if result.returncode != 0:
        return None
    return result.stdout.splitlines()


def load_source_code(cve: "CWEBenchCVE") -> None:
    """
    Populate source_code on each vulnerable method by reading from the git repo
    at the buggy commit. Modifies methods in-place. Skips methods without line numbers.
    """
    repo = cve.project_source_dir
    if not repo.exists():
        return
    for method in cve.vulnerable_methods:
        if method.start_line is None or method.end_line is None:
            continue
        lines = _git_show(repo, cve.buggy_commit, method.file_path)
        if lines is None:
            continue
        method.source_code = "\n".join(lines[method.start_line - 1 : method.end_line]).strip()


def load_patched_source_code(cve: "CWEBenchCVE") -> list:
    """
    Return a list of (method, patched_source_code) pairs by reading from the git
    repo at the first fix commit. fix_info.csv line numbers are relative to the fix
    commit, so we can use them directly. Skips methods without line numbers or
    unreachable fix commits.
    """
    repo = cve.project_source_dir
    fix_commit = cve.fix_commits[0] if cve.fix_commits else None
    if not repo.exists() or not fix_commit:
        return []
    patched = []
    for method in cve.vulnerable_methods:
        if method.start_line is None or method.end_line is None:
            continue
        lines = _git_show(repo, fix_commit, method.file_path)
        if lines is None:
            continue
        source = "\n".join(lines[method.start_line - 1 : method.end_line]).strip()
        patched.append((method, source))
    return patched

@dataclass
class CWEBenchCVE:
    """CWE-Bench CVE with all metadata"""
    project_slug: str
    cve_id: str
    cwe_id: str
    github_username: str
    github_repo: str
    github_tag: str
    buggy_commit: str
    fix_commits: list[str]
    
    # Paths
    project_source_dir: Path
    
    # Ground truth
    vulnerable_methods: list[CWEMethodInfo]
    fixed_files: list[str]

class CWEBenchParser:
    def __init__(self, cwe_bench_root: str, project_sources_dir: str = None):
        self.root = Path(cwe_bench_root)
        self.data_dir = self.root / "data"
        self.sources_dir = Path(project_sources_dir) if project_sources_dir else self.root / "project-sources"
        self.project_info = self._load_project_info()
        self.fix_info = self._load_fix_info()

    def _load_project_info(self) -> dict:
        projects = {}
        with open(self.data_dir / "project_info.csv") as f:
            reader = csv.DictReader(f)
            for row in reader:
                slug = row['project_slug']
                projects[slug] = {
                    'cve_id': row['cve_id'],
                    'cwe_id': row['cwe_id'],
                    'github_username': row['github_username'],
                    'github_repository_name': row['github_repository_name'],
                    'github_tag': row['github_tag'],
                    'buggy_commit_id': row['buggy_commit_id'],
                    'fix_commit_ids': row['fix_commit_ids'].split(';'),
                }
        return projects
    
    def _load_fix_info(self) -> dict:
        fixes = {}
        with open(self.data_dir / "fix_info.csv") as f:
            reader = csv.DictReader(f)
            for row in reader:
                slug = row['project_slug']
                if slug not in fixes:
                    fixes[slug] = []
                method_info = CWEMethodInfo(
                    file_path=row['file'],
                    class_name=row['class'],
                    method_name=row['method'],
                    start_line=int(row['method_start']) if row['method_start'] else None,
                    end_line=int(row['method_end']) if row['method_end'] else None,
                    signature=row.get('signature', ''),
                    source_code=None # Will be loaded from file if needed
                )
                fixes[slug].append(method_info)
        
        return fixes
    
    def parse_all_cves(self, cwe_filter: list[str] = None, limit: int = None) -> list[CWEBenchCVE]:
        cves = []

        for slug, info in self.project_info.items():
            if cwe_filter and info['cwe_id'] not in cwe_filter:
                continue

            fixed_methods = self.fix_info.get(slug, [])
            fixed_files = list(set(m.file_path for m in fixed_methods))
            
            cve = CWEBenchCVE(
                project_slug=slug,
                cve_id=info['cve_id'],
                cwe_id=info['cwe_id'],
                github_username=info['github_username'],
                github_repo=info['github_repository_name'],
                github_tag=info['github_tag'],
                buggy_commit=info['buggy_commit_id'],
                fix_commits=info['fix_commit_ids'],
                project_source_dir=self.sources_dir / slug,
                vulnerable_methods=fixed_methods,
                fixed_files=fixed_files
            )
            
            cves.append(cve)
            
            if limit and len(cves) >= limit:
                break
        
        return cves
    
    def get_cve_by_id(self, cve_id: str) -> CWEBenchCVE:
        for slug, info in self.project_info.items():
            if info['cve_id'] == cve_id:
                return self.parse_all_cves(limit=1)[0]
        return None
    
    def get_statistics(self) -> dict:
        cwe_counts = Counter(info['cwe_id'] for info in self.project_info.values())
        
        return {
            'total_cves': len(self.project_info),
            'by_cwe': dict(cwe_counts),
            'total_fixes': sum(len(fixes) for fixes in self.fix_info.values()),
        }
