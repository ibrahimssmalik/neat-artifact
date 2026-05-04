"""Compare vulnerable vs patched method source for real-world CVEs using git tags."""
import subprocess
from pathlib import Path

from src.parsers import RealWorldCVEParser
from src.testers.cache_mapper import CacheMapper

def resolve_git_tag(repo_path: Path, csv_tag: str) -> str | None:
    """Resolve a CSV git tag to an actual tag in the repo."""
    result = subprocess.run(
        ['git', 'rev-parse', '--verify', f'refs/tags/{csv_tag}'],
        cwd=repo_path, capture_output=True, text=True, timeout=5,
    )
    if result.returncode == 0:
        return csv_tag

    version_suffix = csv_tag.split('-')[-1]
    result = subprocess.run(
        f"git tag | grep -i '{version_suffix}' | head -n 1",
        cwd=repo_path, capture_output=True, text=True, shell=True, timeout=5,
    )
    resolved = result.stdout.strip()
    return resolved or None

def read_method_from_git(repo_path: Path, git_tag: str, file_path: str, start_line: int, end_line: int) -> str | None:
    """Read a method from a git repo at a specific tag by line range."""
    try:
        result = subprocess.run(
            ['git', 'show', f'{git_tag}:{file_path}'],
            cwd=repo_path, capture_output=True, text=True, timeout=10,
        )
        if result.returncode != 0 or not result.stdout.strip():
            return None

        lines = result.stdout.splitlines()
        # Line numbers are 1-based in the dataset
        extracted = lines[start_line - 1:end_line]
        return '\n'.join(extracted)
    except Exception:
        return None

def main():
    project_head = Path(__file__).resolve().parents[2]

    dataset_path = project_head / "datasets" / "Real_world_vulnerability_dataset"
    repos_dir = project_head / "datasets" / "get_repos" / "repositories"
    cache_dir = project_head / "datasets" / "get_repos" / "compiled_jars_cache"
    ready_csv = project_head / "datasets" / "get_repos" / "ready_to_test.csv"

    parser = RealWorldCVEParser(str(dataset_path))
    cves = parser.parse_all_cves(limit=None, verbose=False)

    if not repos_dir.exists() or not ready_csv.exists():
        print("Error: repositories/ or ready_to_test.csv not found")
        return

    mapper = CacheMapper(cache_dir, repos_dir, ready_csv)

    # Counters
    cves_with_repo = 0
    cves_without_repo = 0
    total_matched = 0
    total_changed = 0
    total_unchanged = 0
    total_vuln_no_git = 0
    total_patch_no_git = 0
    total_no_patch_counterpart = 0
    total_only_in_patched = 0

    # Per-CVE rows for CSV output
    rows = []

    for cve in cves:
        artifacts = mapper.get_compiled_artifacts(cve)
        vuln_art = artifacts.get('vulnerable')
        patch_art = artifacts.get('patched')

        if not vuln_art or not vuln_art.has_repo or not patch_art or not patch_art.has_repo:
            cves_without_repo += 1
            continue

        repo_path = vuln_art.repo_path
        vuln_tag = resolve_git_tag(repo_path, vuln_art.git_tag)
        patch_tag = resolve_git_tag(repo_path, patch_art.git_tag)

        if not vuln_tag or not patch_tag:
            cves_without_repo += 1
            continue

        cves_with_repo += 1

        # Build patched method lookup by (file_path, method_name)
        patched_lookup: dict[tuple, list] = {}
        for pm in cve.patched_methods:
            patched_lookup.setdefault((pm.file_path, pm.method_name), []).append(pm)

        vuln_keys = set()
        cve_changed = 0
        cve_unchanged = 0
        cve_vuln_no_git = 0
        cve_patch_no_git = 0
        cve_no_match = 0

        for vm in cve.vulnerable_methods:
            key = (vm.file_path, vm.method_name)
            vuln_keys.add(key)

            candidates = patched_lookup.get(key)
            if not candidates:
                cve_no_match += 1
                total_no_patch_counterpart += 1
                continue

            pm = candidates[0]

            vuln_code = read_method_from_git(
                repo_path, vuln_tag, vm.file_path, vm.start_line, vm.end_line
            )
            if vuln_code is None:
                cve_vuln_no_git += 1
                total_vuln_no_git += 1
                continue

            patch_code = read_method_from_git(
                repo_path, patch_tag, pm.file_path, pm.start_line, pm.end_line
            )
            if patch_code is None:
                cve_patch_no_git += 1
                total_patch_no_git += 1
                continue

            total_matched += 1
            if vuln_code.strip() == patch_code.strip():
                total_unchanged += 1
                cve_unchanged += 1
            else:
                total_changed += 1
                cve_changed += 1

        # Count patched-only methods
        cve_only_patched = 0
        for key in patched_lookup:
            if key not in vuln_keys:
                cve_only_patched += len(patched_lookup[key])
        total_only_in_patched += cve_only_patched

        rows.append({
            'cve_id': cve.cve_id,
            'project': cve.project_name,
            'vuln_methods': len(cve.vulnerable_methods),
            'patch_methods': len(cve.patched_methods),
            'changed': cve_changed,
            'unchanged': cve_unchanged,
            'vuln_not_in_git': cve_vuln_no_git,
            'patch_not_in_git': cve_patch_no_git,
            'no_patch_counterpart': cve_no_match,
            'only_in_patched': cve_only_patched,
        })

    # Print summary
    print(f"\n  Git-Based Method Diff Analysis")
    print(f"  CVEs with repo: {cves_with_repo}  |  Without: {cves_without_repo}\n")
    print(f"Matched & compared:      {total_matched}")
    if total_matched:
        print(f"  Changed:               {total_changed}  ({total_changed/total_matched*100:.1f}%)")
        print(f"  Unchanged:             {total_unchanged}  ({total_unchanged/total_matched*100:.1f}%)")
    print(f"Vuln file not in git:    {total_vuln_no_git}")
    print(f"Patch file not in git:   {total_patch_no_git}")
    print(f"No patched counterpart:  {total_no_patch_counterpart}")
    print(f"Only in patched (new):   {total_only_in_patched}")

    # CVE-level
    all_unchanged = [r for r in rows if r['changed'] == 0 and r['unchanged'] > 0]
    all_changed = [r for r in rows if r['unchanged'] == 0 and r['changed'] > 0]
    mixed = [r for r in rows if r['changed'] > 0 and r['unchanged'] > 0]

    print(f"\n--- CVE-level ---")
    print(f"All methods changed:     {len(all_changed)}")
    print(f"Mixed:                   {len(mixed)}")
    print(f"All methods unchanged:   {len(all_unchanged)}")

if __name__ == '__main__':
    main()