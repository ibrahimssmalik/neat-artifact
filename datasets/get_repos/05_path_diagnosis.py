"""
Dataset diagnostic: checks whether Vulnerable/Patched source paths exist anywhere in respective repository
"""
import re
import pandas as pd
from collections import defaultdict
from pathlib import Path

class RepoSourceChecker:
    def __init__(self, repos_dir: str, cve_df: pd.DataFrame):
        self.repos_dir = Path(repos_dir)
        self.cve_df = cve_df
        self.stats = defaultdict(int)

    def check_sources(self, repo_path: Path, sources: str, label: str):
        if not isinstance(sources, str):
            print(f"No sources provided for {label} version in {repo_path.name}")
            return
            
        paths = set(re.findall(r'([^,\s]+\.java)(?=:)', sources))

        for file_path in paths:
            print(repo_path, file_path)
            matches = list(repo_path.rglob(file_path))
            if matches:
                self.stats[f"{label}_source_found"] += 1
            else:
                self.stats[f"{label}_source_missing"] += 1
            break

        if self.stats[f"{label}_source_found"] > 0:
            self.stats[f"{label}_has_matches"] += 1
        else:
            self.stats[f"{label}_no_matches"] += 1

    def diagnose_cve(self, cve_id: str):
        row = self.cve_df[self.cve_df["CVE_ID"] == cve_id].iloc[0]

        repo_name = row["GitHub_URL"].split("/")[-1]
        repo_path = self.repos_dir / repo_name

        if not repo_path.exists():
            print(f"Repository path does not exist: {repo_path}")
            return

        self.check_sources(
            repo_path,
            row["Vulnerable_Sources"],
            "vulnerable"
        )

        self.check_sources(
            repo_path,
            row["Patched_Sources"],
            "patched"
        )

    def print_summary(self):
        print("\n" + "=" * 80)
        print("DATASET DIAGNOSTIC SUMMARY")
        print("=" * 80)

        for k in sorted(self.stats):
            print(f"{k:30s}: {self.stats[k]}")

        print("=" * 80)

def main():
    """Main function to run the repository source checker."""

    project_root = Path(__file__).resolve()
    while not (project_root / 'pyproject.toml').exists():
        project_root = project_root.parent

    repos_dir = project_root / "datasets/get_repos/repositories"
    cve_csv = project_root / "datasets/get_repos/ready_to_test.csv"

    df = pd.read_csv(cve_csv)

    checker = RepoSourceChecker(repos_dir, df)

    for cve_id in df["CVE_ID"]:
        checker.diagnose_cve(cve_id)

    checker.print_summary()

if __name__ == "__main__":
    main()
