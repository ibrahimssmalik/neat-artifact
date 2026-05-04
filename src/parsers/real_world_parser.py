"""
Extract and parse CVE data from the Real-World CVE Dataset.
"""
import json
import csv
import re
from pathlib import Path
from dataclasses import dataclass

from src.testers import MethodInfo, CVEInfo

class RealWorldCVEParser:
    def __init__(self, dataset_path: str):
        self.dataset_path = Path(dataset_path)
        self.vul_info_path = self.dataset_path / "vul_info"
        self.patch_info_path = self.dataset_path / "patch_info"

    def parse_filename(self, filename: str) -> tuple[str, str, str]:
        """Parse CVE filename format: {project}_{CVE-YYYY-NNNNN}_{version}.csv"""
        name = Path(filename).stem
        cve_pattern = r'(CVE-\d{4}-\d+)'
        match = re.search(cve_pattern, name)

        if not match:
            raise ValueError(f"No CVE ID found in filename: {filename}")

        cve_id = match.group(1)
        cve_start = match.start()
        project_name = name[:cve_start].rstrip('_')
        version_start = match.end() + 1
        version = name[version_start:]

        return project_name, cve_id, version

    def parse_path_info(self, path_str: str) -> tuple[str, int, int, str]:
        """Parse path format: "file.java:[start,end]:MethodName" """
        path_str = path_str.strip('"')
        pattern = r'^(.+):\[(\d+),(\d+)\]:(.+)$'
        match = re.match(pattern, path_str)

        if not match:
            # Fallback: try without method name
            pattern2 = r'^(.+):\[(\d+),(\d+)\]$'
            match2 = re.match(pattern2, path_str)
            if match2:
                file_path, start, end = match2.groups()
                return file_path, int(start), int(end), "Unknown"
            else:
                raise ValueError(f"Cannot parse path: {path_str}")

        file_path, start, end, method_name = match.groups()

        return file_path, int(start), int(end), method_name

    def parse_csv_file(self, csv_path: Path, is_vulnerable: bool = True) -> list[MethodInfo]:
        methods = []

        try:
            with open(csv_path, 'r', encoding='utf-8-sig') as f:
                reader = csv.DictReader(f)

                for row in reader:
                    if is_vulnerable:
                        path_col = 'Vul_Path'
                        src_col = 'Vul_Src'
                    else:
                        path_col = 'Fix_Path'
                        src_col = 'Fix_Src'

                    path_info = row.get(path_col)
                    source_code = row.get(src_col, '')

                    if path_info:
                        try:
                            file_path, start_line, end_line, method_name = self.parse_path_info(path_info)

                            method = MethodInfo(
                                file_path=file_path,
                                start_line=start_line,
                                end_line=end_line,
                                method_name=method_name,
                                source_code=source_code
                            )
                            methods.append(method)

                        except ValueError as e:
                            print(f"Warning: Could not parse path in {csv_path}: {e}")
                            continue

        except Exception as e:
            print(f"Error reading {csv_path}: {e}")

        return methods

    def find_patch_file(self, project_name: str, cve_id: str) -> Path | None:
        pattern = f"{project_name}_{cve_id}_*.csv"
        patch_files = list(self.patch_info_path.glob(pattern))

        if patch_files:
            return patch_files[0]
        
        return None

    def parse_cve(self, vul_csv_path: Path) -> CVEInfo:
        project_name, cve_id, vul_version = self.parse_filename(vul_csv_path.name)
        vul_methods = self.parse_csv_file(vul_csv_path, is_vulnerable=True)
        patch_file = self.find_patch_file(project_name, cve_id)

        if patch_file:
            patch_methods = self.parse_csv_file(patch_file, is_vulnerable=False)
            _, _, patch_version = self.parse_filename(patch_file.name)
        else:
            patch_methods = []
            patch_version = None

        return CVEInfo(
            cve_id=cve_id,
            project_name=project_name,
            vulnerable_version=vul_version,
            patched_version=patch_version,
            vulnerable_methods=vul_methods,
            patched_methods=patch_methods
        )

    def parse_all_cves(self, limit: int | None = None, verbose: bool = True) -> list[CVEInfo]:
        cves = []
        csv_files = sorted(self.vul_info_path.glob("*.csv"))

        if limit:
            csv_files = csv_files[:limit]

        for csv_file in csv_files:
            try:
                cve_info = self.parse_cve(csv_file)
                cves.append(cve_info)
                if verbose:
                    print(f"{cve_info.cve_id} ({cve_info.project_name}): "
                        f"{len(cve_info.vulnerable_methods)} vulnerable, "
                        f"{len(cve_info.patched_methods)} patched methods")
            except Exception as e:
                print(f"Error parsing {csv_file.name}: {e}")

        print(f"Parsed {len(csv_files)} CVE files\n")

        return cves

    def get_statistics(self, cves: list[CVEInfo]) -> dict:
        stats = {
            'total_cves': len(cves),
            'projects': len(set(cve.project_name for cve in cves)),
            'with_patches': sum(1 for cve in cves if cve.patched_methods),
            'total_vulnerable_methods': sum(len(cve.vulnerable_methods) for cve in cves),
            'total_patched_methods': sum(len(cve.patched_methods) for cve in cves),
            'projects_list': sorted(set(cve.project_name for cve in cves))
        }
        return stats
