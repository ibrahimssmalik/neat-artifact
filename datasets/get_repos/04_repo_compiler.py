"""
CVE Compilation Script
Compiles vulnerable and patched versions of projects containing CVEs
Uses rglob to find source files and compile correct submodules
"""
import re
import sys
import pandas as pd
import shutil
import subprocess
from pathlib import Path

class CVECompiler:
    def __init__(self, repos_dir: str, cve_df: pd.DataFrame, cache_dir: str):
        """
        Initialize compiler with repositories and CVE data
        """
        self.repos_dir = Path(repos_dir)
        self.cve_df = cve_df
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.individual_scan = []
    
    def process_cve(self, cve_id: str):
        """
        Main entry point: compile vulnerable and patched versions for a CVE
        """
        # 1. Load CVE info from dataframe
        cve_row = self.cve_df[self.cve_df['CVE_ID'] == cve_id]
        
        if cve_row.empty:
            print(f"❌ CVE {cve_id} not found in dataset")
            return
        
        row = cve_row.iloc[0]
        project = row['Project']
        vuln_tag = row['Vulnerable_Git_Tag']
        patch_tag = row['Patched_Git_Tag']
        github_url = row['GitHub_URL']

        if not isinstance(github_url, str):
            print(f"❌ Invalid or missing GitHub URL for {cve_id}")
            return
                
        print(f"Vulnerable tag: {vuln_tag}")
        print(f"Patched tag:    {patch_tag}")
        print(f"Repository:     {github_url}\n")
        
        # 2. Find repository on disk
        repo_name = github_url.split('/')[-1]
        repo_path = self.repos_dir / repo_name
        
        if not repo_path.exists():
            print(f"❌ Repository not cloned: {repo_path}")
            return
        
        print(f"✓ Repository found")
        
        # 3. Compile VULNERABLE version
        if vuln_tag:
            self._compile_version(
                cve_id=cve_id,
                repo_name=repo_name,
                repo_path=repo_path,
                tag=vuln_tag,
                vulnerable=True
            )
        
        # 4. Compile PATCHED version
        if patch_tag:
            self._compile_version(
                cve_id=cve_id,
                repo_name=repo_name,
                repo_path=repo_path,
                tag=patch_tag,
                vulnerable=False
            )
    
    def _compile_version(self, cve_id: str, repo_name: str, repo_path: Path, tag: str, vulnerable: bool):
        """
        Compile a specific version (vulnerable or patched)
        
        Steps:
        1. Check if already compiled (cached)
        2. Try compiling from repository root
        3. If no JARs produced, find submodules using source files
        4. Compile submodules
        """
        label = "VULNERABLE" if vulnerable else "PATCHED"
        print(f"\n→ Compiling {label} version: {tag}")

        # Check if anything is cached
        scope = "vulnerable" if vulnerable else "patched"
        version_cache_dir = self.cache_dir / scope / repo_name / tag
        
        if version_cache_dir.exists():
            all_jars = list(version_cache_dir.rglob("*.jar"))
            all_jars = [j for j in all_jars if 'sources' not in j.name and 'javadoc' not in j.name]
            if all_jars:
                print(f"  ✓ Already compiled (cached)")
                return
        
        # Try compiling from root
        success, message = self._try_compile_root(repo_name, repo_path, tag, vulnerable)
        
        if success and message == 'Compiled':
            return

        # If root compilation produced no JARs, try submodules
        if message == 'No JARs' or message == 'Compilation failed':
            print(f"  → Root built but no JARs - searching for submodules...")
            
            # Find submodules by searching for source files
            submodules = self._find_submodules_using_sources(cve_id, repo_path, tag, vulnerable)
            
            if submodules:
                print(f"  → Found {len(submodules)} submodule(s) to compile")
                
                # Compile all submodules
                compiled_count = 0
                failed_count = 0

                submodules = list(submodules)
                
                for submodule in submodules:
                    success, msg = self._try_compile_submodule(repo_name, repo_path, tag, submodule, submodules.index(submodule)+1, len(submodules), vulnerable)
                    
                    if success:
                        compiled_count += 1
                    else:
                        failed_count += 1
                                
                # Summary
                if compiled_count > 0:
                    print(f"  ✓ Successfully compiled {compiled_count}/{len(submodules)} submodule(s)")
                else:
                    print(f"  ❌ Failed to compile any submodules ({failed_count} failed)")
            else:
                print(f"  ⚠️  Could not identify which submodule to compile")
    
    def _try_compile_root(self, repo_name: str, repo_path: Path, tag: str, vulnerable: bool) -> tuple[bool, str]:
        """
        Try compiling from repository root
        """
        # Check cache first
        cache_path = self._get_cache_path(repo_name, tag, "root", vulnerable)
        
        if self._cache_has_jars(cache_path):
            print(f"  ✓ Using cached JARs")
            return (True, 'Compiled (cached)')
        
        # Checkout git tag
        subprocess.run(['git', 'checkout', tag], cwd=repo_path, capture_output=True)
        
        # Run Maven compilation
        result = subprocess.run(
            ['mvn', 'clean', 'package', '-DskipTests'],
            cwd=repo_path,
            capture_output=True,
            text=True,
            timeout=3600
        )
        
        if result.returncode != 0:
            return (False, 'No JARs')
        
        # Check if JARs were produced
        print(f"  ✓ Build successful")
        
        target_dir = repo_path / 'target'
        jars = self._find_jars(target_dir)
        
        if not jars:
            print(f"  ⚠️  No JARs in target/")
            return (False, 'No JARs')
        
        # Cache the compiled JARs
        print(f"  ✓ Found JAR: {jars[0].name}")
        self._cache_target_dir(target_dir, cache_path)
        
        return (True, 'Compiled')
    
    def _find_submodules_using_sources(self, cve_id: str, repo_path: Path, tag: str, vulnerable: bool) -> set:
        """
        Find which submodules to compile by searching for source files
        
        Strategy:
        1. Get source file paths from CVE data (Vulnerable_Sources or Patched_Sources)
        2. Extract just the .java filenames
        3. Use rglob to search for these files in the checked-out repository
        4. Extract submodule path (everything before 'src/')
        
        Returns:
            Set of submodule paths (e.g., {'module-a/submodule-b', 'module-c'})
        """
        # Get source paths from CVE data
        cve_row = self.cve_df[self.cve_df['CVE_ID'] == cve_id]
        if cve_row.empty:
            return set()
        
        sources_col = 'Vulnerable_Sources' if vulnerable else 'Patched_Sources'
        sources = cve_row.iloc[0][sources_col]
        
        if pd.isna(sources) or not sources:
            print(f"  → No source paths in {sources_col}")
            return set()
        
        # Extract .java filenames (not full paths)
        # Sources format: "path/to/File.java:[208,210]:method, path/to/Other.java:[100,120]:method"
        
        java_files = set(re.findall(r'([^/,\s]+\.java)(?=:)', sources))
        
        if not java_files:
            print(f"  → No .java files found in sources")
            return set()
        
        print(f"  → Searching for files: {list(java_files)[:3]}{'...' if len(java_files) > 3 else ''}")
        
        # Use rglob to find where these files actually exist
        submodules = set()
        files_found = 0

        for java_file in java_files:
            # Search entire repository for this filename
            all_matches = list(repo_path.rglob(java_file))

            if not all_matches:
                print(f"    →  File not found: {java_file}")
                continue

            # Prioritize src/main/java matches
            main_matches = [m for m in all_matches if '/src/main/java/' in str(m)]
            
            # Use main matches if available, otherwise use all matches
            matches_to_use = main_matches if main_matches else all_matches
            
            for match in matches_to_use:
                path_str = str(match)
                
                # Skip unwanted paths
                if any(skip in path_str for skip in ['/target/', '/build/', '/generated']):
                    continue
                
                submodule = self._extract_submodule_from_path(match, repo_path)
                
                if submodule:
                    submodules.add(submodule)
                    files_found += 1
                    print(f"    ✓ Found {java_file} in: {submodule}")
                else:
                    files_found += 1
                    print(f"    ✓ Found {java_file} at root")

        if not submodules and files_found > 0:
            # All files are at root level
            print(f"  → All {files_found} files are at root level (no submodules)")
            return set() # Empty set means compile from root
        
        if not submodules and files_found == 0:
            print(f"  → No source files found in repository (might be on wrong tag)")
        
        return submodules
    
    def _extract_submodule_from_path(self, file_path: Path, repo_root: Path) -> str:
        """
        Extract submodule directory from a file path
        Logic: Everything between repo_root and 'src/' is the submodule
        """
        rel_path = file_path.relative_to(repo_root)
        parts = list(rel_path.parts)
        
        # Find 'src' in the path
        if 'src' in parts:
            src_index = parts.index('src')
            
            if src_index > 0:
                # Everything before 'src' is the submodule
                return '/'.join(parts[:src_index])
        
        return None # File is at root (no submodule)
    
    def _try_compile_submodule(self, repo_name: str, repo_root: Path, tag: str, submodule: str, current: int, total: int, vulnerable: bool) -> tuple[bool, str]:
        """
        Compile a specific submodule
        """
        print(f"  {current}/{total} Compiling submodule: {submodule}", end=' ')
        
        cache_path = self._get_cache_path(repo_name, tag, submodule, vulnerable)
        
        if self._cache_has_jars(cache_path):
            print(f"    ✓ Using cached JARs")
            return (True, 'Cached')
        
        # Check if submodule directory exists
        module_dir = repo_root / submodule
        
        if not module_dir.exists():
            print(f"    ❌ Directory not found: {submodule}")
            return (False, 'Directory not found')
        
        # Checkout git tag
        subprocess.run(['git', 'checkout', tag], cwd=repo_root, capture_output=True)
        
        # Compile the submodule
        result = subprocess.run(
            ['mvn', 'clean', 'package', '-DskipTests'],
            cwd=module_dir,
            capture_output=True,
            text=True,
            timeout=3600
        )
        
        if result.returncode != 0:
            print(f"    ❌ Compilation failed")
            self._print_error(result)
            self.individual_scan.append(f"{repo_name}:{tag}:{submodule}")
            return (False, 'Compilation failed')
        
        # Check for JARs
        print(f"    ✓ Build successful", end=' ')
        
        target_dir = module_dir / 'target'
        jars = self._find_jars(target_dir)
        
        if not jars:
            print(f"    ⚠️  No JARs in target/")
            self.individual_scan.append(f"{repo_name}:{tag}:{submodule}")
            return (False, 'No JARs')
        
        # Cache the JARs
        print(f"    ✓ Found {len(jars)} JAR(s), e.g., {jars[0].name}")
        self._cache_target_dir(target_dir, cache_path)
                
        return (True, 'Compiled')
    
    # Helper methods
    
    def _get_cache_path(self, repo_name: str, tag: str, submodule: str, vulnerable: bool) -> Path:
        """Get cache directory path for this compilation"""
        scope = "vulnerable" if vulnerable else "patched"
        
        if submodule == "root":
            return self.cache_dir / scope / repo_name / tag / "target"
        else:
            return self.cache_dir / scope / repo_name / tag / submodule / "target"
    
    def _cache_has_jars(self, cache_path: Path) -> bool:
        """Check if cache directory has JAR files"""
        if not cache_path.exists():
            return False
        
        jars = self._find_jars(cache_path) # target/ is passed, we check parent
        return len(jars) > 0
    
    def _find_jars(self, target_dir: Path) -> list:
        """Find JAR files in target directory (excluding sources/javadoc)"""
        if not target_dir.exists():
            return []
        
        return [
            j for j in target_dir.glob("*.jar")
            if "sources" not in j.name and "javadoc" not in j.name
        ]
    
    def _cache_target_dir(self, source_target: Path, cache_target: Path):
        """Copy target/ directory to cache"""
        cache_target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(source_target, cache_target, dirs_exist_ok=True)
    
    def _print_error(self, result: subprocess.CompletedProcess):
        """Print compilation error messages"""
        error = (result.stderr + "\n" + result.stdout).strip()
        
        if 'java.lang.UnsupportedClassVersionError' in error:
            print(f"    → Java version mismatch (try Java 8)")
        elif 'package does not exist' in error:
            print(f"    → Missing dependencies")
        else:
            # Print first 500 chars of error
            print(f"    → Error: {error[:500]}")
    
    # Summary/Statistics
    
    def print_summary(self):
        """Print compilation statistics"""
        print("\n" + "-"*80)
        print("COMPILATION SUMMARY")
        print("-"*80)
        
        # Count successful compilations by scanning cache
        vuln_success = self._count_cached_versions("vulnerable")
        patch_success = self._count_cached_versions("patched")
        individual_failures = len(self.individual_scan)
        total_cves = len(self.cve_df)
        
        print(f"\nResults:")
        print(f"  Total CVEs:              {total_cves}")
        print(f"  Vulnerable compiled:     {vuln_success} ({vuln_success/total_cves*100:.1f}%)")
        print(f"  Patched compiled:        {patch_success} ({patch_success/total_cves*100:.1f}%)")
        print(f"  Ready for SAST testing:  {min(vuln_success, patch_success)} CVEs")
        print(f"  Individual scan needed:  {individual_failures} versions")
        
        print("-"*80)
    
    def _count_cached_versions(self, scope: str) -> int:
        """Count how many versions have JARs in cache"""
        cache_dir = self.cache_dir / scope
        
        if not cache_dir.exists():
            return 0
        
        count = 0
        
        # Iterate through: vulnerable/repo_name/tag/...
        for project_dir in cache_dir.iterdir():
            if project_dir.is_dir():
                for version_dir in project_dir.iterdir():
                    if version_dir.is_dir():
                        # Check if this version has any JARs (in target/ or submodule/target/)
                        targets = list(version_dir.rglob("target"))
                        for target_dir in targets:
                            if self._find_jars(target_dir):
                                count += 1
                                break # Only count this version once
        
        return count

def main():
    """Main entry point"""
    
    # Setup paths
    project_root = Path(__file__).resolve()
    while not (project_root / 'pyproject.toml').exists():
        project_root = project_root.parent
    
    repos_dir = project_root / 'datasets/get_repos/repositories'
    cve_csv = project_root / 'datasets/get_repos/ready_to_test.csv'
    cache_dir = project_root / 'datasets/get_repos/compiled_jars_cache'
    
    # Load data
    cve_df = pd.read_csv(cve_csv)
    compiler = CVECompiler(repos_dir, cve_df, cache_dir)
    
    # Parse command line arguments
    if len(sys.argv) > 1:
        arg = sys.argv[1]
        
        if arg.isdigit():
            # Process first N CVEs
            limit = int(arg)
            print(f"\nProcessing first {limit} CVEs...\n")
            cve_ids = cve_df['CVE_ID'].tolist()[:limit]
        else:
            # Process specific CVE
            cve_ids = [arg]
            print(f"\nProcessing {arg}...\n")
    else:
        # Process all CVEs
        cve_ids = cve_df['CVE_ID'].tolist()
        print(f"\nProcessing all {len(cve_ids)} CVEs...\n")
    
    # Process each CVE
    for idx, cve_id in enumerate(cve_ids, 1):
        print(f"{'-'*40}")
        print(f"[{idx}/{len(cve_ids)}] {cve_id}")
        print(f"{'-'*40}")
        compiler.process_cve(cve_id)
    
    # Print summary
    compiler.print_summary()

if __name__ == '__main__':
    main()
