from pathlib import Path
from dataclasses import dataclass
from typing import Optional
import pandas as pd

from src.testers import CVEInfo

@dataclass
class CompiledArtifacts:
    jar_path: Optional[Path]
    repo_path: Optional[Path]
    git_tag: str
    submodule: Optional[str] = None

    @property
    def has_jar(self) -> bool:
        return self.jar_path is not None and self.jar_path.exists()

    @property
    def has_repo(self) -> bool:
        return self.repo_path is not None and self.repo_path.exists()

class CacheMapper:
    def __init__(self, cache_dir: Path, repos_dir: Path, ready_to_test_csv: Path):
        self.cache_dir = Path(cache_dir)
        self.repos_dir = Path(repos_dir)
        self.tag_mapping = self._load_tag_mapping(ready_to_test_csv)
    
    def _load_tag_mapping(self, csv_path: Path) -> dict:
        if not csv_path.exists():
            print(f"Warning: {csv_path} not found")
            return {}
        
        df = pd.read_csv(csv_path)
        mapping = {}
        
        for _, row in df.iterrows():
            cve_id = row['CVE_ID']
            github_url = row['GitHub_URL']

            if not isinstance(github_url, str) or not github_url or github_url == 'NOT_FOUND':
                continue

            mapping[cve_id] = {
                'project': row['Project'],
                'github_url': github_url,
                'vulnerable_tag': row['Vulnerable_Git_Tag'],
                'patched_tag': row['Patched_Git_Tag']
            }
        
        print(f"Loaded git tag mappings for {len(mapping)} CVEs\n")
        return mapping
    
    def get_compiled_artifacts(self, cve_info: CVEInfo, verbose: bool = False) -> dict[str, CompiledArtifacts]:
        cve_id = cve_info.cve_id

        if cve_id not in self.tag_mapping:
            if verbose:
                print(f"  ⚠️  No tag mapping for {cve_id}")
            return {
                'vulnerable': CompiledArtifacts(None, None, ''),
                'patched': CompiledArtifacts(None, None, '')
            }
        
        mapping = self.tag_mapping[cve_id]
        github_url = mapping['github_url']

        if not isinstance(github_url, str) or not github_url or github_url == 'NOT_FOUND':
            if verbose:
                print(f"  ⚠️  Invalid GitHub URL for {cve_id}: {github_url}")
            return {
                'vulnerable': CompiledArtifacts(None, None, mapping.get('vulnerable_tag', '')),
                'patched': CompiledArtifacts(None, None, mapping.get('patched_tag', ''))
            }
        
        repo_name = github_url.rstrip('/').split('/')[-1]

        vulnerable = self._find_artifacts(
            repo_name=repo_name,
            git_tag=mapping['vulnerable_tag'],
            scope='vulnerable'
        )
        patched = self._find_artifacts(
            repo_name=repo_name,
            git_tag=mapping['patched_tag'],
            scope='patched'
        )
        
        return {
            'vulnerable': vulnerable,
            'patched': patched
        }
    
    def _find_artifacts(self, repo_name: str, git_tag: str, scope: str) -> CompiledArtifacts:
        repo_path = self.repos_dir / repo_name
        
        if not repo_path.exists():
            return CompiledArtifacts(
                jar_path=None,
                repo_path=None,
                git_tag=git_tag
            )
        
        # Cache path: compiled_jars_cache/{scope}/{repo_name}/{git_tag}/
        version_cache = self.cache_dir / scope / repo_name / git_tag
        
        if not version_cache.exists():
            return CompiledArtifacts(
                jar_path=None,
                repo_path=repo_path,
                git_tag=git_tag
            )
        
        jars = list(version_cache.rglob('*.jar'))
        jars = [
            j for j in jars 
            if 'sources' not in j.name 
            and 'javadoc' not in j.name
            and 'target' in j.parts # Must be in a target/ directory
        ]
        
        if not jars:
            return CompiledArtifacts(
                jar_path=None,
                repo_path=repo_path,
                git_tag=git_tag
            )
        
        jar_path = jars[0]

        # Path format: .../vulnerable/repo/tag/submodule/path/target/file.jar
        #              .../vulnerable/repo/tag/target/file.jar (root)
        
        relative = jar_path.relative_to(version_cache)
        parts = list(relative.parts)
        
        # If path is just "target/file.jar" → root compilation
        # If path is "module-a/module-b/target/file.jar" → submodule
        if len(parts) > 2: # More than just "target/file.jar"
            # Extract submodule path (everything before 'target')
            target_idx = parts.index('target')
            submodule = '/'.join(parts[:target_idx])
        else:
            submodule = None
        
        return CompiledArtifacts(
            jar_path=jar_path,
            repo_path=repo_path,
            git_tag=git_tag,
            submodule=submodule
        )
    
    def get_available_cves(self) -> list[str]:
        available = []

        for cve_id in self.tag_mapping.keys():
            mapping = self.tag_mapping[cve_id]
            github_url = mapping['github_url']

            if not isinstance(github_url, str) or not github_url:
                continue

            repo_name = github_url.rstrip('/').split('/')[-1]
            
            vuln_cache = self.cache_dir / 'vulnerable' / repo_name / mapping['vulnerable_tag']
            patch_cache = self.cache_dir / 'patched' / repo_name / mapping['patched_tag']
            
            vuln_jars = list(vuln_cache.rglob('*.jar')) if vuln_cache.exists() else []
            patch_jars = list(patch_cache.rglob('*.jar')) if patch_cache.exists() else []
            
            vuln_jars = [j for j in vuln_jars if 'sources' not in j.name and 'javadoc' not in j.name]
            patch_jars = [j for j in patch_jars if 'sources' not in j.name and 'javadoc' not in j.name]
            
            if vuln_jars and patch_jars:
                available.append(cve_id)
        
        return available
    
    def print_cache_summary(self):
        available = self.get_available_cves()
        total = len(self.tag_mapping)
        
        print("-"*40)
        print("CACHE SUMMARY")
        print("-"*40)
        print(f"Total CVEs in dataset: {total}")
        print(f"CVEs with compiled artifacts: {len(available)} ({len(available)/total*100:.1f}%)")
        print(f"\nReady for SAST testing: {len(available)} CVEs")
        print("-"*40)
