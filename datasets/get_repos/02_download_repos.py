"""
2. Downloads repositories based on 01_fetch_repos.csv
   - Reads GitHub URLs from previous step
   - Clones all repositories
   - Creates CSV ready for tag extraction (step 03)
"""
import os
import pandas as pd
import json
import subprocess
from pathlib import Path

class SimpleCVEProcessor:
    def __init__(self):
        pass

    def process_benchmark(self, fetch_repos_csv: str, cwe_json: str, output_dir: str) -> pd.DataFrame:
        """Main processing function."""
        
        print("-"*30)
        print("SIMPLE CVE BENCHMARK PROCESSOR")
        print("-"*30)
        
        # Create output directory
        output_path = Path(output_dir)
        output_path.mkdir(exist_ok=True)
        
        repos_path = output_path / 'repositories'
        repos_path.mkdir(exist_ok=True)
        
        # Load data
        print("\n1. Loading data from step 01...")
        df = pd.read_csv(fetch_repos_csv)
        
        with open(cwe_json, 'r') as f:
            cwe_map = json.load(f)
        
        print(f"   ✓ Loaded {len(df)} CVEs")
        
        # Process each CVE
        print("\n2. Processing GitHub URLs...")
        
        results = []
        unique_repos = {} # repo_url -> project_name
        
        for idx, row in df.iterrows():
            cve_id = row['CVE_ID']

            # Handle both possible column names for project
            project = row.get('Project', row.get('Projects_name', 'Unknown'))
            
            print(f"\n   [{idx+1}/{len(df)}] {cve_id} ({project})")
            
            # Get GitHub URL - handle column name from step 01
            # Step 01 creates 'github_urls' column (plural)
            github_url = row.get('github_urls', None)
            
            # Handle multiple URLs separated by semicolons (take first one)
            if pd.notna(github_url) and isinstance(github_url, str):
                if ';' in github_url:
                    github_url = github_url.split(';')[0].strip()
            else:
                github_url = None
            
            # Get CWE ID - prefer from step 01, fallback to JSON
            cwe_id = row.get('CWE_ID', cwe_map.get(cve_id, 'Unknown'))
            
            # Get GitHub stars if available
            github_stars = row.get('GitHub_Stars', 0)
            
            # Store results
            # Note: Git tags will be added by step 03
            results.append({
                'CVE_ID': cve_id,
                'Project': project,
                'GitHub_URL': github_url or 'NOT_FOUND',
                'Vulnerable_Git_Tag': 'NEEDS_STEP_03', # Will be filled by step 03
                'Patched_Git_Tag': 'NEEDS_STEP_03', # Will be filled by step 03
                'CWE': cwe_id,
                'GitHub_Stars': github_stars
            })
            
            if github_url and github_url not in unique_repos:
                unique_repos[github_url] = project
            
            if github_url:
                print(f"      ✓ {github_url}")
            else:
                print(f"      ⚠ No GitHub URL found")
        
        # Save results
        print("\n3. Saving results...")
        results_df = pd.DataFrame(results)
        results_file = output_path / '02_download_repos.csv'
        results_df.to_csv(results_file, index=False)

        print(f"   Saved to {results_file}")
        
        # Clone repositories
        print(f"\n4. Cloning {len(unique_repos)} unique repositories...")
        
        cloned_count = 0
        failed_count = 0
        
        for repo_url, project in unique_repos.items():
            repo_name = repo_url.rstrip('/').split('/')[-1]
            repo_dir = repos_path / repo_name
            
            if repo_dir.exists():
                print(f"   ⊙ {repo_name} (already exists)")
                cloned_count += 1
            else:
                print(f"   → Cloning {repo_name}...", end=' ')
                try:
                    result = subprocess.run(
                        ['git', 'clone', repo_url, str(repo_dir)],
                        capture_output=True,
                        timeout=3600, # 60 minute timeout
                        text=True
                    )
                    if result.returncode == 0:
                        print(f"✓")
                        cloned_count += 1
                    else:
                        print(f"✗ (exit code {result.returncode})")
                        failed_count += 1
                except subprocess.TimeoutExpired:
                    print(f"✗ (timeout)")
                    failed_count += 1
                except Exception as e:
                    print(f"✗ ({str(e)[:50]})")
                    failed_count += 1
        
        # Summary
        print("\n" + "-"*30)
        print("SUMMARY")
        print("-"*30)
        total = len(results_df)
        with_urls = (results_df['GitHub_URL'] != 'NOT_FOUND').sum()
        
        print(f"\nProcessed: {total} CVEs")
        print(f"GitHub URLs found: {with_urls}/{total} ({with_urls/total*100:.1f}%)")
        print(f"Repositories cloned: {cloned_count}/{len(unique_repos)}")
        if failed_count > 0:
            print(f"Clone failures: {failed_count}")
        
        print(f"\nOutput files:")
        print(f"   - CVE details: {results_file}")
        print(f"   - Repositories: {repos_path}/")
        
        print(f"\nNext step: Run 03_extract_tags.py to extract git tags from paper's filenames")
        
        return results_df

def main():    
    # Configuration
    project_head = 'tool_analysis_copy'

    # Backtrack until reaching project root
    git_dataset_path = Path(__file__).resolve()
    while git_dataset_path.name != project_head:
        git_dataset_path = git_dataset_path.parent

    # Input: Output from step 01
    fetch_repos_csv = git_dataset_path / 'datasets' / 'get_repos' / '01_fetch_repos.csv'
    
    # CWE mapping
    cwe_map = git_dataset_path / 'datasets' / 'Real_world_vulnerability_dataset' / 'cve_to_class_official.json'
    
    # Output directory
    output_dir = git_dataset_path / 'datasets' / 'get_repos'
    
    # Verify input file exists
    if not fetch_repos_csv.exists():
        print(f"ERROR: Input file not found: {fetch_repos_csv}")
        print(f"Please run 01_fetch_repos.py first!")
        return
    
    processor = SimpleCVEProcessor()
    processor.process_benchmark(str(fetch_repos_csv), str(cwe_map), str(output_dir))
    
    print("\nComplete! ✓")

if __name__ == '__main__':
    main()