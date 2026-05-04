"""
Script to fetch GitHub repository information for CVEs from the benchmark.
Uses NVD API and GitHub search to find repository links and patch information.
"""
import os
import pandas as pd
import requests
import time
import json
import re
from pathlib import Path
from urllib.parse import urlparse
from dotenv import load_dotenv

load_dotenv()

class CVERepositoryFinder:
    def __init__(self, nvd_api_key: str = None):
        """
        Initialize the CVE repository finder.
        
        Args:
            nvd_api_key: Optional NVD API key for higher rate limits
        """
        self.nvd_api_key = nvd_api_key
        self.session = requests.Session()
        if nvd_api_key:
            self.session.headers.update({'apiKey': nvd_api_key})
    
    def fetch_cve_from_nvd(self, cve_id: str) -> dict:
        """
        Fetch CVE information from NVD API.
        """
        url = f"https://services.nvd.nist.gov/rest/json/cves/2.0"
        params = {'cveId': cve_id}
        
        try:
            response = self.session.get(url, params=params, timeout=30)
            response.raise_for_status()
            data = response.json()
            
            if data.get('totalResults', 0) > 0:
                return data['vulnerabilities'][0]['cve']
            return None
            
        except requests.exceptions.RequestException as e:
            print(f"Error fetching {cve_id} from NVD: {e}")
            return None
        finally:
            # NVD rate limiting: 5 requests per 30 seconds without API key
            # 50 requests per 30 seconds with API key
            time.sleep(6 if not self.nvd_api_key else 0.6)
    
    def extract_github_urls(self, cve_data: dict) -> list:
        """
        Extract GitHub repository URLs from CVE data.
        """
        github_urls = []
        
        # Check references
        references = cve_data.get('references', [])
        for ref in references:
            url = ref.get('url', '')
            if 'github.com' in url:
                # Extract base repository URL
                match = re.search(r'github\.com/([^/]+/[^/]+)', url)
                if match:
                    repo_url = f"https://github.com/{match.group(1)}"
                    if repo_url not in github_urls:
                        github_urls.append(repo_url)
        
        # Check description
        descriptions = cve_data.get('descriptions', [])
        for desc in descriptions:
            text = desc.get('value', '')
            matches = re.findall(r'github\.com/([^/\s]+/[^/\s]+)', text)
            for match in matches:
                repo_url = f"https://github.com/{match}"
                if repo_url not in github_urls:
                    github_urls.append(repo_url)
        
        return github_urls
    
    def extract_version_info(self, cve_data: dict) -> dict:
        """
        Extract affected version information from CVE data.
        """
        version_info = {
            'affected_versions': [],
            'patched_versions': []
        }
        
        configurations = cve_data.get('configurations', [])
        for config in configurations:
            nodes = config.get('nodes', [])
            for node in nodes:
                cpe_matches = node.get('cpeMatch', [])
                for cpe_match in cpe_matches:
                    if cpe_match.get('vulnerable', False):
                        # Extract version information
                        version_start = cpe_match.get('versionStartIncluding') or cpe_match.get('versionStartExcluding')
                        version_end = cpe_match.get('versionEndIncluding') or cpe_match.get('versionEndExcluding')
                        
                        if version_start or version_end:
                            version_info['affected_versions'].append({
                                'start': version_start,
                                'end': version_end
                            })
        
        return version_info
    
    def search_github_for_cve(self, project_name: str, cve_id: str) -> list:
        """
        Search GitHub for CVE-related commits and repositories.
        """
        # This would require GitHub API authentication
        query = f"{project_name} {cve_id} site:github.com"
        print(f"  Manual search needed: https://www.google.com/search?q={query.replace(' ', '+')}")
        return []
    
    def process_benchmark(self, excel_file: str, processed_file: str, output_file: str):
        """
        Process the benchmark Excel file and create a mapping to repositories.
        """
        # Read the Excel file
        df = pd.read_excel(excel_file, sheet_name='Overall')
        processed_data = json.load(open(processed_file, 'r'))

        # Prepare output columns
        df['github_urls'] = ''
        df['affected_versions'] = ''
        df['nvd_description'] = ''
        df['manual_check_needed'] = False
        
        print(f"Processing {len(df)} CVEs...")
        
        for idx, row in df.iterrows():
            cve_id = row['CVE_ID']
            cwe_id = processed_data.get(cve_id, 'Unknown CWE')
            project_name = row['Projects_name']
            
            print(f"\n[{idx+1}/{len(df)}] Processing {cve_id} ({project_name})")
            
            # Fetch from NVD
            cve_data = self.fetch_cve_from_nvd(cve_id)
            
            if cve_data:
                # Extract GitHub URLs
                github_urls = self.extract_github_urls(cve_data)
                if len(github_urls) > 1:
                    for url in github_urls:
                        if project_name.lower() not in url.lower():
                            github_urls.remove(url)

                df.at[idx, 'github_urls'] = '; '.join(github_urls)
                
                # Extract version info
                version_info = self.extract_version_info(cve_data)
                df.at[idx, 'affected_versions'] = json.dumps(version_info)
                
                # Get description
                descriptions = cve_data.get('descriptions', [])
                if descriptions:
                    df.at[idx, 'nvd_description'] = descriptions[0].get('value', '')
                
                if not github_urls:
                    print(f"  ⚠️  No GitHub URLs found for {cve_id}")
                    df.at[idx, 'manual_check_needed'] = True
                    self.search_github_for_cve(project_name, cve_id)
                else:
                    print(f"  ✓ Found {len(github_urls)} GitHub URL(s)")
                    for url in github_urls:
                        print(f"    - {url}", end=' ')
                        print(f"Project Match: {'Yes' if project_name.lower() in url.lower() else 'No'}")

                df.at[idx, 'CWE_ID'] = cwe_id
            else:
                print(f"  ✗ Could not fetch {cve_id} from NVD")
                df.at[idx, 'manual_check_needed'] = True
        
        # Save results
        df.to_csv(output_file, index=False)
        print(f"\n✓ Results saved to {output_file}")
        
        # Summary
        with_repos = df[df['github_urls'] != ''].shape[0]
        need_manual = df[df['manual_check_needed'] == True].shape[0]
        
        print(f"\nSummary:")
        print(f"  - Total CVEs: {len(df)}")
        print(f"  - CVEs with GitHub repos found: {with_repos}")
        print(f"  - CVEs needing manual check: {need_manual}")
        print(f"  - Success rate: {with_repos/len(df)*100:.1f}%")

def main():
    """Main function to run the CVE repository finder."""
    
    # Configuration
    project_head = 'tool_analysis_copy'

    # Backtrack until reaching project root
    git_dataset_path = Path(__file__).resolve()
    while git_dataset_path.name != project_head:
        git_dataset_path = git_dataset_path.parent

    excel_file = git_dataset_path / 'datasets' / 'Real_world_vulnerability_dataset' / 'Real-world_benchmark.xlsx'
    processed_file = git_dataset_path / 'datasets' / 'Real_world_vulnerability_dataset' / 'cve_to_class_official.json'
    output_file = git_dataset_path / 'datasets' / 'get_repos' / '01_fetch_repos.csv'
    
    finder = CVERepositoryFinder(nvd_api_key=os.getenv('NVD_API_KEY'))
    finder.process_benchmark(str(excel_file), str(processed_file), output_file=str(output_file))

if __name__ == '__main__':
    main()
