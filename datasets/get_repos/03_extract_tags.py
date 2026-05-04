"""
Use paper's provided filenames to extract correct git tags for vulnerable and patched versions.
Then merge with existing cve_details.csv to get GitHub URLs.
"""
import re
import pandas as pd
from pathlib import Path

def parse_paper_filename(filename, dir, vulnerable=True):
    """
    Parse filename format: project_CVE-YYYY-NNNNN_git-tag-here.csv
    Example: netty_CVE-2014-3488_netty-3.9.1.1.Final.csv
    Returns: (project, cve_id, git_tag)
    """
    name = Path(filename).stem
    
    # Find CVE pattern
    cve_match = re.search(r'(CVE-\d{4}-\d+)', name)
    if not cve_match:
        return None, None, None, None
    
    cve_id = cve_match.group(1)
    cve_start = cve_match.start()
    cve_end = cve_match.end()
    
    # Project is everything before CVE
    project = name[:cve_start].rstrip('_')
    
    # Git tag is everything after CVE
    git_tag = name[cve_end+1:] # +1 to skip the underscore

    file = pd.read_csv(Path(dir) / filename)
    
    if vulnerable:
        col = 'Vul_Path'
    else:
        col = 'Fix_Path'

    sources = ','.join(file[col].tolist())
    
    return project, cve_id, git_tag, sources

def extract_correct_tags(vul_dir, patch_dir, output_csv):
    """Extract correct git tags from paper's filenames"""
    
    vul_dir = Path(vul_dir)
    patch_dir = Path(patch_dir)
    
    cve_mapping = {}
    
    # Parse vulnerable files
    print("Parsing vulnerable version filenames...")
    for vul_file in vul_dir.glob("*.csv"):
        project, cve_id, vuln_tag, vsources = parse_paper_filename(vul_file.name, vul_dir, vulnerable=True)
        
        if cve_id:
            if cve_id not in cve_mapping:
                cve_mapping[cve_id] = {
                    'project': project,
                    'vuln_tag': vuln_tag,
                    'patch_tag': None,
                    'vsources': vsources
                }
            else:
                cve_mapping[cve_id]['vuln_tag'] = vuln_tag
                cve_mapping[cve_id]['vsources'] = vsources
    
    # Parse patched files
    print("Parsing patched version filenames...")
    for patch_file in patch_dir.glob("*.csv"):
        project, cve_id, patch_tag, psources = parse_paper_filename(patch_file.name, patch_dir, vulnerable=False)
        
        if cve_id:
            if cve_id not in cve_mapping:
                cve_mapping[cve_id] = {
                    'project': project,
                    'vuln_tag': None,
                    'patch_tag': patch_tag,
                    'psources': psources
                }
            else:
                cve_mapping[cve_id]['patch_tag'] = patch_tag
                cve_mapping[cve_id]['psources'] = psources
    
    # Convert to DataFrame
    data = []
    for cve_id, info in cve_mapping.items():
        data.append({
            'CVE_ID': cve_id,
            'Project': info['project'],
            'Vulnerable_Git_Tag': info['vuln_tag'],
            'Patched_Git_Tag': info['patch_tag'],
            'Vulnerable_Sources': info.get('vsources', ''),
            'Patched_Sources': info.get('psources', '')
        })
    
    df = pd.DataFrame(data)
    
    # Sort by CVE ID
    df = df.sort_values('CVE_ID')
    
    # Save
    df.to_csv(output_csv, index=False)
    
    print(f"\n✓ Extracted {len(df)} CVEs with git tags")
    print(f"✓ Saved to: {output_csv}")
    
    # Show examples
    print(f"\nExamples:")
    for idx, row in df.head(10).iterrows():
        print(f"{row['CVE_ID']:20} {row['Project']:25} {row['Vulnerable_Git_Tag']:35} → {row['Patched_Git_Tag']}")
    
    # Stats
    with_both = df[(df['Vulnerable_Git_Tag'].notna()) & (df['Patched_Git_Tag'].notna())]
    print(f"\nCVEs with both tags: {len(with_both)}/{len(df)} ({len(with_both)/len(df)*100:.1f}%)")
    
    return df

def merge_with_github_urls(extracted_tags_csv, cve_details_csv, output_csv):
    """Merge extracted tags with GitHub URLs from your 02_download_repos.csv"""
    
    tags_df = pd.read_csv(extracted_tags_csv)
    details_df = pd.read_csv(cve_details_csv)
    
    # Merge
    merged = tags_df.merge(
        details_df[['CVE_ID', 'GitHub_URL', 'CWE', 'GitHub_Stars']],
        on='CVE_ID',
        how='left'
    )
    
    # Filter to only those with GitHub URLs
    ready = merged[merged['GitHub_URL'].notna()]
    ready = merged[merged['GitHub_URL'] != 'NOT_FOUND']
    
    # Filter to only those with both tags
    ready = ready[(ready['Vulnerable_Git_Tag'].notna()) & (ready['Patched_Git_Tag'].notna())]
    
    ready.to_csv(output_csv, index=False)
    
    print(f"\n✓ Ready to test: {len(ready)} CVEs")
    print(f"✓ Saved to: {output_csv}")
    
    return ready

def main():
    # Configuration
    project_head = 'tool_analysis_copy'

    # Backtrack until reaching project root
    git_dataset_path = Path(__file__).resolve()
    while git_dataset_path.name != project_head:
        git_dataset_path = git_dataset_path.parent
        
    # Paths to paper's data
    dataset_path = git_dataset_path / "datasets/Real_world_vulnerability_dataset"
    vul_dir = dataset_path / "vul_info"
    patch_dir = dataset_path / "patch_info"
    
    # CVE details
    cve_details = git_dataset_path / "datasets/get_repos/02_download_repos.csv"
    
    # Output files
    extracted_tags = git_dataset_path / "datasets/get_repos/03_extract_tags.csv"
    final_output = git_dataset_path / "datasets/get_repos/ready_to_test.csv"
    
    print("-"*30)
    print("EXTRACTING CORRECT GIT TAGS FROM PAPER'S FILENAMES")
    print("-"*30)
    print()
    
    # Step 1: Extract from filenames
    tags_df = extract_correct_tags(vul_dir, patch_dir, extracted_tags)
    
    # Step 2: Merge with GitHub URLs
    print("\n" + "-"*30)
    print("MERGING WITH GITHUB URLS")
    print("-"*30)
    print()
    
    ready_df = merge_with_github_urls(extracted_tags, cve_details, final_output)
    
    print(f"Use file: {final_output}")

if __name__ == '__main__':
    main()
