"""ComprehensiveComparison class: load and compare SAST, LLM, and hybrid detection results."""
import re
import json
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
from pathlib import Path
from collections import defaultdict, Counter

PROMPT_STRATEGIES = ['baseline', 'role', 'zs_cot', 'ape_cot', 'costar', 'dynamic']
CONTEXT_LEVELS = ['nc', 'sc', 'fc']

class ComprehensiveComparison:
    """Compare SAST, LLM, and Hybrid vulnerability detection approaches"""
    
    def __init__(self, project_dir: Path):
        self.project_dir = Path(project_dir)
        self.results_dir = self.project_dir / "results"
        self.output_dir = self.project_dir / "results" / "comparison"
        self.output_dir.mkdir(parents=True, exist_ok=True)
        
        # Load CVE mappings for ground truth
        with open(self.project_dir / "datasets" / "Real_world_vulnerability_dataset" / "cve_to_class_official.json") as f:
            self.cve_to_cwe = json.load(f)

    def load_sast_results(self) -> dict[str, dict]:
        """Load all SAST tool results"""
        tools = ['codeql', 'semgrep', 'spotbugs', 'sonarqube', 'insider', 'horusec', 'snykcode']
        sast_results = {}
        
        for tool in tools:
            result_file = self.results_dir / "sast" / "real_world" / f"{tool}_test_results.json"
            if result_file.exists():
                with open(result_file, 'r') as f:
                    data = json.load(f)
                    sast_results[tool.title()] = data
        
        return sast_results
    
    def load_llm_results(self) -> dict[str, dict]:
        """Load original LLM real-world test results (excludes prompt study files)."""
        llm_results = {}
        llm_dir = self.results_dir / "llm" / "real_world"

        # Pattern for prompt study files: {model}_{strategy}_{context}_real_world_results.json
        study_pattern = re.compile(
            r'^(.+)_(' + '|'.join(PROMPT_STRATEGIES) + r')_(' + '|'.join(CONTEXT_LEVELS) + r')_real_world_results\.json$'
        )

        if llm_dir.exists():
            for result_file in llm_dir.glob("*_real_world_results.json"):
                if study_pattern.match(result_file.name):
                    continue  # Skip prompt study files
                model_name = result_file.stem.replace('_real_world_results', '')
                with open(result_file, 'r') as f:
                    llm_results[model_name] = json.load(f)

        return llm_results

    def load_prompt_study_results(self) -> dict[str, dict[str, dict[str, dict]]]:
        """
        Load prompt engineering study results.
        """
        llm_dir = self.results_dir / "llm" / "prompt_study"
        study_results = {}

        if not llm_dir.exists():
            return study_results

        study_pattern = re.compile(
            r'^(.+)_(' + '|'.join(PROMPT_STRATEGIES) + r')_(' + '|'.join(CONTEXT_LEVELS) + r')_real_world_results\.json$'
        )

        for strategy in PROMPT_STRATEGIES:
            for context in CONTEXT_LEVELS:
                ctx_dir = llm_dir / strategy / context
                if not ctx_dir.exists():
                    continue
                for result_file in ctx_dir.glob("*_real_world_results.json"):
                    match = study_pattern.match(result_file.name)
                    if not match:
                        continue
                    model = match.group(1)
                    with open(result_file, 'r') as f:
                        data = json.load(f)
                    study_results.setdefault(model, {}).setdefault(strategy, {})[context] = data

        return study_results

    def load_hybrid_results(self) -> dict[str, dict]:
        """Load hybrid analysis results from both original and informed prompt dirs"""
        hybrid_results = {}
        hybrid_dir = self.results_dir / "hybrid" / "real_world"
        hybrid_dir_info = self.results_dir / "hybrid" / "real_world_informed"

        if hybrid_dir.exists():
            for result_file in hybrid_dir.glob("*_hybrid_analysis_report.json"):
                model_name = result_file.stem.replace('_hybrid_analysis_report', '')
                with open(result_file, 'r') as f:
                    hybrid_results[model_name] = json.load(f)

        if hybrid_dir_info.exists():
            for result_file in hybrid_dir_info.glob("*_informed_hybrid_analysis_report.json"):
                model_name = result_file.stem.replace('_informed_hybrid_analysis_report', '') + " (Informed)"
                with open(result_file, 'r') as f:
                    hybrid_results[model_name] = json.load(f)

        return hybrid_results

    def aggregate_to_cve_level(self, findings: list[dict]) -> dict[str, dict]:
        """Aggregate method-level findings to CVE level"""
        cve_aggregated = defaultdict(lambda: {
            'detected': False,
            'confidence': 'low',
            'method_count': 0
        })
        
        confidence_order = ['very_high', 'high', 'medium', 'low', 'very_low']
        
        for finding in findings:
            cve_id = finding['cve_id']
            cve_aggregated[cve_id]['method_count'] += 1
            
            # CVE is detected if ANY method has high/very_high confidence
            if finding.get('combined_confidence') in ['very_high', 'high']:
                cve_aggregated[cve_id]['detected'] = True
                
                # Keep highest confidence
                current_conf = cve_aggregated[cve_id]['confidence']
                new_conf = finding.get('combined_confidence', 'low')
                if confidence_order.index(new_conf) < confidence_order.index(current_conf):
                    cve_aggregated[cve_id]['confidence'] = new_conf
        
        return dict(cve_aggregated)
    
    def _aggregate_findings_by_cve(self, findings: list[dict]) -> dict:
        """Aggregate findings by CVE with method details"""
        cve_data = defaultdict(lambda: {
            'detected': False,
            'confidence': 'low',
            'methods': []
        })
        
        confidence_order = ['very_high', 'high', 'medium', 'low', 'very_low']
        
        for finding in findings:
            cve_id = finding['cve_id']
            cve_data[cve_id]['methods'].append(finding)
            
            # CVE detected if ANY method has high/very_high confidence
            if finding.get('combined_confidence') in ['very_high', 'high']:
                cve_data[cve_id]['detected'] = True
            
            # Track highest confidence
            current_conf = cve_data[cve_id]['confidence']
            new_conf = finding.get('combined_confidence', 'low')
            if confidence_order.index(new_conf) < confidence_order.index(current_conf):
                cve_data[cve_id]['confidence'] = new_conf
        
        return dict(cve_data)
    
    def calculate_statistics(self, findings: list[dict]) -> dict:
        """Calculate comprehensive statistics from findings"""

        # Basic counts
        total = len(findings)
        sast_detected = sum(1 for f in findings if f['sast_detected'])
        llm_detected = sum(1 for f in findings if f['llm_detected'])
        both_detected = sum(1 for f in findings if f['sast_detected'] and f['llm_detected'])
        neither_detected = sum(1 for f in findings if not f['sast_detected'] and not f['llm_detected'])

        # Confidence distribution
        by_confidence = Counter(f['combined_confidence'] for f in findings)

        # CWE breakdown
        by_cwe = defaultdict(lambda: {'total': 0, 'sast': 0, 'llm': 0, 'both': 0})
        for f in findings:
            # Handle multiple CWEs (comma-separated)
            cwes = [c.strip() for c in f['cwe'].split(',')]
            for cwe in cwes:
                by_cwe[cwe]['total'] += 1
                if f['sast_detected']:
                    by_cwe[cwe]['sast'] += 1
                if f['llm_detected']:
                    by_cwe[cwe]['llm'] += 1
                if f['sast_detected'] and f['llm_detected']:
                    by_cwe[cwe]['both'] += 1

        # Tool performance
        by_tool = defaultdict(lambda: {'total': 0, 'detected': 0, 'missed': 0})
        for f in findings:
            tool = f['sast_tool']
            by_tool[tool]['total'] += 1
            if f['sast_detected']:
                by_tool[tool]['detected'] += 1
            else:
                by_tool[tool]['missed'] += 1

        # Unique CVEs
        unique_cves = len(set(f['cve_id'] for f in findings))

        # LLM CWE accuracy (when LLM detected something)
        llm_cwe_matches = 0
        for f in findings:
            if f['llm_detected'] and f['llm_cwe']:
                expected_cwes = [c.strip() for c in f['cwe'].split(',')]
                if f['llm_cwe'] in expected_cwes:
                    llm_cwe_matches += 1

        return {
            'total': total,
            'sast_detected': sast_detected,
            'llm_detected': llm_detected,
            'both_detected': both_detected,
            'neither_detected': neither_detected,
            'by_confidence': dict(by_confidence),
            'by_cwe': dict(by_cwe),
            'by_tool': dict(by_tool),
            'unique_cves': unique_cves,
            'llm_cwe_matches': llm_cwe_matches
        }

    def create_detection_matrix_viz(self, findings: list[dict]):
        """Create visual detection matrix as a plot"""

        # Aggregate by CVE
        cve_detections = defaultdict(lambda: {'sast': False, 'llm': False})
        for f in findings:
            cve_id = f['cve_id']
            if f['sast_detected']:
                cve_detections[cve_id]['sast'] = True
            if f['llm_detected']:
                cve_detections[cve_id]['llm'] = True

        # Count categories
        both = sum(1 for d in cve_detections.values() if d['sast'] and d['llm'])
        sast_only = sum(1 for d in cve_detections.values() if d['sast'] and not d['llm'])
        llm_only = sum(1 for d in cve_detections.values() if not d['sast'] and d['llm'])
        neither = sum(1 for d in cve_detections.values() if not d['sast'] and not d['llm'])

        total = len(cve_detections)

        # Create confusion matrix style visualization
        fig, ax = plt.subplots(figsize=(8, 6))

        matrix_data = [[both, sast_only], [llm_only, neither]]

        im = ax.imshow(matrix_data, cmap='YlOrRd', aspect='auto')

        # Labels
        ax.set_xticks([0, 1])
        ax.set_yticks([0, 1])
        ax.set_xticklabels(['LLM Detected', 'LLM Missed'])
        ax.set_yticklabels(['SAST Detected', 'SAST Missed'])

        # Add text annotations
        for i in range(2):
            for j in range(2):
                value = matrix_data[i][j]
                pct = (value / total * 100) if total > 0 else 0
                text = ax.text(j, i, f'{value}\n({pct:.1f}%)',
                            ha="center", va="center", color="black", fontsize=14, fontweight='bold')

        ax.set_title('Detection Agreement Matrix (CVE-level)', fontsize=14, fontweight='bold')
        plt.colorbar(im, ax=ax, label='Count')
        
        plt.tight_layout()
        plt.show()
        plt.close()

    def print_hybrid_statistics(self, stats: dict, cve_level: dict):
        """Print detailed statistics for hybrid results - CVE LEVEL ONLY"""
        
        total_cves = stats['unique_cves']
        
        # Aggregate CVE-level detections
        cve_sast_detected = sum(1 for cve_id, data in cve_level.items() 
                            if any(f['sast_detected'] for f in data['methods']))
        cve_llm_detected = sum(1 for cve_id, data in cve_level.items() 
                            if any(f['llm_detected'] for f in data['methods']))
        cve_both_detected = sum(1 for cve_id, data in cve_level.items() 
                            if any(f['sast_detected'] for f in data['methods']) 
                            and any(f['llm_detected'] for f in data['methods']))
        cve_hybrid_detected = sum(1 for v in cve_level.values() if v['detected'])
        
        print(f"\nDataset Overview:")
        print(f"  Total CVEs:           {total_cves:4d}")
        
        print(f"\nDetection Overview (CVE-level):")
        print(f"  SAST detected:        {cve_sast_detected:4d} ({cve_sast_detected/total_cves*100:5.1f}%)")
        print(f"  LLM detected:         {cve_llm_detected:4d} ({cve_llm_detected/total_cves*100:5.1f}%)")
        print(f"  Both detected:        {cve_both_detected:4d} ({cve_both_detected/total_cves*100:5.1f}%)")
        print(f"  Hybrid detected:      {cve_hybrid_detected:4d} ({cve_hybrid_detected/total_cves*100:5.1f}%)")
        
        print(f"\nConfidence Distribution (CVE-level):")
        confidence_counts = Counter(v['confidence'] for v in cve_level.values())
        for conf in ['very_high', 'high', 'medium', 'low', 'very_low']:
            count = confidence_counts.get(conf, 0)
            print(f"  {conf.replace('_', ' ').title():12s}:     {count:4d} ({count/total_cves*100:5.1f}%)")
        
    def create_prompt_strategy_table(self, level: str = 'sm_c', context: str = 'nc', metric: str = 'rate') -> pd.DataFrame:
        """
        Create prompt strategy comparison table.
        """
        study = self.load_prompt_study_results()

        rows = []
        for model in sorted(study.keys()):
            row = {'Model': model}

            # Each prompt strategy at the given context
            for strategy in PROMPT_STRATEGIES:
                data = study.get(model, {}).get(strategy, {}).get(context)
                if data:
                    m = data.get('metrics', {}).get(level.lower(), {})
                    row[strategy] = round(m.get(metric, 0), 2)
                else:
                    row[strategy] = None

            rows.append(row)

        df = pd.DataFrame(rows)
        df = df.set_index('Model')
        df = df[[c for c in PROMPT_STRATEGIES if c in df.columns]]
        return df

    def create_context_comparison_table(self, level: str = 'sm_c', strategy: str = None) -> pd.DataFrame:
        """
        Create context-level comparison table.
        """
        study = self.load_prompt_study_results()

        rows = []
        for model in sorted(study.keys()):
            row = {'Model': model}

            for ctx in CONTEXT_LEVELS:
                rates = []
                strategies_to_check = [strategy] if strategy else PROMPT_STRATEGIES
                for strat in strategies_to_check:
                    data = study.get(model, {}).get(strat, {}).get(ctx)
                    if data:
                        m = data.get('metrics', {}).get(level.lower(), {})
                        r = m.get('rate', 0)
                        rates.append(r)
                if rates:
                    row[ctx] = round(sum(rates) / len(rates), 2)
                else:
                    row[ctx] = None

            rows.append(row)

        df = pd.DataFrame(rows)
        if not df.empty:
            df = df.set_index('Model')
        return df

    def create_strict_vs_relaxed_table(self, context: str = 'nc') -> pd.DataFrame:
        """
        Create Correct-CWE (*_c) vs Any-CWE (*_a) comparison.
        Strict requires correct CWE classification; Relaxed only requires detection.
        """
        study = self.load_prompt_study_results()

        rows = []
        for model in sorted(study.keys()):
            for strategy in PROMPT_STRATEGIES:
                data = study.get(model, {}).get(strategy, {}).get(context)
                if not data:
                    continue
                metrics = data.get('metrics', {})
                rows.append({
                    'Model': model,
                    'Strategy': strategy,
                    'SM-C (%)': round(metrics.get('sm_c', {}).get('rate', 0), 2),
                    'SM-A (%)': round(metrics.get('sm_a', {}).get('rate', 0), 2),
                    'SF-C (%)': round(metrics.get('sf_c', {}).get('rate', 0), 2),
                    'SF-A (%)': round(metrics.get('sf_a', {}).get('rate', 0), 2),
                    'FP Rate (%)': round(metrics.get('cve_r_patch', 0), 2),
                })

        return pd.DataFrame(rows)

    create_automatic_vs_hitl_table = create_strict_vs_relaxed_table

    def create_per_cwe_table(self, context: str = 'nc', strategy: str = None) -> pd.DataFrame:
        """
        Create per-CWE detection breakdown across models.
        For each CWE, shows detection rate per model (at sm_c level).
        Multi-CWE entries (e.g. 'CWE-664, CWE-707') are split so each
        CWE is counted individually.
        """
        if strategy is None:
            strategy = 'baseline'

        study = self.load_prompt_study_results()

        # Collect per-CVE results across models
        cwe_model_stats = defaultdict(lambda: defaultdict(lambda: {'total': 0, 'detected': 0}))

        for model in sorted(study.keys()):
            data = study.get(model, {}).get(strategy, {}).get(context)
            if not data:
                continue
            for r in data.get('results', []):
                raw_cwe = r.get('expected_cwe', 'Unknown')
                detected = r.get('sm_c', False)
                # Split comma-separated CWEs so each is counted individually
                individual_cwes = [c.strip() for c in raw_cwe.split(',') if c.strip()]
                if not individual_cwes:
                    individual_cwes = ['Unknown']
                for cwe in individual_cwes:
                    cwe_model_stats[cwe][model]['total'] += 1
                    if detected:
                        cwe_model_stats[cwe][model]['detected'] += 1

        rows = []
        for cwe in sorted(cwe_model_stats.keys()):
            row = {'CWE': cwe}
            for model in sorted(study.keys()):
                stats = cwe_model_stats[cwe].get(model, {'total': 0, 'detected': 0})
                if stats['total'] > 0:
                    row[model] = round(stats['detected'] / stats['total'] * 100, 1)
                else:
                    row[model] = None
            # Total across models
            total_all = sum(s['total'] for s in cwe_model_stats[cwe].values())
            det_all = sum(s['detected'] for s in cwe_model_stats[cwe].values())
            row['Avg (%)'] = round(det_all / total_all * 100, 1) if total_all > 0 else 0
            row['N'] = max(s['total'] for s in cwe_model_stats[cwe].values()) if cwe_model_stats[cwe] else 0
            rows.append(row)

        df = pd.DataFrame(rows)
        if not df.empty:
            df = df.sort_values('CWE')
        return df

    def plot_prompt_strategy_comparison(self, level: str = 'sm_c', context: str = 'nc'):
        """
        F1/detection rate by prompt strategy per model.
        """
        df = self.create_prompt_strategy_table(level=level, context=context, metric='rate')
        if df.empty:
            print("No prompt study results found.")
            return

        fig, ax = plt.subplots(figsize=(14, 6))

        strategies = [c for c in df.columns if c in PROMPT_STRATEGIES]
        x = np.arange(len(df.index))
        width = 0.8 / len(strategies)

        for i, strategy in enumerate(strategies):
            values = df[strategy].fillna(0).values
            ax.bar(x + i * width, values, width, label=strategy, alpha=0.85)

        ax.set_ylabel(f'{level.upper()} Detection Rate (%)', fontsize=12)
        ax.set_title(f'Prompt Strategy Comparison ({level.upper()}, context={context})',
                     fontsize=14, fontweight='bold')
        ax.set_xticks(x + width * len(strategies) / 2)
        ax.set_xticklabels(df.index, fontsize=11)
        ax.legend(fontsize=9, ncol=len(strategies))
        ax.grid(axis='y', alpha=0.3)

        plt.tight_layout()
        plt.show()
        plt.close()

    def plot_context_comparison(self, level: str = 'sm_c', strategy: str = None):
        """
        Grouped bar chart: detection rate by context level per model.
        Replicates DSN2025 Figures 5/6.
        """
        df = self.create_context_comparison_table(level=level, strategy=strategy)
        if df.empty:
            print("No prompt study results found.")
            return

        fig, ax = plt.subplots(figsize=(10, 6))

        contexts = [c for c in CONTEXT_LEVELS if c in df.columns]
        x = np.arange(len(df.index))
        width = 0.8 / len(contexts)

        for i, ctx in enumerate(contexts):
            values = df[ctx].fillna(0).values
            ax.bar(x + i * width, values, width, label=ctx.upper(), alpha=0.85)

        label = f"(strategy={strategy})" if strategy else "(avg across strategies)"
        ax.set_ylabel(f'{level.upper()} Detection Rate (%)', fontsize=12)
        ax.set_title(f'Context Level Comparison {label}', fontsize=14, fontweight='bold')
        ax.set_xticks(x + width * len(contexts) / 2)
        ax.set_xticklabels(df.index, fontsize=11)
        ax.legend(fontsize=10)
        ax.grid(axis='y', alpha=0.3)

        plt.tight_layout()
        plt.show()
        plt.close()

    def plot_strict_vs_relaxed(self, context: str = 'nc'):
        """
        Grouped bar chart: Correct-CWE vs Any-CWE comparison per model.
        """
        df = self.create_strict_vs_relaxed_table(context=context)
        if df.empty:
            print("No prompt study results found.")
            return

        # Average across strategies per model
        avg = df.groupby('Model')[['SM-C (%)', 'SM-A (%)']].mean()

        fig, ax = plt.subplots(figsize=(10, 6))
        avg.plot(kind='bar', ax=ax, alpha=0.85)
        ax.set_ylabel('Detection Rate (%)', fontsize=12)
        ax.set_title(f'Correct-CWE vs Any-CWE Detection (context={context})', fontsize=14, fontweight='bold')
        ax.set_xticklabels(avg.index, rotation=0, fontsize=11)
        ax.legend(['Correct-CWE (SM-C)', 'Any-CWE (SM-A)'], fontsize=10)
        ax.grid(axis='y', alpha=0.3)

        plt.tight_layout()
        plt.show()
        plt.close()

    plot_automatic_vs_hitl = plot_strict_vs_relaxed

    def create_comparison_table(self, level: str = 'sm_c') -> pd.DataFrame:
        """Create comprehensive comparison table"""
        
        sast_results = self.load_sast_results()
        llm_results = self.load_llm_results()
        hybrid_results = self.load_hybrid_results()
        
        comparison_data = []
        
        # SAST tools
        for tool_name, data in sast_results.items():
            metrics = data.get('metrics', {})
            scenarios = metrics.get('scenarios', {})
            
            comparison_data.append({
                'Approach': 'SAST',
                'Tool/Model': tool_name,
                f'{level.upper()} Rate (%)': round(scenarios.get(level.upper(), {}).get('rate', 0),2),
                'FP Rate (%)': round(metrics.get('CVE_Rpatch_percent', 0),2),
                'Total Detected': scenarios.get(level.upper(), {}).get('detected', 0),
                'Total CVEs': scenarios.get(level.upper(), {}).get('total', 165)
            })
        
        # LLM models
        for model_name, data in llm_results.items():
            metrics = data.get('metrics', {})
            
            comparison_data.append({
                'Approach': 'LLM',
                'Tool/Model': model_name,
                f'{level.upper()} Rate (%)': round(metrics.get(level.lower(), {}).get('rate', 0),2),
                'FP Rate (%)': round(metrics.get('cve_r_patch', 0),2),
                'Total Detected': metrics.get(level.lower(), {}).get('detected', 0),
                'Total CVEs': metrics.get('total_cves', 165)
            })
        
        # Hybrid approaches
        for model_name, data in hybrid_results.items():
            findings = data.get('findings', [])
            cve_metrics = data.get('cve_level_metrics', {})

            level_metrics = cve_metrics.get(level.lower(), cve_metrics)
            if 'detection_rate' in level_metrics:
                detection_rate = level_metrics.get('detection_rate', 0)
                fp_rate = level_metrics.get('false_positive_rate', 0)
                detected_cves = level_metrics.get('detected_cves', 0)
                total_cves = level_metrics.get('total_cves', 165)
            else:
                detection_rate = cve_metrics.get('detection_rate', 0)
                fp_rate = cve_metrics.get('false_positive_rate', 0)
                detected_cves = cve_metrics.get('detected_cves', 0)
                total_cves = cve_metrics.get('total_cves', 165)

            comparison_data.append({
                'Approach': 'Hybrid',
                'Tool/Model': f'SAST+{model_name}',
                f'{level.upper()} Rate (%)': round(detection_rate, 2),
                'FP Rate (%)': round(fp_rate, 2),
                'Total Detected': detected_cves,
                'Total CVEs': total_cves
            })

        df = pd.DataFrame(comparison_data)
        return df.sort_values(['Approach', f'{level.upper()} Rate (%)'], ascending=[True, False])
    
    def generate_summary_report(self, level: str = 'sm_c') -> pd.DataFrame:
        """Generate text summary report"""
        
        df = self.create_comparison_table(level=level)
        
        # Generate text report
        report_file = self.output_dir / "comparison_report.txt"
        
        with open(report_file, 'w') as f:
            f.write("SAST vs LLM vs HYBRID\n")
            
            # Best in each category
            best_sast = df[df['Approach'] == 'SAST'].nlargest(1, f'{level.upper()} Rate (%)')
            best_llm = df[df['Approach'] == 'LLM'].nlargest(1, f'{level.upper()} Rate (%)')
            best_hybrid = df[df['Approach'] == 'Hybrid'].nlargest(1, f'{level.upper()} Rate (%)')

            f.write("Best Performers:\n")

            if not best_sast.empty:
                f.write(f"Best SAST Tool: {best_sast.iloc[0]['Tool/Model']}\n")
                f.write(f"  {level.upper()} Rate: {best_sast.iloc[0][f'{level.upper()} Rate (%)']:.1f}%\n")
                f.write(f"  False Positives: {best_sast.iloc[0]['FP Rate (%)']:.1f}%\n")

            if not best_llm.empty:
                f.write(f"Best LLM Model: {best_llm.iloc[0]['Tool/Model']}\n")
                f.write(f"  {level.upper()} Rate: {best_llm.iloc[0][f'{level.upper()} Rate (%)']:.1f}%\n")
                f.write(f"  False Positives: {best_llm.iloc[0]['FP Rate (%)']:.1f}%\n")

            if not best_hybrid.empty:
                f.write(f"Best Hybrid Approach: {best_hybrid.iloc[0]['Tool/Model']}\n")
                f.write(f"  {level.upper()} Rate: {best_hybrid.iloc[0][f'{level.upper()} Rate (%)']:.1f}%\n")
                f.write(f"  False Positives: {best_hybrid.iloc[0]['FP Rate (%)']:.1f}%\n")
            
            # Full table
            f.write("\nComparison Table:\n")
            f.write(df.to_string(index=False))
            
            # Calculate improvements if hybrid exists
            if not best_hybrid.empty and not best_sast.empty:
                hybrid_rate = best_hybrid.iloc[0][f'{level.upper()} Rate (%)']
                sast_rate = best_sast.iloc[0][f'{level.upper()} Rate (%)']
                improvement = hybrid_rate - sast_rate
                
                f.write(f"1. Hybrid vs SAST:\n")
                f.write(f"   Absolute improvement: {improvement:+.1f}%\n")
                if sast_rate > 0:
                    rel_improvement = (improvement / sast_rate * 100)
                    f.write(f"   Relative improvement: {rel_improvement:+.1f}%\n\n")
            
            if not best_hybrid.empty and not best_llm.empty:
                hybrid_rate = best_hybrid.iloc[0][f'{level.upper()} Rate (%)']
                llm_rate = best_llm.iloc[0][f'{level.upper()} Rate (%)']
                improvement = hybrid_rate - llm_rate

                f.write(f"2. Hybrid vs LLM:\n")
                f.write(f"   Absolute difference: {improvement:+.1f}%\n\n")
        
        return df
    
    def generate_visualizations(self, df: pd.DataFrame):
        """Generate key comparison visualizations"""
        
        # Set style
        plt.style.use('seaborn-v0_8-darkgrid')
        
        # 1. Detection Rate Comparison
        fig, ax = plt.subplots(figsize=(12, 6))
        
        for approach in ['SAST', 'LLM', 'Hybrid']:
            data = df[df['Approach'] == approach]
            if not data.empty:
                ax.barh(data['Tool/Model'], data[f'{self.level.upper()} Rate (%)'], 
                       label=approach, alpha=0.8)
        
        ax.set_xlabel(f'{self.level.upper()} Rate (%)', fontsize=12)
        ax.set_title(f'Vulnerability {self.level.upper()} Rate Comparison', fontsize=14, fontweight='bold')
        ax.legend()
        ax.grid(axis='x', alpha=0.3)
        
        plt.tight_layout()
        plt.show()
        plt.close()

        # 2. Performance by Approach (Grouped Bar)
        fig, ax = plt.subplots(figsize=(10, 6))
        
        approaches = df['Approach'].unique()
        x = range(len(approaches))
        width = 0.25
        
        metrics = [f'{self.level.upper()} Rate (%)', f'FP Rate (%)']
        colors_metrics = ['#2ecc71', '#e74c3c']
        
        for i, metric in enumerate(metrics):
            means = [df[df['Approach'] == app][metric].mean() for app in approaches]
            ax.bar([pos + i*width for pos in x], means, width, 
                   label=metric, color=colors_metrics[i], alpha=0.8)
        
        ax.set_xlabel('Approach', fontsize=12)
        ax.set_ylabel(f'{self.level.upper()} Rate (%)', fontsize=12)
        ax.set_title(f'Average Performance by Approach ({self.level.upper()} Level)', fontsize=14, fontweight='bold')
        ax.set_xticks([pos + width/2 for pos in x])
        ax.set_xticklabels(approaches)
        ax.legend()
        ax.grid(axis='y', alpha=0.3)
        
        plt.tight_layout()
        plt.show()
        plt.close()
    
    def run_full_comparison(self, level: str = 'sm_c', statistics: bool = True, visualize: bool = True) -> pd.DataFrame:
        """Run complete comparison analysis"""
        
        # Generate comparison table
        df = self.generate_summary_report(level=level)
        
        # If hybrid results exist, show detailed statistics
        hybrid_results = self.load_hybrid_results()

        if hybrid_results and statistics:
            print("\n" + "-"*30)
            print("DETAILED HYBRID ANALYSIS")
            print("-"*30)
            
            for model_name, data in hybrid_results.items():
                findings = data.get('findings', [])
                if findings:
                    print(f"\nModel: {model_name}")
                    
                    # Aggregate to CVE level
                    cve_level_data = self._aggregate_findings_by_cve(findings)
                    
                    # Calculate statistics
                    stats = self.calculate_statistics(findings)
                    
                    # Print CVE-level stats
                    self.print_hybrid_statistics(stats, cve_level_data)
                    
                    if visualize:
                        # Show detection matrix (already CVE-level)
                        self.create_detection_matrix_viz(findings)
        elif not hybrid_results:
            print("No hybrid results found for detailed analysis.")
        
        if visualize:
            # Generate visualizations
            self.generate_visualizations(df)
        
        # Print summary to console
        print("\n" + "-"*30)
        print("Comparison Summary:")
        print("-"*30 + "\n")
        print(df.to_string(index=False))
        
        return df