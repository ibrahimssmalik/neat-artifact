import json
import re
import time
import yaml
import argparse
from pathlib import Path
from dotenv import load_dotenv

from src.parsers.securibench_parser import SecuriBenchParser, SecuriBenchTask
from src.testers.llm.llm_tester import LLMRealWorldBenchmarkTester, LLMRealWorldTester

load_dotenv()


def _strip_comments(source: str) -> str:
    """Clean source code before sending to LLM.

    Removes all comment-based hints:
      - Block/javadoc comments (/* */ and /** */) — removes @servlet vuln_count, @servlet description, /* BAD */, /* OK */ markers
      - Line comments (//) — removes SPDX headers and inline explanations
      - getDescription() method body — returns strings like "very simple XSS"
      - getVulnerabilityCount() method body — returns 0 (safe) or 1+ (vulnerable)

    Lines that are only whitespace after stripping are collapsed.
    Lines that have both code and a comment keep the code, lose the comment.
    """
    # Remove block and javadoc comments (covers @servlet annotations and /* BAD */ markers)
    source = re.sub(r'/\*.*?\*/', '', source, flags=re.DOTALL)
    # Remove line comments — pure comment lines become blank, inline ones lose the comment
    source = re.sub(r'//[^\n]*', '', source)
    # Strip getDescription() — returns strings like "very simple XSS" that name the bug
    source = re.sub(
        r'public\s+String\s+getDescription\s*\(\s*\)\s*\{[^}]*\}',
        '', source, flags=re.DOTALL
    )
    # Strip getVulnerabilityCount() — returns 0 for safe programs, 1+ for vulnerable
    source = re.sub(
        r'public\s+int\s+getVulnerabilityCount\s*\(\s*\)\s*\{[^}]*\}',
        '', source, flags=re.DOTALL
    )
    # Collapse runs of blank lines left behind
    source = re.sub(r'\n{3,}', '\n\n', source)
    return source.strip()


class LLMSecuriBenchTester(LLMRealWorldBenchmarkTester):
    """LLM benchmark tester for SecuriBench. Subclasses LLMRealWorldBenchmarkTester,
    overriding parser, results path, result filename, and test loop."""

    def __init__(self, project_dir: str | Path, model_name: str, prompt_strategy: str = 'original', context_level: str = 'nc'):

        self.project_dir = Path(project_dir)
        self.model_name = model_name
        self.prompt_strategy = prompt_strategy if prompt_strategy != 'original' else None
        self.context_level = context_level
        self.analysis_state = False

        self.securibench_parser = SecuriBenchParser(
            self.project_dir.parent / 'sv-benchmarks'
        )

        results_path = self._find_results_path()
        results_path.mkdir(parents=True, exist_ok=True)
        self.results_path = results_path

        self._llm_config: dict | None = None

    def _find_results_path(self) -> Path:
        strategy_dir = self.prompt_strategy or 'original'
        return self.project_dir / 'results' / 'llm' / 'securibench' / strategy_dir / self.context_level

    def _result_filename(self, model_name: str) -> str:
        return f"{model_name}_securibench_results.json"

    def _load_llm_config(self) -> dict:
        if self._llm_config is not None:
            return self._llm_config
        yaml_path = self.project_dir / 'src' / 'testers' / 'llm' / 'llm_config.yaml'
        with open(yaml_path) as f:
            self._llm_config = yaml.safe_load(f)
        return self._llm_config

    def run_single_test(self, task_id: str, source_code: str, expected_cwe: str) -> dict:
        config = self._load_llm_config()

        clean_code = _strip_comments(source_code)

        prompt_template = config.get('securibench_prompt', '')
        if not prompt_template:
            raise ValueError("securibench_prompt not found in llm_config.yaml")
        prompt = prompt_template.format(code=clean_code)

        llm_tester = LLMRealWorldTester(
            model_name=self.model_name,
            model_config=config,
            prompt_strategy=self.prompt_strategy,
            context_level=self.context_level,
        )
        start_time = time.time()
        response_text = llm_tester._call_llm(prompt)
        response_time = time.time() - start_time

        try:
            parsed = json.loads(response_text)
        except json.JSONDecodeError:
            # Fallback: extract JSON block, then collapse literal newlines
            m = re.search(r'\{.*?\}', response_text, re.DOTALL)
            if not m:
                parsed = {}
            else:
                sanitized = re.sub(r'\n+', ' ', m.group())
                try:
                    parsed = json.loads(sanitized)
                except Exception:
                    parsed = {}

        return {
            'has_vulnerability': bool(parsed.get('has_vulnerability', False)),
            'cwe_class': parsed.get('cwe_class'),  # may be absent — not used for evaluation
            'confidence': parsed.get('confidence', 'low'),
            'reasoning': parsed.get('reasoning', ''),
            'response_time': response_time,
        }

    def _load_cached_results(self, model_name: str) -> dict[str, dict]:
        result_file = self.results_path / self._result_filename(model_name)
        if not result_file.exists():
            return {}
        try:
            with open(result_file) as f:
                data = json.load(f)
            return {r['task_id']: r for r in data.get('results', [])}
        except Exception:
            return {}

    def _save_incremental(self, model_name: str, results: list[dict]):
        output_file = self.results_path / self._result_filename(model_name)
        total = len(results)

        tp = sum(1 for r in results if r.get('tp'))
        fp = sum(1 for r in results if r.get('fp'))
        fn = sum(1 for r in results if r.get('fn'))
        tn = sum(1 for r in results if r.get('tn'))

        total_vuln = sum(1 for r in results if r.get('is_vulnerable'))
        total_safe = total - total_vuln
        correct = sum(1 for r in results if r.get('correct_detection'))

        def _rate(n: int, denom: int) -> float:
            return round(n / denom * 100, 2) if denom else 0.0

        by_category: dict[str, dict] = {}
        for r in results:
            cat = r['category']
            if cat not in by_category:
                by_category[cat] = {'tp': 0, 'fp': 0, 'fn': 0, 'tn': 0, 'total': 0}
            by_category[cat]['total'] += 1
            for k in ('tp', 'fp', 'fn', 'tn'):
                if r.get(k):
                    by_category[cat][k] += 1

        output = {
            'model': model_name,
            'dataset': 'SecuriBench-Micro',
            'prompt_strategy': self.prompt_strategy or 'original',
            'context_level': self.context_level,
            'total_tasks': total,
            'metrics': {
                'accuracy': _rate(correct, total),
                'tp_rate': _rate(tp, total_vuln),
                'fp_rate': _rate(fp, total_safe),
                'tp': tp,
                'fp': fp,
                'fn': fn,
                'tn': tn,
                'by_category': {cat: dict(counts) for cat, counts in sorted(by_category.items())},
            },
            'results': sorted(results, key=lambda r: r['task_id']),
        }

        with open(output_file, 'w') as f:
            json.dump(output, f, indent=2)

    def test_llm(self, model_name: str, limit: int | None = None) -> list[dict]:
        self.model_name = model_name
        self.analysis_state = False

        tasks = self.securibench_parser.parse_all_tasks(limit=limit)
        total = len(tasks)

        strategy_label = f" | Strategy: {self.prompt_strategy or 'original'} | Context: {self.context_level}"
        print(f"TESTING {model_name.upper()} ON SECURIBENCH MICRO{strategy_label}", flush=True)
        print(f"Total tasks: {total}", flush=True)

        cached = self._load_cached_results(model_name)
        if cached:
            print(f"Resume: {len(cached)} cached results found, skipping those tasks.", flush=True)

        results = list(cached.values())
        new_results: list[dict] = []

        for idx, task in enumerate(tasks, 1):
            if task.task_id in cached:
                print(f"[{idx}/{total}] {task.task_id} — SKIP (cached)", flush=True)
                continue

            vuln_label = 'vulnerable' if task.is_vulnerable else 'safe'
            print(f"[{idx}/{total}] {task.task_id} ({vuln_label})", end=' ', flush=True)

            if task.source_code is None:
                print("SKIP (no source)", flush=True)
                continue

            result = self.run_single_test(task.task_id, task.source_code, task.cwe_id)
            self.analysis_state = True

            has_vuln = result.get('has_vulnerability', False)

            if task.is_vulnerable:
                correct_detection = has_vuln
            else:
                correct_detection = not has_vuln

            is_tp = task.is_vulnerable and has_vuln
            is_fp = (not task.is_vulnerable) and has_vuln
            is_fn = task.is_vulnerable and not has_vuln
            is_tn = (not task.is_vulnerable) and not has_vuln

            entry = {
                # --- ground truth (from parser / YAML) ---
                'task_id': task.task_id,
                'category': task.category,
                'expected_verdict': task.expected_verdict,
                'is_vulnerable': task.is_vulnerable,
                'description': task.description,
                'vuln_count': task.vuln_count,
                'cwe_id': task.cwe_id,
                'source_file': str(task.source_file),
                # --- raw LLM output ---
                'llm_output': {
                    'has_vulnerability': has_vuln,
                    'cwe_class': result.get('cwe_class'),
                    'confidence': result.get('confidence', 'low'),
                    'reasoning': result.get('reasoning', ''),
                    'response_time': result.get('response_time', 0),
                },
                # --- computed evaluation labels ---
                'correct_detection': correct_detection,
                'tp': is_tp,
                'fp': is_fp,
                'fn': is_fn,
                'tn': is_tn,
            }
            new_results.append(entry)
            results.append(entry)

            if is_tp:
                status = 'TP'
            elif is_fp:
                status = 'FP'
            elif is_tn:
                status = 'TN'
            else:
                status = 'FN'
            print(f"{status} ({result.get('response_time', 0):.1f}s)", flush=True)

            if len(new_results) % 10 == 0:
                self._save_incremental(model_name, results)

        self._save_incremental(model_name, results)
        output_file = self.results_path / self._result_filename(model_name)
        print(f"\nResults saved to: {output_file}", flush=True)

        return results

def main():
    project_head = Path(__file__).resolve().parents[3]

    ap = argparse.ArgumentParser(description='Test LLMs on SecuriBench Micro')
    ap.add_argument('models', nargs='*', help='Models to test (e.g. claude gpt granite)')
    ap.add_argument('--prompt', type=str, default=None,
                    help='Prompt engineering strategy (baseline, role, zs_cot, ape_cot, costar, dynamic)')
    ap.add_argument('--context', type=str, default='nc',
                    help='Context level: nc (code only), sc (code + metadata), fc (full file)')
    ap.add_argument('--limit', type=int, default=None,
                    help='Test only the first N tasks (for debugging)')
    args = ap.parse_args()

    models = args.models
    if not models:
        print("No models specified. Usage: python -m src.testers.llm.llm_securibench_tester <model> [--prompt ...] [--context ...] [--limit N]")
        return

    for model_name in models:
        try:
            label = model_name.upper()
            if args.prompt:
                label += f" [{args.prompt}/{args.context}]"
            print(f"\n##### TESTING: {label} #####\n", flush=True)

            tester = LLMSecuriBenchTester(
                project_dir=project_head,
                model_name=model_name,
                prompt_strategy=args.prompt or 'original',
                context_level=args.context,
            )
            tester.test_llm(model_name, limit=args.limit)

        except Exception as e:
            import traceback
            print(f"Error testing {model_name}: {e}")
            traceback.print_exc()
            continue


if __name__ == '__main__':
    main()
