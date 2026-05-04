import json
import re
import time
import yaml
import argparse
from pathlib import Path
from dotenv import load_dotenv

from src.parsers.juliet_parser import JulietParser, DEFAULT_CWES
from src.testers.llm.llm_tester import LLMRealWorldBenchmarkTester, LLMRealWorldTester

load_dotenv()

JULIET_ROOT = Path(__file__).resolve().parents[4] / 'Juliet-Java'


class LLMJulietTester(LLMRealWorldBenchmarkTester):

    def __init__(self, project_dir: str | Path, model_name: str, prompt_strategy: str = 'original', context_level: str = 'nc'):
        self.project_dir = Path(project_dir)
        self.model_name = model_name
        self.prompt_strategy = prompt_strategy if prompt_strategy != 'original' else None
        self.context_level = context_level
        self.analysis_state = False
        self._llm_config: dict | None = None

        self.juliet_parser = JulietParser(JULIET_ROOT)

        results_path = self._find_results_path()
        results_path.mkdir(parents=True, exist_ok=True)
        self.results_path = results_path

    def _find_results_path(self) -> Path:
        strategy_dir = self.prompt_strategy or 'original'
        return self.project_dir / 'results' / 'llm' / 'juliet' / strategy_dir / self.context_level

    def _result_filename(self, model_name: str) -> str:
        return f'{model_name}_juliet_results.json'

    def _load_llm_config(self) -> dict:
        if self._llm_config is not None:
            return self._llm_config
        yaml_path = self.project_dir / 'src' / 'testers' / 'llm' / 'llm_config.yaml'
        with open(yaml_path) as f:
            self._llm_config = yaml.safe_load(f)
        return self._llm_config

    def run_single_test(self, source_code: str) -> dict:
        config = self._load_llm_config()

        prompt_template = config.get('juliet_prompt', '')
        if not prompt_template:
            raise ValueError("juliet_prompt not found in llm_config.yaml")
        prompt = prompt_template.format(code=source_code)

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
            'cwe_class': parsed.get('cwe_class'),
            'confidence': parsed.get('confidence', 'low'),
            'confidence_score': parsed.get('confidence_score'),
            'reasoning': parsed.get('reasoning', ''),
            'response_time': response_time,
        }

    def _load_cached_results(self, model_name: str) -> dict[str, dict]:
        result_file = self.results_path / self._result_filename(model_name)
        if not result_file.exists():
            return {}
        try:
            data = json.loads(result_file.read_text())
            return {r['task_id']: r for r in data.get('results', [])}
        except Exception:
            return {}

    def _save_incremental(self, model_name: str, results: list[dict]):
        output_file = self.results_path / self._result_filename(model_name)
        total = len(results)

        vuln_results = [r for r in results if r['is_vulnerable']]
        safe_results  = [r for r in results if not r['is_vulnerable']]

        tp = sum(1 for r in vuln_results if r['tp'])
        fn = sum(1 for r in vuln_results if r['fn'])
        fp = sum(1 for r in safe_results  if r['fp'])
        tn = sum(1 for r in safe_results  if r['tn'])

        def _rate(n, d): return round(n / d * 100, 2) if d else 0.0

        by_cwe: dict[str, dict] = {}
        for r in results:
            c = r['cwe_id']
            if c not in by_cwe:
                by_cwe[c] = {'tp': 0, 'fp': 0, 'fn': 0, 'tn': 0, 'total': 0}
            by_cwe[c]['total'] += 1
            for k in ('tp', 'fp', 'fn', 'tn'):
                if r.get(k):
                    by_cwe[c][k] += 1

        output = {
            'model': model_name,
            'dataset': 'Juliet-Java-1.3',
            'prompt_strategy': self.prompt_strategy or 'original',
            'context_level': self.context_level,
            'total_tasks': total,
            'metrics': {
                'tp_rate': _rate(tp, len(vuln_results)),
                'fp_rate': _rate(fp, len(safe_results)),
                'tp': tp, 'fp': fp, 'fn': fn, 'tn': tn,
                'by_cwe': {k: v for k, v in sorted(by_cwe.items())},
            },
            'results': sorted(results, key=lambda r: r['task_id']),
        }
        output_file.write_text(json.dumps(output, indent=2))

    def test_llm(self, model_name: str, cwe_filter: set[str] | None = None, limit: int | None = None) -> list[dict]:
        self.model_name = model_name
        self.analysis_state = False

        tasks = self.juliet_parser.parse_all_tasks(cwe_filter=cwe_filter, limit=limit)
        total = len(tasks)

        print(f"TESTING {model_name.upper()} ON JULIET JAVA 1.3", flush=True)
        print(f"CWEs: {sorted(cwe_filter or DEFAULT_CWES)}  Tasks: {total}", flush=True)

        cached = self._load_cached_results(model_name)
        if cached:
            print(f"Resume: {len(cached)} cached results found.", flush=True)

        results = list(cached.values())
        new_results: list[dict] = []

        for idx, task in enumerate(tasks, 1):
            if task.task_id in cached:
                print(f"[{idx}/{total}] {task.task_id} — SKIP (cached)", flush=True)
                continue

            if not task.source_code:
                print(f"[{idx}/{total}] {task.task_id} — SKIP (no source)", flush=True)
                continue

            label = 'vuln' if task.is_vulnerable else 'safe'
            print(f"[{idx}/{total}] {task.task_id} ({label})", end=' ', flush=True)

            result = self.run_single_test(task.source_code)
            self.analysis_state = True

            has_vuln = result['has_vulnerability']
            correct = has_vuln if task.is_vulnerable else not has_vuln
            is_tp = task.is_vulnerable and has_vuln
            is_fp = (not task.is_vulnerable) and has_vuln
            is_fn = task.is_vulnerable and not has_vuln
            is_tn = (not task.is_vulnerable) and not has_vuln

            entry = {
                # --- ground truth ---
                'task_id': task.task_id,
                'cwe_id': task.cwe_id,
                'cwe_name': task.cwe_name,
                'flow_variant': task.flow_variant,
                'is_vulnerable': task.is_vulnerable,
                'source_file': str(task.source_file),
                # --- raw LLM output ---
                'llm_output': {
                    'has_vulnerability': has_vuln,
                    'cwe_class': result.get('cwe_class'),
                    'confidence': result.get('confidence', 'low'),
                    'confidence_score': result.get('confidence_score'),
                    'reasoning': result.get('reasoning', ''),
                    'response_time': result.get('response_time', 0),
                },
                # --- computed evaluation labels ---
                'correct_detection': correct,
                'tp': is_tp, 'fp': is_fp, 'fn': is_fn, 'tn': is_tn,
            }
            new_results.append(entry)
            results.append(entry)

            status = 'TP' if is_tp else ('FP' if is_fp else ('TN' if is_tn else 'FN'))
            print(f"{status} ({result.get('response_time', 0):.1f}s)", flush=True)

            if len(new_results) % 10 == 0:
                self._save_incremental(model_name, results)

        self._save_incremental(model_name, results)
        print(f"\nResults saved to: {self.results_path / self._result_filename(model_name)}", flush=True)
        return results


def main():
    project_head = Path(__file__).resolve().parents[3]

    ap = argparse.ArgumentParser(description='Test LLMs on Juliet Java 1.3')
    ap.add_argument('models', nargs='*', help='Models to test e.g. claude deepseek granite')
    ap.add_argument('--cwe', nargs='+', default=None, help='CWE dirs to include e.g. CWE89 CWE78')
    ap.add_argument('--limit', type=int, default=None, help='Cap on tasks (for debugging)')
    args = ap.parse_args()

    if not args.models:
        print("Usage: python -m src.testers.llm.llm_juliet_tester <model> [--cwe CWE89 ...] [--limit N]")
        return

    cwe_filter = set(args.cwe) if args.cwe else DEFAULT_CWES

    for model_name in args.models:
        try:
            print(f"\n##### TESTING: {model_name.upper()} #####\n", flush=True)
            tester = LLMJulietTester(
                project_dir=project_head,
                model_name=model_name,
            )
            tester.test_llm(model_name, cwe_filter=cwe_filter, limit=args.limit)
        except Exception as e:
            import traceback
            print(f"Error testing {model_name}: {e}")
            traceback.print_exc()


if __name__ == '__main__':
    main()
