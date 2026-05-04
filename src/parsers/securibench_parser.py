"""
Parser for SecuriBench Micro dataset (SV-Benchmarks/java/securibench).
"""
import re
import yaml
from pathlib import Path
from dataclasses import dataclass

SV_BENCH_ROOT = Path(__file__).resolve().parents[3] / "sv-benchmarks"

# Maps task name prefix to micro source subdirectory
_CATEGORY_DIR = {
    'Aliasing':      'aliasing',
    'Arrays':        'arrays',
    'Basic':         'basic',
    'Collections':   'collections',
    'Datastructures':'datastructures',
    'Factories':     'factories',
    'Inter':         'inter',
    'Pred':          'pred',
    'Refl':          'reflection',
    'Sanitizers':    'sanitizers',
    'Session':       'session',
    'StrongUpdates': 'strong_updates',
}

# CWE from description keywords (longest match first)
_DESC_TO_CWE = [
    ('sql injection',  'CWE-89'),
    ('sql',            'CWE-89'),
    ('redirect',       'CWE-601'),
    ('path',           'CWE-22'),
    ('session',        'CWE-384'),
    ('xss',            'CWE-79'),
    ('sanitiz',        'CWE-79'),
]
_DEFAULT_CWE = 'CWE-79'


@dataclass
class SecuriBenchTask:
    task_id: str              # e.g. "Basic1"
    category: str             # e.g. "basic"
    expected_verdict: bool    # True = safe (no bug), False = vulnerable
    is_vulnerable: bool       # = not expected_verdict
    description: str          # from @servlet description in Javadoc
    vuln_count: int           # from @servlet vuln_count (0 for safe tasks)
    cwe_id: str               # inferred from description
    source_file: Path         # abs path to micro .java
    source_code: str | None   # full file contents
    task_dir: Path            # sv-benchmarks/java/securibench/{task_id}/


class SecuriBenchParser:
    def __init__(self, sv_bench_root: str | Path = SV_BENCH_ROOT):
        self.root = Path(sv_bench_root)
        self.securibench_dir = self.root / 'java' / 'securibench'
        self.micro_dir = self.securibench_dir / 'micro' / 'securibench' / 'micro'

    def _task_category(self, task_id: str) -> str | None:
        for prefix, category_dir in _CATEGORY_DIR.items():
            if task_id.startswith(prefix):
                return category_dir
        return None

    def _infer_cwe(self, description: str) -> str:
        desc_lower = description.lower()
        for keyword, cwe in _DESC_TO_CWE:
            if keyword in desc_lower:
                return cwe
        return _DEFAULT_CWE

    def _parse_micro_source(self, source_file: Path) -> tuple[str, int, str | None]:
        if not source_file.exists():
            return '', 0, None

        try:
            source_code = source_file.read_text(encoding='utf-8', errors='replace')
        except Exception:
            return '', 0, None

        description = ''
        vuln_count = 0

        desc_match = re.search(
            r'@servlet\s+description\s*=\s*"([^"]*)"',
            source_code,
        )
        if desc_match:
            description = desc_match.group(1).strip()

        count_match = re.search(
            r'@servlet\s+vuln_count\s*=\s*"([^"]*)"',
            source_code,
        )
        if count_match:
            try:
                vuln_count = int(count_match.group(1).strip())
            except ValueError:
                vuln_count = 0

        return description, vuln_count, source_code

    def _parse_verdict(self, yml_file: Path) -> bool | None:
        try:
            with open(yml_file) as f:
                data = yaml.safe_load(f)
        except Exception:
            return None

        for prop in data.get('properties', []):
            prop_file = prop.get('property_file', '')
            if 'valid-assert' in prop_file:
                return prop.get('expected_verdict')

        return None

    def parse_all_tasks(
        self,
        category_filter: str | None = None,
        verdict_filter: bool | None = None,
        limit: int | None = None,
    ) -> list[SecuriBenchTask]:
        tasks = []

        yml_files = sorted(self.securibench_dir.glob('*.yml'))

        for yml_file in yml_files:
            task_id = yml_file.stem

            category_dir = self._task_category(task_id)
            if category_dir is None:
                continue

            if category_filter is not None and category_dir != category_filter:
                continue

            expected_verdict = self._parse_verdict(yml_file)
            if expected_verdict is None:
                continue

            if verdict_filter is not None and expected_verdict != verdict_filter:
                continue

            is_vulnerable = not expected_verdict

            source_file = self.micro_dir / category_dir / f"{task_id}.java"

            description, vuln_count, source_code = self._parse_micro_source(source_file)

            if expected_verdict and vuln_count == 0:
                vuln_count = 0

            cwe_id = self._infer_cwe(description)

            task_dir = self.securibench_dir / task_id

            tasks.append(SecuriBenchTask(
                task_id=task_id,
                category=category_dir,
                expected_verdict=expected_verdict,
                is_vulnerable=is_vulnerable,
                description=description,
                vuln_count=vuln_count,
                cwe_id=cwe_id,
                source_file=source_file,
                source_code=source_code,
                task_dir=task_dir,
            ))

            if limit is not None and len(tasks) >= limit:
                break

        return sorted(tasks, key=lambda t: t.task_id)

    def get_statistics(self) -> dict:
        tasks = self.parse_all_tasks()
        total = len(tasks)
        vulnerable_count = sum(1 for t in tasks if t.is_vulnerable)
        safe_count = total - vulnerable_count

        by_category: dict[str, dict] = {}
        for t in tasks:
            cat = t.category
            if cat not in by_category:
                by_category[cat] = {'total': 0, 'vulnerable': 0, 'safe': 0}
            by_category[cat]['total'] += 1
            if t.is_vulnerable:
                by_category[cat]['vulnerable'] += 1
            else:
                by_category[cat]['safe'] += 1

        return {
            'total': total,
            'vulnerable_count': vulnerable_count,
            'safe_count': safe_count,
            'by_category': by_category,
        }
