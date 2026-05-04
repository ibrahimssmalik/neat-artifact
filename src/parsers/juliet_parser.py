"""
Parser for Juliet Java 1.3 test suite.

Produces two tasks per entry-point file: bad() (is_vulnerable=True) and goodB2G()
(is_vulnerable=False). Multi-file flow variants (53b/c/d…) are skipped — their
taint paths span multiple files and are not self-contained.
"""
import re
from pathlib import Path
from dataclasses import dataclass

JULIET_ROOT = Path(__file__).resolve().parents[3] / "Juliet-Java"

# CWEs that overlap with the real-world CVE dataset
DEFAULT_CWES = {'CWE89', 'CWE78', 'CWE80', 'CWE23', 'CWE36', 'CWE601', 'CWE643', 'CWE90', 'CWE81', 'CWE83'}


@dataclass
class JulietTask:
    task_id: str        # e.g. "CWE89__database_executeQuery_01_bad"
    cwe_id: str         # "CWE-89"
    cwe_name: str       # "SQL_Injection"
    flow_variant: str   # "01"
    is_vulnerable: bool
    source_code: str    # extracted + anonymised method body
    source_file: Path
    method_start_line: int = 0  # 1-based line number where the method signature begins
    method_end_line: int = 0    # 1-based line number of the closing brace


class JulietParser:
    def __init__(self, juliet_root: str | Path = JULIET_ROOT):
        self.root = Path(juliet_root)
        self.testcases_dir = self.root / 'src' / 'testcases'

    def _parse_cwe_dir(self, dir_name: str) -> tuple[str, str]:
        """'CWE89_SQL_Injection' -> ('CWE-89', 'SQL_Injection')"""
        m = re.match(r'CWE(\d+)_(.*)', dir_name)
        if m:
            return f'CWE-{m.group(1)}', m.group(2)
        return dir_name, ''

    def _flow_variant(self, stem: str) -> str:
        """'CWE89_SQL_Injection__database_executeQuery_01' -> '01'"""
        m = re.search(r'_(\d+)[a-z]?$', stem)
        return m.group(1) if m else ''

    def _is_multi_file(self, stem: str) -> bool:
        """Skip files that are part of a multi-class chain (53b, 53c, 53d...)."""
        return bool(re.search(r'_\d+[b-z]$', stem))

    def _extract_method(self, source: str, method_name: str) -> str | None:
        """Extract a method body by name using brace counting."""
        m = re.search(
            rf'(?:public|private)\s+void\s+{re.escape(method_name)}\s*\(',
            source,
        )
        if not m:
            return None
        start = source.find('{', m.end())
        if start == -1:
            return None
        depth = 0
        for i, ch in enumerate(source[start:], start):
            if ch == '{':
                depth += 1
            elif ch == '}':
                depth -= 1
                if depth == 0:
                    return source[start : i + 1]
        return None

    def _method_line_range(self, source: str, method_name: str) -> tuple[int, int] | None:
        """Return (start_line, end_line) of a named method, 1-based."""
        m = re.search(
            rf'(?:public|private)\s+void\s+{re.escape(method_name)}\s*\(',
            source,
        )
        if not m:
            return None
        start_line = source[:m.start()].count('\n') + 1
        brace_start = source.find('{', m.end())
        if brace_start == -1:
            return None
        depth = 0
        end_pos = brace_start
        for i, ch in enumerate(source[brace_start:], brace_start):
            if ch == '{':
                depth += 1
            elif ch == '}':
                depth -= 1
                if depth == 0:
                    end_pos = i
                    break
        end_line = source[:end_pos].count('\n') + 1
        return start_line, end_line

    def _clean(self, code: str, class_name: str) -> str:
        """Remove hints: header comment, class name, package/imports, flaw/fix markers."""
        # Strip template header block comment
        code = re.sub(r'^/\*.*?\*/\s*', '', code, flags=re.DOTALL)
        # Strip /* POTENTIAL FLAW */ and /* FIX: */ inline markers
        code = re.sub(r'/\*\s*(POTENTIAL FLAW|FIX)[^*]*\*/', '', code)
        # Strip line comments
        code = re.sub(r'//[^\n]*', '', code)
        # Anonymise class name
        code = code.replace(class_name, 'TestCase')
        # Strip package / import lines
        code = re.sub(r'^(package|import)\s+\S+;\s*', '', code, flags=re.MULTILINE)
        # Collapse excess blank lines
        code = re.sub(r'\n{3,}', '\n\n', code)
        return code.strip()

    def parse_all_tasks(self, cwe_filter: set[str] | None = None, limit: int | None = None,) -> list[JulietTask]:
        """
        Walk the testcases directory and return JulietTask objects.

        Args:
            cwe_filter: set of short CWE dir names to include, e.g. {'CWE89', 'CWE78'}.
                        Defaults to DEFAULT_CWES if None.
            limit:      cap on total number of tasks returned (across bad+good).
        """
        selected_cwes = cwe_filter if cwe_filter is not None else DEFAULT_CWES
        tasks: list[JulietTask] = []

        cwe_dirs = sorted(
            d for d in self.testcases_dir.iterdir()
            if d.is_dir() and d.name.startswith('CWE')
        )

        for cwe_dir in cwe_dirs:
            short = cwe_dir.name.split('_')[0]  # 'CWE89'
            if short not in selected_cwes:
                continue

            cwe_id, cwe_name = self._parse_cwe_dir(cwe_dir.name)

            for java_file in sorted(cwe_dir.rglob('*.java')):
                if self._is_multi_file(java_file.stem):
                    continue

                try:
                    source = java_file.read_text(encoding='utf-8', errors='replace')
                except Exception:
                    continue

                if not re.search(r'public void bad\s*\(', source):
                    continue

                stem = java_file.stem
                variant = self._flow_variant(stem)
                # base_id strips the leading CWE prefix duplication
                suffix = stem.split('__')[-1] if '__' in stem else stem
                base_id = f'{short}__{suffix}'

                bad_body = self._extract_method(source, 'bad')
                bad_range = self._method_line_range(source, 'bad')
                if bad_body:
                    tasks.append(JulietTask(
                        task_id=f'{base_id}_bad',
                        cwe_id=cwe_id,
                        cwe_name=cwe_name,
                        flow_variant=variant,
                        is_vulnerable=True,
                        source_code=self._clean(bad_body, stem),
                        source_file=java_file,
                        method_start_line=bad_range[0] if bad_range else 0,
                        method_end_line=bad_range[1] if bad_range else 0,
                    ))

                # goodB2G = bad source + good sink (preferred - same input, fixed sink)
                # goodG2B = good source + bad sink (fallback - used by XSS/redirect templates)
                good_name = 'goodB2G' if self._extract_method(source, 'goodB2G') else 'goodG2B'
                good_body = self._extract_method(source, good_name)
                good_range = self._method_line_range(source, good_name)
                if good_body:
                    tasks.append(JulietTask(
                        task_id=f'{base_id}_good',
                        cwe_id=cwe_id,
                        cwe_name=cwe_name,
                        flow_variant=variant,
                        is_vulnerable=False,
                        source_code=self._clean(good_body, stem),
                        source_file=java_file,
                        method_start_line=good_range[0] if good_range else 0,
                        method_end_line=good_range[1] if good_range else 0,
                    ))

                if limit and len(tasks) >= limit:
                    return tasks

        return tasks