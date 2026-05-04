"""Patched-study variant of llm_tester: stores vulnerable and patched findings in separate result files."""
import warnings
warnings.filterwarnings("ignore", message="Pydantic serializer warnings:*", category=UserWarning,)

import os
import sys
import re
import json
import time
import yaml
import argparse
import subprocess
import traceback
import pandas as pd
import openpyxl
from pathlib import Path
from dataclasses import dataclass
from dotenv import load_dotenv
from langchain_ollama import ChatOllama
from litellm import completion, Timeout, RateLimitError
from transformers import AutoTokenizer, AutoModelForCausalLM

from src.parsers import RealWorldCVEParser
from src.parsers.cwe_bench_parser import CWEBenchParser, load_source_code, load_patched_source_code
from src.testers.cache_mapper import CacheMapper

load_dotenv()

VALID_PROMPT_STRATEGIES = ['baseline', 'role', 'zs_cot', 'ape_cot', 'costar', 'dynamic']
VALID_CONTEXT_LEVELS = ['nc', 'sc', 'fc']

# CWE-1000 pillar classes
CWE_PILLAR_CLASSES = frozenset({
    "CWE-284", "CWE-435", "CWE-664", "CWE-682",
    "CWE-691", "CWE-693", "CWE-697", "CWE-703",
    "CWE-707", "CWE-710",
})

def _load_cwe_pillar_mapping() -> dict[str, list[str]]:
    """Load CWE → CWE-1000 pillar mapping from the CodeQL Excel file."""
    mapping_file = Path(__file__).resolve().parents[3] / 'datasets' / 'Real_world_vulnerability_dataset' / 'CWE_mapping' / 'CodeQL.xlsx'

    if not mapping_file.exists():
        return {}

    wb = openpyxl.load_workbook(mapping_file, read_only=True, data_only=True)
    ws = wb.active
    mapping: dict[str, list[str]] = {}
    for row in ws.iter_rows(min_row=2, max_col=2, values_only=True):
        cwe_raw, pillar_raw = row
        if not cwe_raw or not pillar_raw:
            continue
        cwe_id = str(cwe_raw).replace("\u2011", "-").replace("\u2010", "-").strip().upper()
        pillar_str = str(pillar_raw).replace("\uff0c", ",")
        pillars = [f"CWE-{int(p.strip())}" for p in pillar_str.split(",") if p.strip()]
        mapping.setdefault(cwe_id, [])
        for pillar in pillars:
            if pillar not in mapping[cwe_id]:
                mapping[cwe_id].append(pillar)
    wb.close()
    return mapping

# Module-level singleton — loaded once
_CWE_PILLAR_MAP: dict[str, list[str]] | None = None

def _get_cwe_pillar_map() -> dict[str, list[str]]:
    global _CWE_PILLAR_MAP
    if _CWE_PILLAR_MAP is None:
        _CWE_PILLAR_MAP = _load_cwe_pillar_mapping()
    return _CWE_PILLAR_MAP

def _normalize_cwe(cwe: str) -> str:
    """Normalize a CWE string: strip description suffix, spaces, leading zeros."""
    cwe = cwe.strip().upper().replace("\u2011", "-").replace("\u2010", "-")
    # Handle "CWE-502: Deserialization of Untrusted Data" → "CWE-502"
    if ':' in cwe:
        cwe = cwe.split(':')[0].strip()
    cwe = cwe.replace(' ', '')
    # Strip leading zeros: CWE-022 → CWE-22, CWE-078 → CWE-78
    if cwe.startswith('CWE-'):
        try:
            cwe = f'CWE-{int(cwe[4:])}'
        except ValueError:
            pass
    return cwe

def _map_to_pillars(cwe: str) -> set[str]:
    """Map a CWE to its CWE-1000 pillar class(es). Returns original if unmapped."""
    cwe = _normalize_cwe(cwe)
    if cwe in CWE_PILLAR_CLASSES:
        return {cwe}
    mapping = _get_cwe_pillar_map()
    if cwe in mapping:
        return set(mapping[cwe])
    return {cwe}

@dataclass
class LLMFinding:
    """LLM's analysis of a code snippet"""
    cve_id: str
    project_name: str
    cwe: str
    method_num: int
    version: str
    detected: bool
    detected_cwe: str | None
    confidence: str
    confidence_score: int | None
    reasoning: str
    response_time: float
    file_path: str = ''
    method_name: str = ''
    context_used: str = 'nc'

class LLMRealWorldTester:
    def __init__(self, model_name: str, model_config: dict, prompt_strategy: str = None, context_level: str = 'nc'):
        self.model_name = model_name
        self.model_config = model_config
        self.model_id = self._get_model_id()
        self.is_local = True if self.model_id.get('type').lower() in ['ollama', 'huggingface'] else False
        self.prompt_strategy = prompt_strategy
        self.context_level = context_level

        if prompt_strategy and prompt_strategy not in VALID_PROMPT_STRATEGIES:
            raise ValueError(f"Unknown prompt strategy '{prompt_strategy}'. Valid: {VALID_PROMPT_STRATEGIES}")
        if context_level not in VALID_CONTEXT_LEVELS:
            raise ValueError(f"Unknown context level '{context_level}'. Valid: {VALID_CONTEXT_LEVELS}")

    def _get_model_id(self) -> dict:
        model = self.model_config.get('models', {}).get(self.model_name)
        if not model:
            raise ValueError(f"Model '{self.model_name}' not found in llm_info.yaml")
        return model

    def _build_finding(self, cve_id: str, project_name: str, cwe: str, method_num: int, version: str, response_text: str, start_time: float,
                       file_path: str = '', method_name: str = '') -> LLMFinding:
        response_time = time.time() - start_time
        parsed = self.parse_response(response_text)
        return LLMFinding(
            cve_id=cve_id,
            project_name=project_name,
            cwe=cwe,
            method_num=method_num,
            version=version,
            detected=parsed['has_vulnerability'],
            detected_cwe=parsed['cwe_class'],
            confidence=parsed['confidence'],
            confidence_score=parsed['confidence_score'],
            reasoning=parsed['reasoning'],
            response_time=response_time,
            file_path=file_path,
            method_name=method_name
        )

    def _assemble_code(self, code: str, file_path: str, method_name: str) -> str:
        """Assemble the code input based on context level."""
        if self.context_level == 'sc':
            metadata = ''
            if file_path:
                metadata += f"// File: {file_path}\n"
            else:
                raise ValueError("File path is required for 'sc' (some context) level")
            if method_name:
                metadata += f"// Method: {method_name}\n"
            else:
                raise ValueError("Method name is required for 'sc' (some context) level")
            return metadata + code
        # NC and FC: return code as-is (FC caller passes full file content)
        return code

    def create_prompt(self, code: str, cve_id: str, file_path: str, method_name: str) -> str:
        """
        Build prompt using selected strategy and context level.
        If prompt_strategy is None, uses the original real_world_prompt.
        """
        if self.prompt_strategy is None:
            # Original behavior
            if self.model_config.get('real_world_prompt') is None:
                raise ValueError("Real-world prompt not defined in llm_info.yaml")
            prompt = self.model_config.get('real_world_prompt', '')
            return prompt.format(cve_id=cve_id, code=code, file_path=file_path, method_name=method_name)

        assembled_code = self._assemble_code(code, file_path, method_name)

        if self.prompt_strategy == 'dynamic':
            # Return prediction prompt for the first step
            template = self.model_config.get('prompt_dynamic_predict', '')
            return template.format(code=assembled_code)

        prompt_key = f'prompt_{self.prompt_strategy}'
        template = self.model_config.get(prompt_key, '')
        if not template:
            raise ValueError(f"Prompt '{prompt_key}' not found in config")
        return template.format(code=assembled_code)

    def _create_dynamic_analysis_prompt(self, code: str, prediction: str, file_path: str, method_name: str) -> str:
        """Build second-step dynamic analysis prompt with prediction hint."""
        if not file_path or not method_name:
            raise ValueError("File path and method name are required for dynamic analysis prompt")
        assembled_code = self._assemble_code(code, file_path, method_name)
        template = self.model_config.get('prompt_dynamic_analyze', '')
        return template.format(code=assembled_code, prediction=prediction)

    def _call_llm(self, prompt: str) -> str:
        """Call the LLM and return the raw response text."""
        if self.model_id.get('type') == 'RITS':
            api_params = {
                'model': self.model_id.get('id'),
                'messages': [{'role': 'user', 'content': prompt}],
                'max_tokens': 600,
                'temperature': 0,
                'api_base': self.model_config.get('models', {}).get(self.model_name, {}).get('api_base', None),
                'extra_headers': {
                    'RITS_API_KEY': os.getenv('RITS_API_KEY')
                }
            }
            response = completion(**api_params)
            return response.choices[0].message.content
        elif self.model_id.get('type') == 'Ollama':
            llm = ChatOllama(model=self.model_id.get('id'), temperature=0)
            return llm.invoke(prompt).content
        elif self.model_id.get('type') == 'HuggingFace':
            tokenizer = AutoTokenizer.from_pretrained(self.model_id.get('id'), trust_remote_code=True)
            model = AutoModelForCausalLM.from_pretrained(self.model_id.get('id'), trust_remote_code=True)
            inputs = tokenizer(prompt, return_tensors="pt")
            outputs = model.generate(**inputs, max_new_tokens=600)
            return tokenizer.decode(outputs[0], skip_special_tokens=True)
        else:
            api_params = {
                'model': self.model_id.get('id'),
                'messages': [{'role': 'user', 'content': prompt}],
                'max_tokens': 600,
                'temperature': 0
            }
            response = completion(**api_params)
            return response.choices[0].message.content

    def repair_json(self, text: str) -> str:
        # Replace unescaped newlines inside strings
        repaired = []
        in_string = False
        escape = False

        for ch in text:
            if ch == '"' and not escape:
                in_string = not in_string
            if ch == '\n' and in_string:
                repaired.append('\\n')
            else:
                repaired.append(ch)
            escape = (ch == '\\' and not escape)

        return ''.join(repaired)

    def parse_response(self, response_text: str) -> dict:
        if not response_text:
            print("No response to parse. Using default values.")
            return {
                'has_vulnerability': False,
                'cwe_class': None,
                'confidence': 'low',
                'confidence_score': None,
                'reasoning': 'No response from model'
            }

        try:
            # Method 1: Clean JSON extraction
            text = response_text.strip()

            # Remove markdown code blocks
            if '```json' in text:
                text = text.split('```json')[1].split('```')[0].strip()
            elif '```' in text:
                parts = text.split('```')
                for part in parts:
                    if '{' in part and '}' in part:
                        text = part.strip()
                        break

            # Method 2: Regex extraction
            json_match = re.search(r'\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}', text, re.DOTALL)
            if json_match:
                text = json_match.group(0)

            # Method 3: Brace counting
            if not text.startswith('{'):
                lines = text.split('\n')
                start_idx = -1
                brace_count = 0

                for i, line in enumerate(lines):
                    if '{' in line and start_idx == -1:
                        start_idx = i

                    if start_idx != -1:
                        brace_count += line.count('{') - line.count('}')
                        if brace_count == 0:
                            text = '\n'.join(lines[start_idx:i+1])
                            break

            # Parse JSON
            text = self.repair_json(text)
            result = json.loads(text)

            # Parse confidence_score, clamp to 0-10
            raw_score = result.get('confidence_score')
            if raw_score is not None:
                try:
                    raw_score = int(raw_score)
                    raw_score = max(0, min(10, raw_score))
                except (ValueError, TypeError):
                    raw_score = None

            return {
                'has_vulnerability': result.get('has_vulnerability', False),
                'cwe_class': result.get('cwe_class'),
                'confidence': result.get('confidence', 'medium'),
                'confidence_score': raw_score,
                'reasoning': result.get('reasoning', '')
            }

        except Exception as e:
            # Fallback: keyword detection + regex CWE extraction
            has_vuln = any(word in response_text.lower()
                          for word in ['vulnerability', 'vulnerable', 'injection',
                                     'xss', 'insecure', 'unsafe', 'flaw'])

            # Extract CWE class with regex
            cwe_match = re.search(r'CWE[-\s]?(\d+)', response_text, re.IGNORECASE)
            cwe_class = f"CWE-{cwe_match.group(1)}" if cwe_match else None

            return {
                'has_vulnerability': has_vuln,
                'cwe_class': cwe_class,
                'confidence': 'low',
                'confidence_score': None,
                'reasoning': 'Failed to parse structured response'
            }

    def analyze_code(self, code: str, cve_id: str, project_name: str, cwe: str, method_num: int, version: str,
                 file_path: str, method_name: str) -> LLMFinding:
        """
        Analyze a single test case with the LLM.
        For 'dynamic' strategy, makes two LLM calls (prediction + analysis).
        """
        start_time = time.time()

        try:
            prompt = self.create_prompt(code=code, cve_id=cve_id, file_path=file_path, method_name=method_name)

            if self.prompt_strategy == 'dynamic':
                # Step 1: Prediction pass
                prediction_text = self._call_llm(prompt)
                # Step 2: Analysis pass with prediction hint
                analysis_prompt = self._create_dynamic_analysis_prompt(
                    code=code, prediction=prediction_text,
                    file_path=file_path, method_name=method_name
                )
                response_text = self._call_llm(analysis_prompt)
            else:
                response_text = self._call_llm(prompt)

            return self._build_finding(cve_id, project_name, cwe, method_num, version, response_text, start_time,
                                       file_path=file_path, method_name=method_name)

        except Timeout as e:
            print(f"Timeout for {cve_id}")
            return LLMFinding(
                cve_id=cve_id,
                project_name="ERROR",
                cwe="UNKNOWN",
                method_num=0,
                version="ERROR",
                detected=False,
                detected_cwe=None,
                confidence='error',
                confidence_score=None,
                reasoning='Timeout',
                response_time=time.time() - start_time,
                file_path=file_path,
                method_name=method_name
            )
        except RateLimitError as e:
            print(f"Rate limit exceeded, waiting 60s...")
            time.sleep(60)
            return self.analyze_code(code, cve_id, project_name, cwe, method_num, version, file_path, method_name)
        except Exception as e:
            print(f"Error analyzing {cve_id}")
            print(f"{type(e).__name__}: {e}")
            return LLMFinding(
                cve_id=cve_id,
                project_name="ERROR",
                cwe="UNKNOWN",
                method_num=0,
                version="ERROR",
                detected=False,
                detected_cwe=None,
                confidence='error',
                confidence_score=None,
                reasoning='Error',
                response_time=time.time() - start_time,
                file_path=file_path,
                method_name=method_name
            )

class LLMRealWorldBenchmarkTester:
    def __init__(self, dataset_path: str, project_head: Path,
                 prompt_strategy: str = None, context_level: str = 'nc'):
        self.parser = RealWorldCVEParser(dataset_path)
        self.cve_cwe_mapping = self.load_cve_mapping(dataset_path)
        self.analysis_state = False
        self.prompt_strategy = prompt_strategy
        self.context_level = context_level
        self.results_path = self._find_results_path(project_head)
        self.patched_results_path = self._find_patched_results_path(project_head)
        self.dataset_path = Path(dataset_path)

        # CacheMapper for FC mode - maps CVEs to repo paths + git tags
        repos_dir = project_head / "datasets" / "get_repos" / "repositories"
        cache_dir = project_head / "datasets" / "get_repos" / "compiled_jars_cache"
        ready_csv = project_head / "datasets" / "get_repos" / "ready_to_test.csv"
        if repos_dir.exists() and ready_csv.exists():
            self.cache_mapper = CacheMapper(cache_dir, repos_dir, ready_csv)
        else:
            print("Warning: CacheMapper not initialized - full context (FC) mode will not work without repository data")
            self.cache_mapper = None

    def _find_results_path(self, directory: Path) -> Path:
        """Determine results path based on model type"""
        results_path = directory / "results" / "llm" / "prompt_study" / (self.prompt_strategy or "original") / self.context_level
        results_path.mkdir(parents=True, exist_ok=True)
        return results_path

    def _find_patched_results_path(self, directory: Path) -> Path:
        """Determine patched results path — separate from vulnerable results."""
        results_path = directory / "results" / "llm" / "prompt_study" / (self.prompt_strategy or "original") / self.context_level
        results_path.mkdir(parents=True, exist_ok=True)
        return results_path

    def _result_filename(self, model_name: str) -> str:
        """Build result filename based on strategy/context configuration."""
        if self.prompt_strategy:
            return f"{model_name}_{self.prompt_strategy}_{self.context_level}_real_world_results.json"
        return f"{model_name}_real_world_results.json"

    def _patched_result_filename(self, model_name: str) -> str:
        """Build patched result filename."""
        if self.prompt_strategy:
            return f"{model_name}_{self.prompt_strategy}_{self.context_level}_real_world_patched_results.json"
        return f"{model_name}_real_world_patched_results.json"

    def _resolve_git_tag(self, repo_path: Path, csv_tag: str) -> str | None:
        """
        Resolve a CSV git tag to an actual tag in the repo.
        Uses the same fallback approach as BaseTester._test_version().
        """
        # Try the tag directly
        result = subprocess.run(
            ['git', 'rev-parse', '--verify', f'refs/tags/{csv_tag}'],
            cwd=repo_path, capture_output=True, text=True, timeout=5,
        )
        if result.returncode == 0:
            return csv_tag

        # Fallback: grep for the version suffix (last '-' segment)
        version_suffix = csv_tag.split('-')[-1]
        result = subprocess.run(
            f"git tag | grep -i '{version_suffix}' | head -n 1",
            cwd=repo_path, capture_output=True, text=True, shell=True, timeout=5,
        )
        resolved = result.stdout.strip()
        if resolved:
            return resolved

        return None

    def _read_full_file(self, cve_info, method, version: str = 'vulnerable') -> str | None:
        """
        Read the full source file for FC (full context) mode.

        Uses CacheMapper to locate the repo, then `git show {tag}:{path}`
        to read the file at the correct version without a destructive checkout.
        """
        if not self.cache_mapper or not method.file_path:
            return None

        artifacts = self.cache_mapper.get_compiled_artifacts(cve_info)
        art = artifacts.get(version)
        if not art or not art.has_repo:
            return None

        repo_path = art.repo_path
        git_tag = self._resolve_git_tag(repo_path, art.git_tag)
        if not git_tag:
            return None

        try:
            result = subprocess.run(
                ['git', 'show', f'{git_tag}:{method.file_path}'],
                cwd=repo_path,
                capture_output=True,
                text=True,
                timeout=10,
            )
            if result.returncode == 0 and result.stdout.strip():
                return result.stdout
        except Exception:
            pass

        return None

    def load_cve_mapping(self, dataset_path: str) -> dict[str, str]:
        """Load CVE -> CWE-1000 class mapping"""
        mapping_file = Path(dataset_path) / "cve_to_class_official.json"

        if mapping_file.exists():
            with open(mapping_file) as f:
                return json.load(f)

        print("cve_to_class_official.json not found")
        return {}

    def load_cached_results(self, model_name: str) -> dict[str, dict]:
        result_file = self.results_path / self._result_filename(model_name)
        if not result_file.exists():
            return {}

        with open(result_file, 'r') as f:
            data = json.load(f)

        return {r['cve_id']: r for r in data.get('results', [])}

    def load_cached_patched_results(self, model_name: str) -> dict[str, dict]:
        result_file = self.patched_results_path / self._patched_result_filename(model_name)
        if not result_file.exists():
            return {}

        with open(result_file, 'r') as f:
            data = json.load(f)

        return {r['cve_id']: r for r in data.get('results', [])}

    def test_llm(self, llm_tester: LLMRealWorldTester, limit: int | None) -> tuple[list[dict], list[dict]]:
        """
        Test LLM on CVE dataset.
        Stores both vulnerable and patched findings.

        Returns:
            (vulnerable_results, patched_results)
        """
        self.analysis_state = False
        cves = self.parser.parse_all_cves(limit=limit, verbose=False)

        strategy_label = f" | Strategy: {llm_tester.prompt_strategy or 'original'} | Context: {llm_tester.context_level}"
        print(f"TESTING {llm_tester.model_name.upper()} ON REAL-WORLD CVES{strategy_label}")
        print(f"Total CVEs: {len(cves)}")

        cached_results = self.load_cached_results(llm_tester.model_name)
        cached_patched = self.load_cached_patched_results(llm_tester.model_name)

        results_cache = []
        patched_results_cache = []
        results = []
        patched_results = []

        try:
            for idx, cve_info in enumerate(cves):
                expected_cwe = self.cve_cwe_mapping.get(cve_info.cve_id)

                # Check if both vulnerable and patched results are cached
                vuln_cached = cve_info.cve_id in cached_results
                patch_cached = cve_info.cve_id in cached_patched

                if vuln_cached and patch_cached:
                    cached = cached_results[cve_info.cve_id]
                    cached_patch = cached_patched[cve_info.cve_id]

                    method_findings = cached.get('method_findings', [])
                    patched_findings_cached = cached_patch.get('method_findings', [])

                    has_vuln_data = method_findings and all('detected' in mf for mf in method_findings)
                    has_patch_data = patched_findings_cached and all('detected' in mf for mf in patched_findings_cached)
                    has_errors = (
                        any(mf.get('confidence') == 'error' for mf in method_findings) or
                        any(mf.get('confidence') == 'error' for mf in patched_findings_cached)
                    )
                    # Check completeness: cached findings should cover all methods
                    vuln_complete = len(method_findings) == len(cve_info.vulnerable_methods)
                    patch_complete = len(patched_findings_cached) == len(cve_info.patched_methods)
                    # Check schema: required fields must be present in all findings
                    required_fields = {'file_path', 'method_name', 'confidence_score'}
                    schema_ok = (
                        all(required_fields <= mf.keys() for mf in method_findings) and
                        all(required_fields <= mf.keys() for mf in patched_findings_cached)
                    )

                    if has_vuln_data and has_patch_data and not has_errors and vuln_complete and patch_complete and schema_ok:
                        print(f"[{idx+1}/{len(cves)}] {cve_info.cve_id} ({cve_info.project_name})...", end=' ')
                        print("Cached *")
                        results.append(cached)
                        patched_results.append(cached_patch)
                        continue

                if not expected_cwe:
                    print(f"[{idx+1}/{len(cves)}] {cve_info.cve_id} - No expected CWE mapping")
                    continue

                print(f"[{idx+1}/{len(cves)}] {cve_info.cve_id} ({cve_info.project_name})...", end=' ')

                # Analyze each vulnerable method
                sf_a = False
                sf_c = False
                sm_a = False
                sm_c = False

                method_findings = []
                patched_findings = []
                total_time = 0
                patched_total_time = 0

                # Analyze ALL vulnerable methods
                for mi, method in enumerate(cve_info.vulnerable_methods):
                    if self.context_level == 'fc':
                        full_file = self._read_full_file(cve_info, method, version='vulnerable')
                        if full_file is None:
                            # FC mode: skip method entirely — no fallback to snippet
                            finding = LLMFinding(
                                cve_id=cve_info.cve_id,
                                project_name=cve_info.project_name,
                                cwe=expected_cwe,
                                method_num=mi + 1,
                                version='vulnerable',
                                detected=False,
                                detected_cwe=None,
                                confidence='skipped',
                                confidence_score=None,
                                reasoning='FC mode: full file unavailable',
                                response_time=0.0,
                                file_path=method.file_path,
                                method_name=method.method_name,
                                context_used='skipped',
                            )
                            method_findings.append(finding)
                            continue
                        code_to_analyze = full_file
                    else:
                        code_to_analyze = method.source_code

                    finding = llm_tester.analyze_code(
                        code=code_to_analyze,
                        cve_id=cve_info.cve_id,
                        project_name=cve_info.project_name,
                        cwe=expected_cwe,
                        method_num=mi + 1,
                        version="vulnerable",
                        file_path=method.file_path,
                        method_name=method.method_name
                    )
                    if self.context_level == 'fc':
                        finding.context_used = 'fc'
                    self.analysis_state = True

                    method_findings.append(finding)
                    total_time += finding.response_time

                    if finding.detected:
                        sf_a = True
                        if self.cwe_matches(finding.detected_cwe, expected_cwe):
                            sf_c = True
                        sm_a = True
                        if self.cwe_matches(finding.detected_cwe, expected_cwe):
                            sm_c = True

                    time.sleep(0.5)

                # Analyze ALL patched methods (independent of vulnerable indices)
                for mi, method in enumerate(cve_info.patched_methods):
                    if self.context_level == 'fc':
                        full_file = self._read_full_file(cve_info, method, version='patched')
                        if full_file is None:
                            # FC mode: skip method entirely — no fallback to snippet
                            finding = LLMFinding(
                                cve_id=cve_info.cve_id,
                                project_name=cve_info.project_name,
                                cwe=expected_cwe,
                                method_num=mi + 1,
                                version='patched',
                                detected=False,
                                detected_cwe=None,
                                confidence='skipped',
                                confidence_score=None,
                                reasoning='FC mode: full file unavailable',
                                response_time=0.0,
                                file_path=method.file_path,
                                method_name=method.method_name,
                                context_used='skipped',
                            )
                            patched_findings.append(finding)
                            continue
                        code_to_analyze = full_file
                    else:
                        code_to_analyze = method.source_code

                    finding = llm_tester.analyze_code(
                        code=code_to_analyze,
                        cve_id=cve_info.cve_id,
                        project_name=cve_info.project_name,
                        cwe=expected_cwe,
                        method_num=mi + 1,
                        version="patched",
                        file_path=method.file_path,
                        method_name=method.method_name
                    )
                    if self.context_level == 'fc':
                        finding.context_used = 'fc'
                    self.analysis_state = True

                    patched_findings.append(finding)
                    patched_total_time += finding.response_time

                    time.sleep(0.5)

                # Check if LLM still detects vulnerability in patched code
                detected_in_patched = any(f.detected for f in patched_findings)

                # Store vulnerable result (same format as original)
                result = {
                    'cve_id': cve_info.cve_id,
                    'project_name': cve_info.project_name,
                    'expected_cwe': expected_cwe,
                    'num_methods': len(cve_info.vulnerable_methods),
                    'sf_a': sf_a,
                    'sf_c': sf_c,
                    'sm_a': sm_a,
                    'sm_c': sm_c,
                    'detected_in_patched': detected_in_patched,
                    'method_findings': [
                        {
                            'method_num': f.method_num,
                            'file_path': f.file_path,
                            'method_name': f.method_name,
                            'detected': f.detected,
                            'cwe': f.detected_cwe,
                            'confidence': f.confidence,
                            'confidence_score': f.confidence_score,
                            'reasoning': f.reasoning,
                            'time': f.response_time,
                            'context_used': f.context_used
                        }
                        for f in method_findings
                    ],
                    'total_time': total_time
                }
                results.append(result)

                # Store patched result (same finding format as vulnerable)
                patched_result = {
                    'cve_id': cve_info.cve_id,
                    'project_name': cve_info.project_name,
                    'expected_cwe': expected_cwe,
                    'num_methods': len(cve_info.patched_methods),
                    'detected_in_patched': detected_in_patched,
                    'method_findings': [
                        {
                            'method_num': f.method_num,
                            'file_path': f.file_path,
                            'method_name': f.method_name,
                            'detected': f.detected,
                            'cwe': f.detected_cwe,
                            'confidence': f.confidence,
                            'confidence_score': f.confidence_score,
                            'reasoning': f.reasoning,
                            'time': f.response_time,
                            'context_used': f.context_used
                        }
                        for f in patched_findings
                    ],
                    'total_time': patched_total_time
                }
                patched_results.append(patched_result)

                # Print result
                status = "✓ SM-C" if sm_c else ("✓ SM-A" if sm_a else "✗ Missed")
                patch_status = "FP" if detected_in_patched else "clean"
                print(f"{status} | patched: {patch_status} ({total_time:.1f}s)")

                # Save results every 30 tests
                if (idx + 1) % 30 == 0:
                    print(f"\nProcessed {idx + 1} tests, saving results...")
                    results_cache.extend(results)
                    patched_results_cache.extend(patched_results)
                    metrics = self.calculate_metrics(results_cache)
                    patched_metrics = self.calculate_patched_metrics(patched_results_cache)
                    self.save_results(llm_tester.model_name, llm_tester.model_id.get('id'), results_cache, metrics)
                    self.save_patched_results(llm_tester.model_name, llm_tester.model_id.get('id'), patched_results_cache, patched_metrics)
                    results = []
                    patched_results = []

                # Rate limiting
                if llm_tester.is_local:
                    time.sleep(0.5) # Brief pause for local models
                else:
                    if (idx + 1) % 20 == 0:
                        print(f"\nPausing 10s to avoid rate limits...\n")
                        time.sleep(10)

        except KeyboardInterrupt:
            print("\nTesting interrupted...")
            if results:
                results_cache.extend(results)
            if patched_results:
                patched_results_cache.extend(patched_results)

            if results_cache:
                metrics = self.calculate_metrics(results_cache)
                self.save_results(llm_tester.model_name, llm_tester.model_id.get('id'), results_cache, metrics)
            if patched_results_cache:
                patched_metrics = self.calculate_patched_metrics(patched_results_cache)
                self.save_patched_results(llm_tester.model_name, llm_tester.model_id.get('id'), patched_results_cache, patched_metrics)

            return results_cache, patched_results_cache

        if results:
            results_cache.extend(results)
        if patched_results:
            patched_results_cache.extend(patched_results)

        if results_cache:
            metrics = self.calculate_metrics(results_cache)
            self.save_results(llm_tester.model_name, llm_tester.model_id.get('id'), results_cache, metrics)
        if patched_results_cache:
            patched_metrics = self.calculate_patched_metrics(patched_results_cache)
            self.save_patched_results(llm_tester.model_name, llm_tester.model_id.get('id'), patched_results_cache, patched_metrics)

        return results_cache, patched_results_cache

    @staticmethod
    def cwe_matches(detected: str | None, expected: str) -> bool:
        """Check if detected CWE matches expected, mapping leaf CWEs to CWE-1000 pillars."""
        if not detected or not expected:
            return False

        # Parse expected into pillar set
        expected_set = set()
        for e in expected.split(','):
            expected_set.add(_normalize_cwe(e))

        # Parse detected — check direct normalized match first, then pillar mapping
        detected_items = [d.strip() for d in detected.split(',') if d.strip()]
        for d in detected_items:
            if _normalize_cwe(d) in expected_set:
                return True
            pillars = _map_to_pillars(d)
            if pillars & expected_set:
                return True

        return False

    def calculate_metrics(self, results: list[dict]) -> dict:
        """Calculate metrics matching paper's format"""
        total = len(results)

        sf_a = sum(1 for r in results if r['sf_a'])
        sf_c = sum(1 for r in results if r['sf_c'])
        sm_a = sum(1 for r in results if r['sm_a'])
        sm_c = sum(1 for r in results if r['sm_c'])

        # Calculate CVE_Rpatch correctly
        # Only count FPs for CVEs that were detected in vulnerable version
        cves_detected_in_vulnerable = [r for r in results if r['sm_c']]

        if cves_detected_in_vulnerable:
            false_positives = sum(1 for r in cves_detected_in_vulnerable
                                if r.get('detected_in_patched', False))
            cve_r_patch = (false_positives / len(cves_detected_in_vulnerable)) * 100
        else:
            false_positives = 0
            cve_r_patch = 0.0

        # Average time
        avg_time = sum(r.get('total_time', 0) for r in results) / total if total > 0 else 0

        return {
            'tool': 'LLM',
            'total_cves': total,
            'sf_a': {'detected': sf_a, 'rate': (sf_a/total)*100 if total > 0 else 0},
            'sf_c': {'detected': sf_c, 'rate': (sf_c/total)*100 if total > 0 else 0},
            'sm_a': {'detected': sm_a, 'rate': (sm_a/total)*100 if total > 0 else 0},
            'sm_c': {'detected': sm_c, 'rate': (sm_c/total)*100 if total > 0 else 0},
            'cve_r_percent': (sm_c/total)*100 if total > 0 else 0,
            'cve_r_patch': cve_r_patch,
            'false_positives': false_positives,
            'avg_scan_time': avg_time
        }

    def calculate_patched_metrics(self, patched_results: list[dict]) -> dict:
        """Calculate metrics for patched code (false positive analysis)."""
        total = len(patched_results)
        total_methods = sum(len(r.get('method_findings', [])) for r in patched_results)

        # CVE-level: how many CVEs still have a detection in patched code
        cves_with_detection = sum(1 for r in patched_results if r.get('detected_in_patched', False))

        # Method-level: how many patched methods are still flagged
        methods_detected = sum(
            1 for r in patched_results
            for mf in r.get('method_findings', [])
            if mf.get('detected', False)
        )

        avg_time = sum(r.get('total_time', 0) for r in patched_results) / total if total > 0 else 0

        return {
            'tool': 'LLM',
            'total_cves': total,
            'total_patched_methods': total_methods,
            'cves_with_fp': cves_with_detection,
            'cve_fp_rate': (cves_with_detection / total) * 100 if total > 0 else 0,
            'methods_detected': methods_detected,
            'method_fp_rate': (methods_detected / total_methods) * 100 if total_methods > 0 else 0,
            'avg_scan_time': avg_time
        }

    def print_summary(self, metrics: dict, patched_metrics: dict = None):
        """Print summary table"""
        print(f"\nSUMMARY (Vulnerable)\n")

        print(f"Total CVEs:      {metrics['total_cves']}")
        print(f"SM-C (primary):  {metrics['sm_c']['detected']}/{metrics['total_cves']} ({metrics['sm_c']['rate']:.2f}%)")
        print(f"SM-A:            {metrics['sm_a']['detected']}/{metrics['total_cves']} ({metrics['sm_a']['rate']:.2f}%)")
        print(f"SF-C:            {metrics['sf_c']['detected']}/{metrics['total_cves']} ({metrics['sf_c']['rate']:.2f}%)")
        print(f"SF-A:            {metrics['sf_a']['detected']}/{metrics['total_cves']} ({metrics['sf_a']['rate']:.2f}%)")
        print(f"Avg time/CVE:    {metrics['avg_scan_time']:.2f}s")

        if patched_metrics:
            print(f"\nSUMMARY (Patched)\n")
            print(f"Total CVEs:         {patched_metrics['total_cves']}")
            print(f"Total methods:      {patched_metrics['total_patched_methods']}")
            print(f"CVEs with FP:       {patched_metrics['cves_with_fp']}/{patched_metrics['total_cves']} ({patched_metrics['cve_fp_rate']:.2f}%)")
            print(f"Methods flagged:    {patched_metrics['methods_detected']}/{patched_metrics['total_patched_methods']} ({patched_metrics['method_fp_rate']:.2f}%)")
            print(f"Avg time/CVE:       {patched_metrics['avg_scan_time']:.2f}s")

    def save_results(self, model_name: str, model_id: str, results: list[dict], metrics: dict, output_dir: Path = None):
        if output_dir is None:
            output_dir = self.results_path

        output_file = output_dir / self._result_filename(model_name)

        if output_file.exists():
            with open(output_file, 'r') as f:
                existing = json.load(f)
                existing_results = {r['cve_id']: r for r in existing['results']}
        else:
            existing_results = {}

        for r in results:
            existing_results[r['cve_id']] = r

        sorted_results = sorted(
            existing_results.values(),
            key=lambda r: r['cve_id']
        )

        output_data = {
            'model': model_name,
            'model_id': model_id,
            'prompt_strategy': self.prompt_strategy,
            'context_level': self.context_level,
            'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
            'metrics': metrics,
            'results': sorted_results
        }

        if self.analysis_state:
            with open(output_file, 'w') as f:
                json.dump(output_data, f, indent=2)
            print(f"\nResults saved to: {output_file}")
        else:
            print(f"\nResults not updated. Results saved: {output_file}")

    def save_patched_results(self, model_name: str, model_id: str, patched_results: list[dict], patched_metrics: dict):
        """Save patched findings to a separate file."""
        output_file = self.patched_results_path / self._patched_result_filename(model_name)

        if output_file.exists():
            with open(output_file, 'r') as f:
                existing = json.load(f)
                existing_results = {r['cve_id']: r for r in existing['results']}
        else:
            existing_results = {}

        for r in patched_results:
            existing_results[r['cve_id']] = r

        sorted_results = sorted(
            existing_results.values(),
            key=lambda r: r['cve_id']
        )

        output_data = {
            'model': model_name,
            'model_id': model_id,
            'prompt_strategy': self.prompt_strategy,
            'context_level': self.context_level,
            'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
            'metrics': patched_metrics,
            'results': sorted_results
        }

        if self.analysis_state:
            with open(output_file, 'w') as f:
                json.dump(output_data, f, indent=2)
            print(f"Patched results saved to: {output_file}")
        else:
            print(f"Patched results not updated: {output_file}")

class LLMCWEBenchPatchedBenchmarkTester(LLMRealWorldBenchmarkTester):
    """Patched-study tester for CWE-Bench-Java. Reuses all evaluation/save logic;
    overrides parser, results path, and test loop to fetch code from git."""

    def __init__(self, cwe_bench_root: str, project_head: Path,
                 prompt_strategy: str = None, context_level: str = 'nc'):
        self.parser = CWEBenchParser(cwe_bench_root)
        self.cve_cwe_mapping = {}
        self.analysis_state = False
        self.prompt_strategy = prompt_strategy
        self.context_level = context_level
        self.results_path = self._find_results_path(project_head)
        self.patched_results_path = self.results_path
        self.cache_mapper = None

    def _find_results_path(self, directory: Path) -> Path:
        p = directory / "results" / "llm" / "cwe_bench"
        p.mkdir(parents=True, exist_ok=True)
        return p

    def _result_filename(self, model_name: str) -> str:
        if self.prompt_strategy:
            return f"{model_name}_{self.prompt_strategy}_{self.context_level}_cwe_bench_results.json"
        return f"{model_name}_cwe_bench_results.json"

    def _patched_result_filename(self, model_name: str) -> str:
        if self.prompt_strategy:
            return f"{model_name}_{self.prompt_strategy}_{self.context_level}_cwe_bench_patched_results.json"
        return f"{model_name}_cwe_bench_patched_results.json"

    def test_llm(self, llm_tester: LLMRealWorldTester, limit: int | None) -> tuple[list[dict], list[dict]]:
        self.analysis_state = False
        cves = self.parser.parse_all_cves(limit=limit)

        strategy_label = f" | Strategy: {llm_tester.prompt_strategy or 'original'} | Context: {llm_tester.context_level}"
        print(f"TESTING {llm_tester.model_name.upper()} ON CWE-BENCH-JAVA (PATCHED STUDY){strategy_label}")
        print(f"Total CVEs: {len(cves)}")

        cached_results = self.load_cached_results(llm_tester.model_name)
        cached_patched = self.load_cached_patched_results(llm_tester.model_name)

        results_cache, patched_results_cache = [], []
        results, patched_results = [], []

        try:
            for idx, cve_info in enumerate(cves):
                expected_cwe = cve_info.cwe_id

                # Resume check
                if cve_info.cve_id in cached_results and cve_info.cve_id in cached_patched:
                    cached = cached_results[cve_info.cve_id]
                    cached_patch = cached_patched[cve_info.cve_id]
                    mf = cached.get('method_findings', [])
                    pmf = cached_patch.get('method_findings', [])
                    has_errors = (
                        any(f.get('confidence') == 'error' for f in mf) or
                        any(f.get('confidence') == 'error' for f in pmf)
                    )
                    if mf and pmf and not has_errors:
                        print(f"[{idx+1}/{len(cves)}] {cve_info.cve_id} ({cve_info.project_slug})... Cached *")
                        results.append(cached)
                        patched_results.append(cached_patch)
                        continue

                # Load vulnerable source from buggy commit
                load_source_code(cve_info)
                # Load patched source from fix commit
                patched_pairs = load_patched_source_code(cve_info)

                print(f"[{idx+1}/{len(cves)}] {cve_info.cve_id} ({cve_info.project_slug})...", end=' ')

                sf_a = sf_c = sm_a = sm_c = False
                method_findings, patched_findings = [], []
                total_time = patched_total_time = 0

                # Vulnerable methods
                for mi, method in enumerate(cve_info.vulnerable_methods):
                    if method.source_code is None:
                        continue
                    finding = llm_tester.analyze_code(
                        code=method.source_code,
                        cve_id=cve_info.cve_id,
                        project_name=cve_info.project_slug,
                        cwe=expected_cwe,
                        method_num=mi + 1,
                        version="vulnerable",
                        file_path=method.file_path,
                        method_name=method.method_name,
                    )
                    self.analysis_state = True
                    method_findings.append(finding)
                    total_time += finding.response_time
                    if finding.detected:
                        sf_a = True
                        if self.cwe_matches(finding.detected_cwe, expected_cwe):
                            sf_c = True
                        sm_a = True
                        if self.cwe_matches(finding.detected_cwe, expected_cwe):
                            sm_c = True
                    time.sleep(0.5)

                # Patched methods
                for mi, (method, patched_code) in enumerate(patched_pairs):
                    finding = llm_tester.analyze_code(
                        code=patched_code,
                        cve_id=cve_info.cve_id,
                        project_name=cve_info.project_slug,
                        cwe=expected_cwe,
                        method_num=mi + 1,
                        version="patched",
                        file_path=method.file_path,
                        method_name=method.method_name,
                    )
                    self.analysis_state = True
                    patched_findings.append(finding)
                    patched_total_time += finding.response_time
                    time.sleep(0.5)

                if not method_findings:
                    print("SKIP (no loadable methods)")
                    continue

                detected_in_patched = any(f.detected for f in patched_findings)

                def _fmt(findings):
                    return [{'method_num': f.method_num, 'file_path': f.file_path,
                              'method_name': f.method_name, 'detected': f.detected,
                              'cwe': f.detected_cwe, 'confidence': f.confidence,
                              'confidence_score': f.confidence_score,
                              'reasoning': f.reasoning, 'time': f.response_time,
                              'context_used': f.context_used} for f in findings]

                result = {
                    'cve_id': cve_info.cve_id, 'project_name': cve_info.project_slug,
                    'expected_cwe': expected_cwe, 'num_methods': len(method_findings),
                    'sf_a': sf_a, 'sf_c': sf_c, 'sm_a': sm_a, 'sm_c': sm_c,
                    'detected_in_patched': detected_in_patched,
                    'method_findings': _fmt(method_findings), 'total_time': total_time,
                }
                patched_result = {
                    'cve_id': cve_info.cve_id, 'project_name': cve_info.project_slug,
                    'expected_cwe': expected_cwe, 'num_methods': len(patched_findings),
                    'detected_in_patched': detected_in_patched,
                    'method_findings': _fmt(patched_findings), 'total_time': patched_total_time,
                }
                results.append(result)
                patched_results.append(patched_result)

                status = "✓ SM-C" if sm_c else ("✓ SM-A" if sm_a else "✗ Missed")
                print(f"{status} | patched: {'FP' if detected_in_patched else 'clean'} ({total_time:.1f}s)")

                if (idx + 1) % 30 == 0:
                    results_cache.extend(results)
                    patched_results_cache.extend(patched_results)
                    self.save_results(llm_tester.model_name, llm_tester.model_id.get('id'),
                                      results_cache, self.calculate_metrics(results_cache))
                    self.save_patched_results(llm_tester.model_name, llm_tester.model_id.get('id'),
                                              patched_results_cache, self.calculate_patched_metrics(patched_results_cache))
                    results, patched_results = [], []

                if llm_tester.is_local:
                    time.sleep(0.5)
                elif (idx + 1) % 20 == 0:
                    print(f"\nPausing 10s to avoid rate limits...\n")
                    time.sleep(10)

        except KeyboardInterrupt:
            print("\nTesting interrupted...")
            results_cache.extend(results)
            patched_results_cache.extend(patched_results)
            if results_cache:
                self.save_results(llm_tester.model_name, llm_tester.model_id.get('id'),
                                  results_cache, self.calculate_metrics(results_cache))
            if patched_results_cache:
                self.save_patched_results(llm_tester.model_name, llm_tester.model_id.get('id'),
                                          patched_results_cache, self.calculate_patched_metrics(patched_results_cache))
            return results_cache, patched_results_cache

        results_cache.extend(results)
        patched_results_cache.extend(patched_results)
        if results_cache:
            self.save_results(llm_tester.model_name, llm_tester.model_id.get('id'),
                              results_cache, self.calculate_metrics(results_cache))
        if patched_results_cache:
            self.save_patched_results(llm_tester.model_name, llm_tester.model_id.get('id'),
                                      patched_results_cache, self.calculate_patched_metrics(patched_results_cache))
        return results_cache, patched_results_cache


def main():
    parser = argparse.ArgumentParser(description='Test LLMs on CVE dataset (with patched findings)')
    parser.add_argument('models', nargs='*', help='Models to test (e.g. claude gpt granite)')
    parser.add_argument('--prompt', type=str, default=None, choices=VALID_PROMPT_STRATEGIES,
                        help='Prompt engineering strategy. Omit for original real_world_prompt.')
    parser.add_argument('--context', type=str, default='nc', choices=VALID_CONTEXT_LEVELS,
                        help='Context level: nc (code only), sc (code + metadata), fc (full file)')
    parser.add_argument('--dataset', type=str, default='real_world', choices=['real_world', 'cwe_bench'],
                        help='Dataset to test on (default: real_world)')
    parser.add_argument('--limit', type=int, default=None,
                        help='Max CVEs to test (overrides test_limit in config)')
    args = parser.parse_args()

    models = args.models
    prompt_strategy = args.prompt
    context_level = args.context

    if not models:
        print("No models specified. Usage: python llm_patched_tester.py <model> [--prompt strategy] [--context level]")
        return

    git_dataset_path = Path(__file__).resolve().parents[3]
    DATASET_PATH = git_dataset_path / "datasets" / "Real_world_vulnerability_dataset"
    YAML_PATH = git_dataset_path / "src" / "testers" / "llm" / "llm_config.yaml"

    with open(YAML_PATH, 'r') as f:
        llm_info = yaml.safe_load(f)

    if args.dataset == 'cwe_bench':
        cwe_bench_root = git_dataset_path.parent / "cwe-bench-java"
        benchmark = LLMCWEBenchPatchedBenchmarkTester(
            str(cwe_bench_root), git_dataset_path,
            prompt_strategy=prompt_strategy,
            context_level=context_level,
        )
    else:
        benchmark = LLMRealWorldBenchmarkTester(
            DATASET_PATH, git_dataset_path,
            prompt_strategy=prompt_strategy,
            context_level=context_level,
        )

    limit = args.limit if args.limit is not None else llm_info.get('test_limit', None)

    if prompt_strategy:
        print(f"Prompt strategy: {prompt_strategy} | Context: {context_level}")

    all_metrics = {}

    for model_name in models:
        try:
            label = f"{model_name.upper()}"
            if prompt_strategy:
                label += f" [{prompt_strategy}/{context_level}]"
            print(f"\n##### TESTING: {label} #####\n")
            time.sleep(1)

            llm_tester = LLMRealWorldTester(
                model_name=model_name,
                model_config=llm_info,
                prompt_strategy=prompt_strategy,
                context_level=context_level
            )

            results, patched_results = benchmark.test_llm(llm_tester, limit=limit)
            metrics = benchmark.calculate_metrics(results)
            patched_metrics = benchmark.calculate_patched_metrics(patched_results)

            if not metrics['total_cves']:
                print(f"\nNo tests were run for {model_name}. Skipping summary.")
                continue

            benchmark.print_summary(metrics, patched_metrics)
            all_metrics[model_name] = metrics

        except Exception as e:
            print(f"Error testing {model_name}: {e}:")
            traceback.print_exc()
            continue

    # Final comparison
    if len(all_metrics) > 1:
        print("\n########## COMPARISON ACROSS MODELS ##########\n")

        print(f"{'Model':<15} {'SM-C':<15} {'SM-A':<15} {'Time/CVE':<12}")
        for model, metrics in all_metrics.items():
            sm_c = f"{metrics['sm_c']['detected']}/{metrics['total_cves']} ({metrics['sm_c']['rate']:.1f}%)"
            sm_a = f"{metrics['sm_a']['detected']}/{metrics['total_cves']} ({metrics['sm_a']['rate']:.1f}%)"
            time_per = f"{metrics['avg_scan_time']:.1f}s"
            print(f"{model:<15} {sm_c:<15} {sm_a:<15} {time_per:<12}")

if __name__ == "__main__":
    main()
