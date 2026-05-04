import os
import sys
import re
import json
import time
import yaml
from pathlib import Path
from dataclasses import dataclass, asdict
from collections import defaultdict
from dotenv import load_dotenv
from langchain_ollama import ChatOllama
from litellm import completion, RateLimitError
from transformers import AutoTokenizer, AutoModelForCausalLM
import warnings

from src.parsers import RealWorldCVEParser
from src.parsers.cwe_bench_parser import CWEBenchParser, load_source_code, load_patched_source_code
from src.testers.llm.llm_tester import _normalize_cwe, _map_to_pillars

warnings.filterwarnings("ignore", category=UserWarning, module="litellm")

load_dotenv()

@dataclass
class ToolPerformance:
    """Performance metrics for a tool on a specific CWE"""
    tool_name: str
    cwe: str
    detection_rate: float
    false_positive_rate: float
    avg_confidence: float
    total_detections: int

@dataclass
class SecurityFinding:
    """Combined security finding from SAST tool and LLM"""
    cve_id: str
    project_name: str
    cwe: str
    method_num: int
    version: str
    sast_tool: str
    sast_detected: bool
    sast_confidence: str
    llm_detected: bool
    llm_cwe: str | None
    llm_confidence: str
    llm_reasoning: str
    combined_confidence: str
    recommendation: str
    # Store all SAST detection levels so reports can be computed for any level
    sast_sm_c: bool = False
    sast_sm_a: bool = False
    sast_sf_c: bool = False
    sast_sf_a: bool = False

class HybridSecurityAnalyzer:
    """Analyzes security findings using both SAST tools and LLMs"""
    
    def __init__(self, project_dir: str, model_config: dict, method_num: int = 1, level: str = 'sm_c'):
        self.parser = RealWorldCVEParser(project_dir + "/datasets/Real_world_vulnerability_dataset")

        self.project_dir = Path(project_dir)
        self.results_dir = self.project_dir / "results"

        self.cve_to_cwe = self._load_cve_mappings()
        self.tool_performances: dict[str, dict[str, ToolPerformance]] = {}

        self.model_config = model_config
        self.model = model_config.get('hybrid_model')
        self.model_name = model_config.get('models', {}).get(self.model, {}).get('id', 'gpt-4')
        
        self.llm_cache = self._load_llm_cache()
        self.method_num = method_num
        self.level = level
        
    def _load_cve_mappings(self) -> dict[str, str]:
        """Load CVE to CWE mappings"""
        mapping_file = self.project_dir / "datasets/Real_world_vulnerability_dataset/cve_to_class_official.json"
        if mapping_file.exists():
            with open(mapping_file, 'r') as f:
                return json.load(f)
        
        raise FileNotFoundError(f"CVE to CWE mapping file not found: {mapping_file}")
    
    def _load_llm_cache(self) -> dict[str, dict]:
        """Load cached LLM validation results"""
        cache_file = self.results_dir / "hybrid" / "real_world_informed" / f"{self.model}_informed_hybrid_analysis_report.json"
        if not cache_file.exists():
            return {}
        
        with open(cache_file, 'r') as f:
            data = json.load(f)

        result = {}

        for finding in data.get('findings', []):
            cve = finding.get("cve_id")
            method = finding.get("method_num")
            version = finding.get("version", "unknown")

            if not cve or not method:
                continue

            result[(cve, method, version)] = SecurityFinding(**finding)

        return result
    
    def load_tool_results(self, tool_name: str) -> list[dict]:
        """Load results for a specific SAST tool"""
        result_file = self.results_dir / "sast" / "real_world" / f"{tool_name.lower()}_test_results.json"
        if not result_file.exists():
            raise FileNotFoundError(f"Results file not found for {tool_name}: {result_file}")
        
        with open(result_file, 'r') as f:
            data = json.load(f)
            return data.get('results', [])
    
    def load_llm_results(self, model_name: str) -> dict:
        """Load LLM analysis results"""
        result_file = self.results_dir / "llm" / "real_world" / f"{model_name}_real_world_results.json"
        if not result_file.exists():
            raise FileNotFoundError(f"LLM results not found: {result_file}")
        
        with open(result_file, 'r') as f:
            return json.load(f)
    
    def analyze_tool_performance(self, tools: list[str]) -> dict[str, dict[str, ToolPerformance]]:
        """Analyze performance of each tool for each CWE"""
        cwe_tool_stats = defaultdict(lambda: defaultdict(lambda: {
            'detections': 0,
            'false_positives': 0,
            'total_cases': 0
        }))
        
        for tool_name in tools:
            results = self.load_tool_results(tool_name)
            
            for result in results:
                cve_id = result.get('cve_id')
                expected_cwe = self.cve_to_cwe.get(cve_id, 'Unknown')
                
                # Use configured level as primary metric
                detected = result.get(self.level.upper(), False)
                detected_vuln = result.get('detected_in_vulnerable', False)
                detected_patch = result.get('detected_in_patched', False)
                
                cwe_tool_stats[expected_cwe][tool_name]['total_cases'] += 1
                
                if detected:
                    cwe_tool_stats[expected_cwe][tool_name]['detections'] += 1
                
                if detected_patch:
                    cwe_tool_stats[expected_cwe][tool_name]['false_positives'] += 1
        
        # Calculate performance metrics
        performances = {}
        for cwe, tool_stats in cwe_tool_stats.items():
            performances[cwe] = {}
            for tool_name, stats in tool_stats.items():
                total = stats['total_cases']
                if total > 0:
                    detection_rate = stats['detections'] / total
                    fp_rate = stats['false_positives'] / total
                    
                    performances[cwe][tool_name] = ToolPerformance(
                        tool_name=tool_name,
                        cwe=cwe,
                        detection_rate=detection_rate,
                        false_positive_rate=fp_rate,
                        avg_confidence=detection_rate - fp_rate,
                        total_detections=stats['detections']
                    )

        # Save performance metrics
        output_path = self.results_dir / "hybrid" / "real_world_informed" / "tool_performance_by_cwe.json"
        os.makedirs(output_path.parent, exist_ok=True)
        with open(output_path, 'w') as f:
            json.dump({cwe: {tool: asdict(perf) for tool, perf in tools.items()} 
                    for cwe, tools in performances.items()}, f, indent=2)
        
        return performances
    
    def create_prompt(self, cve_id: str, expected_cwe: str, sast_finding: dict, code_snippet: str) -> str:
        """
        Fetch prompt from configuration in llm_info.yaml
        """
        if self.model_config.get('hybrid_prompt_informed') is None:
            raise ValueError("Hybrid prompt (informed) not defined in llm_info.yaml")
        
        sast_detected = sast_finding.get(self.level.upper(), False)

        # Build detailed SAST info WITH finding details
        if sast_detected:
            # Extract actual finding details
            findings = sast_finding.get('vulnerable_findings', [])
            
            if findings:
                # Show details of findings
                findings_details = []
                for f in findings[:3]: # Show max 3 findings
                    findings_details.append(
                        f"  * Rule: {f['rule_id']}, "
                        f"CWE: {f['cwe_id']}, "
                        f"Line {f['line_number']}-{f['end_line']}, "
                        f"Severity: {f['severity']}\n"
                        f"    Message: {f['message']}"
                    )
                
                findings_text = "\n".join(findings_details)
                
                sast_details = (
                    f"- Status: Vulnerability detected\n"
                    f"- Tool: {sast_finding.get('tool', 'Unknown')}\n"
                    f"- Number of findings: {len(findings)}\n"
                    f"- Findings:\n"
                    f"{findings_text}\n"
                )
            else:
                # Detected but no finding details available
                sast_details = (
                    f"- Status: Vulnerability detected\n"
                    f"- Tool: {sast_finding.get('tool', 'Unknown')}\n"
                    f"- Findings Count: {sast_finding.get('findings_count_vulnerable', 0)}\n"
                )
        else:
            sast_details = (
                f"- Status: No vulnerability detected\n"
                f"- Tool: {sast_finding.get('tool', 'Unknown')}\n"
            )

        prompt = self.model_config.get('hybrid_prompt_informed', '')
        prompt = prompt.format(
            tool=sast_finding.get('tool', 'Unknown'),
            detection=sast_details, 
            code_snippet=code_snippet
        )
        return prompt

    def parse_response(self, response_text: str) -> dict:
        if not response_text:
            print("No response to parse. Using default values.")
            return {
                'has_vulnerability': False,
                'cwe_class': None,
                'confidence': 'low',
                'sast_validation': 'unknown',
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
            result = json.loads(text)
            
            return {
                'has_vulnerability': result.get('has_vulnerability', False),
                'cwe_class': result.get('cwe_class'),
                'confidence': result.get('confidence', 'medium'),
                'sast_validation': result.get('sast_validation', 'unknown'),
                'reasoning': result.get('reasoning', '')
            }
            
        except Exception as e:
            # Fallback: keyword detection + regex CWE extraction
            print(f"Error parsing LLM response: {e}. Using fallback parsing.")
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
                'sast_validation': 'unknown',
                'reasoning': 'Failed to parse structured response'
            }

    def get_best_tool_for_cwe(self, cwe: str) -> ToolPerformance | None:
        """Get the best performing tool for a specific CWE"""
        if cwe not in self.tool_performances:
            return None
        
        tools = self.tool_performances[cwe]
        if not tools:
            return None
        
        # Best tool = highest detection rate with lowest false positive rate
        best_tool = max(tools.values(), 
                       key=lambda t: (t.detection_rate - t.false_positive_rate, t.detection_rate))
        return best_tool
    
    def validate_with_llm(self, cve_id: str, code_snippet: str, expected_cwe: str, sast_finding: dict) -> dict:
        """Validate SAST finding using LLM with caching and rate limiting"""

        prompt = self.create_prompt(cve_id, expected_cwe, sast_finding, code_snippet)

        try:
            start_time = time.time()

            if self.model_config.get('models', {}).get(self.model, {}).get('type') == 'RITS':
                # RITS
                api_params = {
                    'model': self.model_config.get('models', {}).get(self.model, {}).get('id'),
                    'messages': [{'role': 'user', 'content': prompt}],
                    'max_tokens': 300,
                    'temperature': 0,
                    'api_base': self.model_config.get('models', {}).get(self.model, {}).get('api_base', None),
                    'extra_headers': {
                        'RITS_API_KEY': os.getenv('RITS_API_KEY')
                    }
                }
                response = completion(**api_params)
                response_text = response.choices[0].message.content
            elif self.model_config.get('models', {}).get(self.model, {}).get('type') == 'Ollama':
                # Ollama
                llm = ChatOllama(model=self.model_config.get('models', {}).get(self.model, {}).get('id'), temperature=0)
                response_obj = llm.invoke(prompt)
                response_text = response_obj.content
            elif self.model_config.get('models', {}).get(self.model, {}).get('type') == 'HuggingFace':
                # HuggingFace
                tokenizer = AutoTokenizer.from_pretrained(self.model_config.get('models', {}).get(self.model, {}).get('id'), trust_remote_code=True)
                model = AutoModelForCausalLM.from_pretrained(self.model_config.get('models', {}).get(self.model, {}).get('id'), trust_remote_code=True)
                inputs = tokenizer(prompt, return_tensors="pt")
                outputs = model.generate(**inputs, max_new_tokens=300)
                response_text = tokenizer.decode(outputs[0], skip_special_tokens=True)
            else:
                response = completion(
                    model=self.model_config.get('models', {}).get(self.model, {}).get('id'),
                    messages=[{"role": "user", "content": prompt}],
                    temperature=0,
                    max_tokens=300,
                    stream=False
                )
                response_text = response.choices[0].message.content
                
            response_time = time.time() - start_time
            content = self.parse_response(response_text)
            content['response_time'] = response_time

            return content
        except KeyboardInterrupt:
            print("\nTesting interrupted...")
        except RateLimitError as e:
            print(f"Rate limit exceeded, waiting 60s...")
            time.sleep(60)
            return self.validate_with_llm(cve_id, code_snippet, expected_cwe, sast_finding)
        except Exception as e:
            print(f"Error validating with LLM: {e}")
            return {
                'has_vulnerability': False,
                'cwe_class': None,
                'confidence': 'low',
                'sast_validation': 'unknown',
                'reasoning': f'Error: {str(e)}',
                'response_time': 0
            }
    
    def combine_findings(self, cve_id: str, sast_result: dict, llm_result: dict, version: str) -> SecurityFinding:
        expected_cwe = self.cve_to_cwe.get(cve_id, 'Unknown')
        sast_detected = sast_result.get(self.level.upper(), False)
        llm_detected = llm_result.get('has_vulnerability', False)
        llm_cwe = llm_result.get('cwe_class')
        sast_validation = llm_result.get('sast_validation', 'unknown')
        
        # Both agree vulnerability exists AND LLM validates SAST
        if sast_detected and llm_detected and sast_validation == 'correct':
            combined_confidence = 'very_high'
            recommendation = 'CONFIRMED: SAST and LLM both detect and agree - critical priority'
        
        # Both detect but LLM says SAST is wrong/partial
        elif sast_detected and llm_detected and sast_validation in ['incorrect', 'partial']:
            combined_confidence = 'high'
            recommendation = 'LIKELY: Both detect but disagree on details - manual review needed'
        
        # Both detect but no validation info
        elif sast_detected and llm_detected:
            # Check CWE agreement
            if llm_cwe and self.cwe_matches(llm_cwe, expected_cwe):
                combined_confidence = 'high'
                recommendation = 'LIKELY: Both detect with correct CWE classification'
            else:
                combined_confidence = 'medium'
                recommendation = 'UNCERTAIN: Both detect but different classifications'
        
        # SAST detected but LLM says it's wrong (false positive)
        elif sast_detected and not llm_detected:
            if sast_validation == 'incorrect':
                combined_confidence = 'low'
                recommendation = 'LIKELY FALSE POSITIVE: LLM contradicts SAST - probably safe'
            else:
                combined_confidence = 'medium'
                recommendation = 'POSSIBLE: SAST detected but LLM disagrees - review needed'
        
        # LLM detected but SAST missed
        elif not sast_detected and llm_detected:
            if self.cwe_matches(llm_cwe, expected_cwe):
                combined_confidence = 'high'
                recommendation = 'SAST MISS: LLM found with correct CWE - SAST limitation'
            else:
                combined_confidence = 'medium'
                recommendation = 'POSSIBLE: LLM detected but SAST missed - verify manually'
        
        # Neither detected
        else:
            combined_confidence = 'very_low'
            recommendation = 'LIKELY SAFE: Neither tool detected vulnerability'
    
        return SecurityFinding(
            cve_id=cve_id,
            project_name=sast_result.get('project_name', 'Unknown'),
            cwe=expected_cwe,
            method_num=self.method_num,
            version=version,
            sast_tool=sast_result.get('tool', 'Unknown'),
            sast_detected=sast_detected,
            sast_confidence='high' if sast_detected else 'low',
            llm_detected=llm_detected,
            llm_cwe=llm_result.get('cwe_class'),
            llm_confidence=llm_result.get('confidence', 'low'),
            llm_reasoning=llm_result.get('reasoning', ''),
            combined_confidence=combined_confidence,
            recommendation=recommendation,
            sast_sm_c=sast_result.get('SM_C', False),
            sast_sm_a=sast_result.get('SM_A', False),
            sast_sf_c=sast_result.get('SF_C', False),
            sast_sf_a=sast_result.get('SF_A', False),
        )
    
    def cwe_matches(self, cwe1: str | None, cwe2: str) -> bool:
        """Check if CWEs match, mapping leaf CWEs to CWE-1000 pillars."""
        if not cwe1 or not cwe2:
            return False

        # Build expected pillar set
        expected_set = {_normalize_cwe(c) for c in cwe2.split(',') if c.strip()}

        # Map each detected CWE to its pillar(s) and check overlap
        for c in cwe1.split(','):
            c = c.strip()
            if not c:
                continue
            pillars = _map_to_pillars(c)
            if pillars & expected_set:
                return True

        return False

    def analyze_cve(self, cve_id: str, code_snippet: str | None = None, version: str = "unknown", verbose: bool = True) -> SecurityFinding | None:
        """Perform hybrid analysis on a specific CVE"""
        
        expected_cwe = self.cve_to_cwe.get(cve_id, 'Unknown')

        # Get best tool for this CWE
        best_tool = self.get_best_tool_for_cwe(expected_cwe)
        
        if not best_tool:
            print(f"No tool performance data for CWE {expected_cwe}, Method {self.method_num}")
            # Use default
            tool_name = "Horusec"
        else:
            tool_name = best_tool.tool_name
            if verbose:
                print(f"Best tool for {expected_cwe}, Method {self.method_num}: {tool_name} "
                    f"(detection rate: {best_tool.detection_rate:.2%})", end=' ')
        
        # Create cache key (includes version to avoid vulnerable/patched collisions)
        cache_key = (cve_id, self.method_num, version)
        
        # Check cache
        if cache_key in self.llm_cache:
            cached = self.llm_cache[cache_key]
            if verbose:
                print(f"- * Cached *", end=' ')
            time.sleep(0.05)
            return cached
        
        # Load SAST results
        tool_results = self.load_tool_results(tool_name)
        sast_result = next((r for r in tool_results if r['cve_id'] == cve_id), None)
        
        if not sast_result:
            if verbose:
                print(f"No SAST results found for {cve_id}")
            return None
        
        sast_result['tool'] = tool_name
        
        # Validate with LLM if code snippet provided
        try:
            llm_result = self.validate_with_llm(cve_id, code_snippet, expected_cwe, sast_result)
        except Exception as e:
            print(f"LLM validation failed for {cve_id}: {e}")
            raise e
        
        # Combine findings
        return self.combine_findings(cve_id, sast_result, llm_result, version=version)
    
    def aggregate_cve_findings(self, findings: list[SecurityFinding]) -> dict:
        """Aggregate method-level findings to CVE level"""
        cve_groups = defaultdict(list)
        for f in findings:
            cve_groups[f.cve_id].append(f)
        
        cve_results = {}
        for cve_id, cve_findings in cve_groups.items():
            # CVE is detected if ANY method is detected with high confidence
            detected = any(f.combined_confidence in ['very_high', 'high'] 
                        for f in cve_findings)
            
            # Get highest confidence across all methods
            confidences = ['very_low', 'low', 'medium', 'high', 'very_high']
            max_confidence = max(cve_findings, 
                            key=lambda f: confidences.index(f.combined_confidence))
            
            cve_results[cve_id] = {
                'detected': detected,
                'confidence': max_confidence.combined_confidence,
                'num_methods_analyzed': len(cve_findings),
                'num_methods_detected': sum(1 for f in cve_findings 
                                        if f.combined_confidence != 'very_low'),
                'findings': [asdict(f) for f in cve_findings]
            }
        
        return cve_results
    
    def _compute_level_metrics(self, findings: list[SecurityFinding], level: str) -> dict:
        """Compute hybrid detection metrics for a specific level.

        For SAST: reads from the stored sast_{level} field.
        For LLM: *_a levels use llm_detected; *_c levels require CWE match.
        """
        vulnerable = [f for f in findings if f.version == 'vulnerable']
        patched = [f for f in findings if f.version == 'patched']

        def is_detected(f: SecurityFinding) -> bool:
            """Determine if a finding counts as detected at the given level."""
            sast_field = f'sast_{level.lower()}'
            sast_det = getattr(f, sast_field, False)

            if level.lower().endswith('_a'):
                llm_det = f.llm_detected
            else:  # _c levels require CWE match
                llm_det = f.llm_detected and self.cwe_matches(f.llm_cwe, f.cwe)

            # Mirror combine_findings confidence logic
            if sast_det and llm_det:
                return True  # high or very_high
            elif not sast_det and llm_det:
                if level.lower().endswith('_c'):
                    return True  # CWE already matched above
                else:
                    return True  # any detection counts for _a
            elif sast_det and not llm_det:
                return False  # medium at best
            else:
                return False  # very_low

        # Aggregate to CVE level for vulnerable
        cve_vulnerable = defaultdict(list)
        for f in vulnerable:
            cve_vulnerable[f.cve_id].append(is_detected(f))

        # CVE detected if ANY method detected
        total_cves = len(cve_vulnerable)
        detected_cves = sum(1 for methods in cve_vulnerable.values() if any(methods))

        # Aggregate to CVE level for patched
        cve_patched = defaultdict(list)
        for f in patched:
            cve_patched[f.cve_id].append(is_detected(f))

        cves_det_vuln = {cve for cve, methods in cve_vulnerable.items() if any(methods)}
        cves_det_patch = {cve for cve, methods in cve_patched.items() if any(methods)}
        false_positives = cves_det_vuln & cves_det_patch

        fp_count = len(false_positives)
        fp_rate = (fp_count / len(cves_det_vuln) * 100) if cves_det_vuln else 0

        return {
            'total_cves': total_cves,
            'detected_cves': detected_cves,
            'detection_rate': 100 * (detected_cves / total_cves) if total_cves > 0 else 0,
            'false_positives': fp_count,
            'false_positive_rate': fp_rate,
            'cves_with_fps': list(false_positives),
        }

    def generate_report(self, findings: list[SecurityFinding], output_file: str, final: bool = False):
        """Generate a comprehensive report of hybrid analysis"""
        # Separate vulnerable and patched findings
        vulnerable_findings = [f for f in findings if f.version == 'vulnerable']
        patched_findings = [f for f in findings if f.version == 'patched']

        # Aggregate to CVE level for vulnerable
        cve_vulnerable = self.aggregate_cve_findings(vulnerable_findings)

        # Aggregate to CVE level for patched
        cve_patched = self.aggregate_cve_findings(patched_findings)

        # Calculate accuracy improvements
        sast_only_correct = sum(1 for f in vulnerable_findings if f.sast_detected and f.cwe == self.cve_to_cwe.get(f.cve_id))
        llm_only_correct = sum(1 for f in vulnerable_findings if f.llm_detected and f.llm_cwe == f.cwe)
        hybrid_correct = sum(1 for f in vulnerable_findings if f.combined_confidence in ['very_high', 'high'])

        # Compute per-level metrics
        cve_level_metrics = {}
        for level in ['sm_c', 'sm_a', 'sf_c', 'sf_a']:
            cve_level_metrics[level] = self._compute_level_metrics(findings, level)

        report = {
            'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
            'tool': self.model,
            'total_analyzed': len(vulnerable_findings),
            'accuracy_comparison': {
                'sast_alone': sast_only_correct,
                'llm_alone': llm_only_correct,
                'hybrid_high_confidence': hybrid_correct,
                'llm_lift': llm_only_correct - sast_only_correct,
            },
            'summary': {
                'very_high_confidence': sum(1 for f in vulnerable_findings if f.combined_confidence == 'very_high'),
                'high_confidence': sum(1 for f in vulnerable_findings if f.combined_confidence == 'high'),
                'medium_confidence': sum(1 for f in vulnerable_findings if f.combined_confidence == 'medium'),
                'low_confidence': sum(1 for f in vulnerable_findings if f.combined_confidence == 'low'),
            },
            'findings': [asdict(f) for f in sorted(findings, key=lambda x: (x.cve_id, x.version, int(x.method_num)))],
            'cve_level_metrics': cve_level_metrics,
            'cve_details_vulnerable': cve_vulnerable,
            'cve_details_patched': cve_patched,
        }
        
        # Save JSON report
        with open(output_file, 'w') as f:
            json.dump(report, f, indent=2)
        
        # Print summary
        if final:
            print("\n##### HYBRID SECURITY ANALYSIS REPORT #####")
            print(f"\nTotal CVEs Analyzed: {report['total_analyzed']}")
            print(f"\nConfidence Distribution:")
            print(f"  Very High: {report['summary']['very_high_confidence']:3d} "
                f"({report['summary']['very_high_confidence']/len(findings)*100:.1f}%)")
            print(f"  High:      {report['summary']['high_confidence']:3d} "
                f"({report['summary']['high_confidence']/len(findings)*100:.1f}%)")
            print(f"  Medium:    {report['summary']['medium_confidence']:3d} "
                f"({report['summary']['medium_confidence']/len(findings)*100:.1f}%)")
            print(f"  Low:       {report['summary']['low_confidence']:3d} "
                f"({report['summary']['low_confidence']/len(findings)*100:.1f}%)")
            
            # Print improvement analysis
            print(f"Improvement Analysis:")
            sast_total = sum(1 for f in findings if f.sast_detected)
            llm_total = sum(1 for f in findings if f.llm_detected)
            print(f"  SAST alone detected:     {sast_total} vulnerabilities")
            print(f"  LLM validation added:    {llm_total - sast_total} additional detections")
            print(f"  High confidence (both):  {report['summary']['high_confidence']} cases")
                    
            print(f"\nReport saved to: {output_file}")

class HybridCWEBenchAnalyzer(HybridSecurityAnalyzer):
    """HybridSecurityAnalyzer adapted for CWE-Bench-Java."""

    def __init__(self, project_dir: str, cwe_bench_dir: str, model_config: dict,
                 method_num: int = 1, level: str = 'sm_c'):
        # Skip super().__init__() — it hardcodes Real World paths
        self.project_dir = Path(project_dir)
        self.results_dir = self.project_dir / "results"

        self.cwe_bench_parser = CWEBenchParser(cwe_bench_dir)

        # Build cve_id → cwe_id mapping from CWE-Bench metadata
        self.cve_to_cwe = {
            info['cve_id']: info['cwe_id']
            for info in self.cwe_bench_parser.project_info.values()
        }

        self.tool_performances: dict[str, dict[str, ToolPerformance]] = {}
        self.model_config = model_config
        self.model = model_config.get('hybrid_model')
        self.model_name = model_config.get('models', {}).get(self.model, {}).get('id', 'gpt-4')

        self.llm_cache = self._load_llm_cache()
        self.method_num = method_num
        self.level = level

    def _load_llm_cache(self) -> dict:
        cache_file = (self.results_dir / "hybrid" / "cwe_bench"
                      / f"{self.model}_informed_hybrid_analysis_report.json")
        if not cache_file.exists():
            return {}
        with open(cache_file, 'r') as f:
            data = json.load(f)
        result = {}
        for finding in data.get('findings', []):
            cve = finding.get("cve_id")
            method = finding.get("method_num")
            version = finding.get("version", "unknown")
            if not cve or not method:
                continue
            result[(cve, method, version)] = SecurityFinding(**finding)
        return result

    def load_tool_results(self, tool_name: str) -> list[dict]:
        result_file = (self.results_dir / "sast" / "cwe_bench"
                       / f"{tool_name.lower()}_cwe_bench_results.json")
        if not result_file.exists():
            raise FileNotFoundError(f"Results file not found for {tool_name}: {result_file}")
        with open(result_file, 'r') as f:
            data = json.load(f)
        return data.get('results', [])

    def load_llm_results(self, model_name: str) -> dict:
        result_file = (self.results_dir / "llm" / "cwe_bench" / "original" / "nc"
                       / f"{model_name}_cwe_bench_results.json")
        if not result_file.exists():
            raise FileNotFoundError(f"LLM results not found: {result_file}")
        with open(result_file, 'r') as f:
            return json.load(f)


def main():
    git_dataset_path = Path(__file__).resolve().parents[3]
    YAML_PATH = git_dataset_path / "src" / "testers" / "llm" / "llm_config.yaml"

    # Parse arguments: optional --dataset flag, remaining args are tool names
    import argparse
    arg_parser = argparse.ArgumentParser()
    arg_parser.add_argument('--dataset', choices=['real_world', 'cwe_bench'], default='real_world')
    arg_parser.add_argument('tools', nargs='*')
    args = arg_parser.parse_args()
    dataset = args.dataset

    with open(YAML_PATH, 'r') as f:
        llm_info = yaml.safe_load(f)

    if dataset == 'cwe_bench':
        cwe_bench_dir = str(git_dataset_path.parent / "cwe-bench-java")
        analyzer = HybridCWEBenchAnalyzer(
            project_dir=str(git_dataset_path),
            cwe_bench_dir=cwe_bench_dir,
            model_config=llm_info,
        )
        output_file = (Path(git_dataset_path) / "results" / "hybrid" / "cwe_bench"
                       / f"{analyzer.model}_informed_hybrid_analysis_report.json")
    else:
        analyzer = HybridSecurityAnalyzer(project_dir=str(git_dataset_path), model_config=llm_info)
        output_file = Path(git_dataset_path) / f"results/hybrid/real_world_informed/{analyzer.model}_informed_hybrid_analysis_report.json"

    os.makedirs(output_file.parent, exist_ok=True)

    tools = args.tools if args.tools else ['CodeQL', 'Semgrep', 'SpotBugs', 'SonarQube', 'Insider', 'Horusec', 'Qwiet', 'Corgea', 'SnykCode']
    if args.tools:
        print(f"Using tools from command-line arguments: {tools}")

    if not tools:
        print("\nNo tools specified for testing. Exiting...")
        return

    limit = llm_info.get('test_limit', None)

    analyzer.tool_performances = analyzer.analyze_tool_performance(tools)

    print("BEST TOOLS BY CWE")
    for cwe in sorted(analyzer.tool_performances.keys()):
        best_tool = analyzer.get_best_tool_for_cwe(cwe)
        if best_tool:
            print(f"{cwe}: {best_tool.tool_name} "
                  f"(Detection: {best_tool.detection_rate:.1%}, "
                  f"FP: {best_tool.false_positive_rate:.1%})")
    
    if dataset == 'cwe_bench':
        cves = analyzer.cwe_bench_parser.parse_all_cves(limit=limit)
    else:
        cves = analyzer.parser.parse_all_cves(limit=limit, verbose=False)

    print("\nANALYZING CVEs")
    print(f"Total CVEs to analyze: {len(cves)}")

    findings = []
    total_methods = 0

    try:
        for idx, c in enumerate(cves):
            print(f"\n[{idx + 1}/{len(cves)}] Analyzing {c.cve_id}...")

            if dataset == 'cwe_bench':
                load_source_code(c)

            analyzer.method_num = 1
            for vul_meth in c.vulnerable_methods:
                if vul_meth.source_code is None:
                    continue
                finding = analyzer.analyze_cve(c.cve_id, code_snippet=vul_meth.source_code, version='vulnerable')
                if finding:
                    findings.append(finding)
                    print(f"- [VUL] Confidence: {finding.combined_confidence.upper()}", end=' ')
                    print(f"- {finding.recommendation.split(':')[1].split('-')[0].strip()}")
                analyzer.method_num += 1
                total_methods += 1

            if dataset == 'cwe_bench':
                patched_pairs = load_patched_source_code(c)
                if patched_pairs:
                    analyzer.method_num = 1
                    for _method, patched_src in patched_pairs:
                        finding = analyzer.analyze_cve(c.cve_id, code_snippet=patched_src, version='patched')
                        if finding:
                            findings.append(finding)
                            print(f"- [PAT] Confidence: {finding.combined_confidence.upper()}", end=' ')
                            print(f"- {finding.recommendation.split(':')[1].split('-')[0].strip()}")
                        analyzer.method_num += 1
                        total_methods += 1
            elif c.patched_methods:
                analyzer.method_num = 1
                for patch_meth in c.patched_methods:
                    finding = analyzer.analyze_cve(c.cve_id, code_snippet=patch_meth.source_code, version='patched')
                    if finding:
                        findings.append(finding)
                        print(f"- [PAT] Confidence: {finding.combined_confidence.upper()}", end=' ')
                        print(f"- {finding.recommendation.split(':')[1].split('-')[0].strip()}")
                    analyzer.method_num += 1
                    total_methods += 1

            if (total_methods + 1) % 30 == 0:
                print(f"\nSaving and pausing 10s to avoid rate limits...")
                analyzer.generate_report(findings, str(output_file), final=False)
                time.sleep(10)
                
            if (idx + 1) % 20 == 0:
                print(f"\nProcessed {idx + 1} CVEs, saving results...")
                analyzer.generate_report(findings, str(output_file), final=False)
    
    except KeyboardInterrupt:
        print("\nAnalysis interrupted...")
        if findings:
            analyzer.generate_report(findings, str(output_file), final=False)
    
    if findings:
        analyzer.generate_report(findings, str(output_file), final=True)

if __name__ == "__main__":
    main()
