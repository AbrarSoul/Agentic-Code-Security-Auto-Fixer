from typing import Dict, Any, List

# Lightweight tool wrapper functions around existing modules.
from . import repo_scanner, language_detector, pattern_detector, patcher, test_runner, reporter


def detect_repo_path(repo: str) -> str:
    return repo_scanner.scan(repo)


def detect_languages(repo_path: str) -> List[str]:
    file_langs = language_detector.detect_per_file(repo_path)
    # Deduplicate while preserving order of occurrence
    seen: set = set()
    ordered: List[str] = []
    for lang in file_langs.values():
        if lang not in seen and lang != "unknown":
            seen.add(lang)
            ordered.append(lang)
    return ordered


def scan_patterns(repo_path: str, languages: List[str]) -> List[Dict[str, Any]]:
    return pattern_detector.scan(repo_path, languages)


def prioritize(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return pattern_detector.normalize_and_prioritize(findings)


def explain(prioritized: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return pattern_detector.explain_and_suggest(prioritized)


def apply_patches(repo_path: str, prioritized: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return patcher.apply(repo_path, prioritized)


def run_tests(repo_path: str) -> bool:
    return test_runner.run(repo_path)


def build_file_status(repo_path: str, prioritized: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    file_languages = language_detector.detect_per_file(repo_path)
    all_files = set(file_languages.keys())
    files_with_issues = set(f['file'] for f in prioritized)
    file_status: List[Dict[str, Any]] = []
    for f in all_files:
        status = 'issue' if f in files_with_issues else 'clean'
        lang = file_languages.get(f, 'unknown')
        file_status.append({'file': f, 'status': status, 'language': lang})
    return file_status


def write_report(report_path: str, explanations: List[Dict[str, Any]], prioritized: List[Dict[str, Any]], file_status: List[Dict[str, Any]]) -> bool:
    return reporter.generate_enhanced(report_path, explanations, prioritized, file_status)



