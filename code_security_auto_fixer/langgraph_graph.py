from typing import TypedDict, Optional, Dict, Any, List

from langgraph.graph import StateGraph, END

from .langgraph_tools import (
    detect_repo_path,
    detect_languages,
    scan_patterns,
    prioritize,
    explain,
    apply_patches,
    run_tests,
    build_file_status,
    write_report,
)


class SecState(TypedDict, total=False):
    repo: str
    repo_path: str
    languages: List[str]
    findings: List[Dict[str, Any]]
    prioritized: List[Dict[str, Any]]
    explanations: List[Dict[str, Any]]
    file_status: List[Dict[str, Any]]
    patched: List[Dict[str, Any]]
    tests_ok: bool
    attempts: int
    report_path: str
    fix: bool


def node_scan_repo(state: SecState) -> SecState:
    state['repo_path'] = detect_repo_path(state['repo'])
    return state


def node_detect_langs(state: SecState) -> SecState:
    state['languages'] = detect_languages(state['repo_path'])
    return state


def node_scan_patterns(state: SecState) -> SecState:
    state['findings'] = scan_patterns(state['repo_path'], state.get('languages', []))
    return state


def node_prioritize(state: SecState) -> SecState:
    state['prioritized'] = prioritize(state.get('findings', []))
    state['explanations'] = explain(state['prioritized'])
    state['file_status'] = build_file_status(state['repo_path'], state['prioritized'])
    return state


def node_apply_patches(state: SecState) -> SecState:
    if state.get('fix'):
        state['patched'] = apply_patches(state['repo_path'], state.get('prioritized', []))
    return state


def node_run_tests(state: SecState) -> SecState:
    if state.get('fix'):
        state['tests_ok'] = run_tests(state['repo_path'])
        state['attempts'] = state.get('attempts', 0) + 1
    return state


def should_repair_or_report(state: SecState) -> str:
    if not state.get('fix'):
        return 'report'
    if not state.get('tests_ok', True) and state.get('attempts', 0) < 2 and state.get('prioritized'):
        return 'repair'
    return 'report'


def node_write_report(state: SecState) -> SecState:
    report_path = state.get('report_path') or 'remediation_report.md'
    write_report(report_path, state.get('explanations', []), state.get('prioritized', []), state.get('file_status', []))
    state['report_path'] = report_path
    return state


def build_graph():
    g = StateGraph(SecState)
    g.add_node('scan_repo', node_scan_repo)
    g.add_node('detect_langs', node_detect_langs)
    g.add_node('scan_patterns', node_scan_patterns)
    g.add_node('prioritize', node_prioritize)
    g.add_node('apply_patches', node_apply_patches)
    g.add_node('run_tests', node_run_tests)
    g.add_node('write_report', node_write_report)

    g.set_entry_point('scan_repo')
    g.add_edge('scan_repo', 'detect_langs')
    g.add_edge('detect_langs', 'scan_patterns')
    g.add_edge('scan_patterns', 'prioritize')
    g.add_edge('prioritize', 'apply_patches')
    g.add_edge('apply_patches', 'run_tests')
    g.add_conditional_edges('run_tests', should_repair_or_report, {
        'repair': 'apply_patches',
        'report': 'write_report',
    })
    g.add_edge('write_report', END)
    return g.compile()



