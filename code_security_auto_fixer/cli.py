import argparse

# ...existing code...

def main():

    parser = argparse.ArgumentParser(description='Code Security Auto-Fixer CLI')
    parser.add_argument('repo', help='Path to local repo or GitHub URL')
    parser.add_argument('--fix', action='store_true', help='Auto-fix detected issues')
    parser.add_argument('--report', default='remediation_report.md', help='Output report file')
    parser.add_argument('--graph', action='store_true', help='Use LangGraph orchestration')
    args = parser.parse_args()

    from . import repo_scanner, language_detector, pattern_detector, patcher, test_runner, reporter
    if args.graph:
        from .langgraph_graph import build_graph

    if args.graph:
        print("[LangGraph] Running agent graph...")
        graph = build_graph()
        state = {
            'repo': args.repo,
            'fix': args.fix,
            'report_path': args.report,
        }
        final_state = graph.invoke(state)
        print(f"Graph completed. Report: {final_state.get('report_path', args.report)}")
        return
    
    print(f"[1] Scanning repository: {args.repo}")
    try:
        repo_path = repo_scanner.scan(args.repo)
    except Exception as e:
        print(f"Error: {str(e)}")
        return

    print("[2] Detecting programming languages...")

    # Detect languages per file
    file_languages = language_detector.detect_per_file(repo_path)
    print(f"Detected file languages: {file_languages}")
    languages = list(set(file_languages.values()))

    print("[3] Scanning for insecure patterns...")
    findings = pattern_detector.scan(repo_path, languages)
    print(f"Findings: {findings}")

    print("[4] Normalizing and prioritizing findings...")
    prioritized = pattern_detector.normalize_and_prioritize(findings)
    print(f"Prioritized findings: {prioritized}")

    print("[5] Generating explanations and remediation suggestions...")
    explanations = pattern_detector.explain_and_suggest(prioritized)
    print(f"Explanations: {explanations}")

    # Build per-file status
    all_files = set(file_languages.keys())
    files_with_issues = set(f['file'] for f in prioritized)
    file_status = []
    for f in all_files:
        status = 'issue' if f in files_with_issues else 'clean'
        lang = file_languages.get(f, 'unknown')
        file_status.append({'file': f, 'status': status, 'language': lang})


    if args.fix:
        print("[6] Applying patches...")
        patch_results = patcher.apply(repo_path, prioritized)
        print(f"Patch results: {patch_results}")

        print("[7] Running tests and rescanning...")
        test_ok = test_runner.run(repo_path)
        print(f"Tests passed: {test_ok}")
        if not test_ok:
            print("Tests failed, reverting patches...")
            patcher.revert(repo_path)

    print("[8] Generating enhanced remediation report...")
    reporter.generate_enhanced(args.report, explanations, prioritized, file_status)
    print(f"Enhanced remediation report written to {args.report}")

if __name__ == '__main__':
    main()
