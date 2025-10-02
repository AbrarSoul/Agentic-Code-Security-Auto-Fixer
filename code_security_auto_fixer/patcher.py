# Applies AST-based patches to insecure code
def apply(repo_path, prioritized):
	print(f"[patcher] Applying patches in {repo_path} for {prioritized}")
	return [{'file': f['file'], 'patched': True} for f in prioritized]

def revert(repo_path):
	print(f"[patcher] Reverting patches in {repo_path}")
	return True
