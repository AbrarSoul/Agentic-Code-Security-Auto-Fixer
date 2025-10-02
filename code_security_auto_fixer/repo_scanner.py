# Handles scanning local and GitHub repositories
import os
import tempfile
import shutil
from git import Repo
import re

def scan(repo):
	print(f"[repo_scanner] Scanning {repo}")
	
	# If it's a GitHub URL, clone to a temp dir
	if re.match(r'^https?://github.com/.+/.+\.git$', repo):
		temp_dir = tempfile.mkdtemp(prefix='repo_')
		print(f"[repo_scanner] Cloning {repo} to {temp_dir}")
		try:
			Repo.clone_from(repo, temp_dir)
			if not _has_source_files(temp_dir):
				shutil.rmtree(temp_dir)
				raise Exception("No repository found")
			return temp_dir
		except Exception as e:
			if os.path.exists(temp_dir):
				shutil.rmtree(temp_dir)
			raise Exception("No repository found")
	
	# If it's a GitHub URL without .git, add .git
	if re.match(r'^https?://github.com/.+/.+$', repo):
		repo_url = repo if repo.endswith('.git') else repo + '.git'
		temp_dir = tempfile.mkdtemp(prefix='repo_')
		print(f"[repo_scanner] Cloning {repo_url} to {temp_dir}")
		try:
			Repo.clone_from(repo_url, temp_dir)
			if not _has_source_files(temp_dir):
				shutil.rmtree(temp_dir)
				raise Exception("No repository found")
			return temp_dir
		except Exception as e:
			if os.path.exists(temp_dir):
				shutil.rmtree(temp_dir)
			raise Exception("No repository found")
	
	# Otherwise, treat as local path
	if not os.path.exists(repo):
		raise Exception("No repository found")
	
	if not os.path.isdir(repo):
		raise Exception("No repository found")
	
	# For uploaded single-file scans, the temporary directory may not match
	# strict "source code" heuristics. Allow scanning to proceed so the
	# unified pipeline can run and report empty results if needed.
	if not _has_source_files(repo):
		print(f"[repo_scanner] No recognized source files detected in {repo}. Proceeding anyway for upload scans.")
		return repo
	
	return repo

def _has_source_files(path):
	"""Check if the directory contains source code files"""
	source_extensions = {
		'.py', '.java', '.js', '.ts', '.php', '.rb', '.go', '.rs', '.c', '.cpp', '.h', '.hpp',
		'.cs', '.swift', '.kt', '.scala', '.clj', '.hs', '.ml', '.fs', '.vb', '.pl', '.sh',
		'.sql', '.html', '.css', '.scss', '.sass', '.less', '.vue', '.jsx', '.tsx', '.mjs'
	}
	
	try:
		for root, dirs, files in os.walk(path):
			# Skip hidden directories and common non-source directories
			dirs[:] = [d for d in dirs if not d.startswith('.') and d not in {'node_modules', 'venv', '__pycache__', 'target', 'build', 'dist'}]
			
			for file in files:
				if any(file.endswith(ext) for ext in source_extensions):
					return True
		return False
	except Exception:
		return False
