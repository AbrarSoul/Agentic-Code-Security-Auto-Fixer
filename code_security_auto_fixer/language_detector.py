# Detects programming language of files
import os
import re
from typing import Dict, List, Set

# Language detection patterns
LANGUAGE_PATTERNS = {
    'python': [
        r'^#!.*python',
        r'import\s+\w+',
        r'from\s+\w+\s+import',
        r'def\s+\w+\s*\(',
        r'class\s+\w+',
        r'if\s+__name__\s*==\s*["\']__main__["\']',
        r'print\s*\(',
        r'\.py$'
    ],
    'java': [
        r'^package\s+\w+',
        r'import\s+java\.',
        r'public\s+class\s+\w+',
        r'public\s+static\s+void\s+main',
        r'System\.out\.print',
        r'\.java$'
    ],
    'javascript': [
        r'^#!.*node',
        r'require\s*\(\s*["\']',
        r'import\s+.*from\s+["\']',
        r'function\s+\w+\s*\(',
        r'const\s+\w+\s*=',
        r'let\s+\w+\s*=',
        r'var\s+\w+\s*=',
        r'console\.log',
        r'\.js$'
    ],
    'typescript': [
        r'import\s+.*from\s+["\']',
        r'interface\s+\w+',
        r'type\s+\w+\s*=',
        r'class\s+\w+',
        r'function\s+\w+\s*\([^)]*\)\s*:\s*\w+',
        r'const\s+\w+\s*:\s*\w+',
        r'let\s+\w+\s*:\s*\w+',
        r'\.ts$'
    ],
    'php': [
        r'^<\?php',
        r'<\?=',
        r'<\?',
        r'echo\s+',
        r'print\s+',
        r'function\s+\w+\s*\(',
        r'class\s+\w+',
        r'require\s+',
        r'include\s+',
        r'\.php$'
    ],
    'ruby': [
        r'^#!.*ruby',
        r'require\s+["\']',
        r'def\s+\w+',
        r'class\s+\w+',
        r'puts\s+',
        r'puts\s+',
        r'\.rb$'
    ],
    'go': [
        r'^package\s+\w+',
        r'import\s+\(',
        r'func\s+\w+\s*\(',
        r'type\s+\w+\s+struct',
        r'fmt\.Print',
        r'\.go$'
    ],
    'rust': [
        r'^#!\[',
        r'use\s+\w+',
        r'fn\s+\w+\s*\(',
        r'struct\s+\w+',
        r'impl\s+\w+',
        r'println!\s*\(',
        r'\.rs$'
    ],
    'c': [
        r'^#include\s*<',
        r'^#include\s*"',
        r'int\s+main\s*\(',
        r'printf\s*\(',
        r'scanf\s*\(',
        r'\.c$'
    ],
    'cpp': [
        r'^#include\s*<',
        r'^#include\s*"',
        r'using\s+namespace',
        r'std::',
        r'cout\s*<<',
        r'cin\s*>>',
        r'class\s+\w+',
        r'\.cpp$',
        r'\.cc$',
        r'\.cxx$'
    ],
    'csharp': [
        r'using\s+System',
        r'namespace\s+\w+',
        r'class\s+\w+',
        r'public\s+static\s+void\s+Main',
        r'Console\.WriteLine',
        r'\.cs$'
    ],
    'swift': [
        r'import\s+\w+',
        r'func\s+\w+\s*\(',
        r'class\s+\w+',
        r'struct\s+\w+',
        r'print\s*\(',
        r'\.swift$'
    ],
    'kotlin': [
        r'package\s+\w+',
        r'import\s+\w+',
        r'fun\s+\w+\s*\(',
        r'class\s+\w+',
        r'println\s*\(',
        r'\.kt$'
    ],
    'scala': [
        r'package\s+\w+',
        r'import\s+\w+',
        r'object\s+\w+',
        r'class\s+\w+',
        r'def\s+\w+\s*\(',
        r'println\s*\(',
        r'\.scala$'
    ],
    'clojure': [
        r'^\(ns\s+\w+',
        r'^\(defn\s+\w+',
        r'^\(def\s+\w+',
        r'^\(let\s+',
        r'println',
        r'\.clj$'
    ],
    'haskell': [
        r'^module\s+\w+',
        r'^import\s+\w+',
        r'^main\s*::\s*IO\s*\(\)',
        r'^main\s*=\s*',
        r'putStrLn',
        r'\.hs$'
    ],
    'ocaml': [
        r'^open\s+\w+',
        r'^let\s+\w+',
        r'^let\s+rec\s+\w+',
        r'^type\s+\w+',
        r'print_string',
        r'\.ml$'
    ],
    'fsharp': [
        r'^open\s+\w+',
        r'^let\s+\w+',
        r'^let\s+rec\s+\w+',
        r'^type\s+\w+',
        r'printfn',
        r'\.fs$'
    ],
    'vb': [
        r'^Imports\s+\w+',
        r'^Module\s+\w+',
        r'^Sub\s+\w+',
        r'^Function\s+\w+',
        r'Console\.WriteLine',
        r'\.vb$'
    ],
    'perl': [
        r'^#!.*perl',
        r'^use\s+\w+',
        r'^my\s+\$',
        r'^our\s+\$',
        r'print\s+',
        r'\.pl$'
    ],
    'shell': [
        r'^#!.*sh',
        r'^#!.*bash',
        r'^#!.*zsh',
        r'^#!.*fish',
        r'echo\s+',
        r'\.sh$',
        r'\.bash$'
    ],
    'sql': [
        r'^SELECT\s+',
        r'^INSERT\s+INTO',
        r'^UPDATE\s+',
        r'^DELETE\s+FROM',
        r'^CREATE\s+TABLE',
        r'^ALTER\s+TABLE',
        r'\.sql$'
    ],
    'html': [
        r'^<!DOCTYPE\s+html',
        r'^<html',
        r'^<head>',
        r'^<body>',
        r'^<div',
        r'^<span',
        r'\.html$',
        r'\.htm$'
    ],
    'css': [
        r'^@import',
        r'^@media',
        r'^@keyframes',
        r'^\w+\s*\{',
        r'^\w+\s*:\s*',
        r'\.css$'
    ],
    'scss': [
        r'^@import',
        r'^@mixin',
        r'^@include',
        r'^\$',
        r'^%',
        r'\.scss$'
    ],
    'sass': [
        r'^@import',
        r'^@mixin',
        r'^@include',
        r'^\$',
        r'^%',
        r'\.sass$'
    ],
    'less': [
        r'^@import',
        r'^@mixin',
        r'^@include',
        r'^\@',
        r'\.less$'
    ],
    'vue': [
        r'^<template>',
        r'^<script>',
        r'^<style>',
        r'^export\s+default',
        r'\.vue$'
    ],
    'jsx': [
        r'^import\s+React',
        r'^export\s+default',
        r'^<[A-Z]\w+',
        r'^<div',
        r'^<span',
        r'\.jsx$'
    ],
    'tsx': [
        r'^import\s+React',
        r'^export\s+default',
        r'^<[A-Z]\w+',
        r'^<div',
        r'^<span',
        r'\.tsx$'
    ],
    'mjs': [
        r'^import\s+',
        r'^export\s+',
        r'\.mjs$'
    ]
}

# File extension to language mapping
EXTENSION_MAPPING = {
    '.py': 'python',
    '.java': 'java',
    '.js': 'javascript',
    '.ts': 'typescript',
    '.php': 'php',
    '.rb': 'ruby',
    '.go': 'go',
    '.rs': 'rust',
    '.c': 'c',
    '.cpp': 'cpp',
    '.cc': 'cpp',
    '.cxx': 'cpp',
    '.h': 'c',
    '.hpp': 'cpp',
    '.cs': 'csharp',
    '.swift': 'swift',
    '.kt': 'kotlin',
    '.scala': 'scala',
    '.clj': 'clojure',
    '.hs': 'haskell',
    '.ml': 'ocaml',
    '.fs': 'fsharp',
    '.vb': 'vb',
    '.pl': 'perl',
    '.sh': 'shell',
    '.bash': 'shell',
    '.sql': 'sql',
    '.html': 'html',
    '.htm': 'html',
    '.css': 'css',
    '.scss': 'scss',
    '.sass': 'sass',
    '.less': 'less',
    '.vue': 'vue',
    '.jsx': 'jsx',
    '.tsx': 'tsx',
    '.mjs': 'mjs'
}

def detect(repo_path):
    """Detect programming languages in a repository"""
    print(f"[language_detector] Detecting languages in {repo_path}")
    
    languages = set()
    file_languages = detect_per_file(repo_path)
    
    # Count occurrences of each language
    language_counts = {}
    for lang in file_languages.values():
        if lang != 'unknown':
            language_counts[lang] = language_counts.get(lang, 0) + 1
    
    # Sort by count and return top languages
    sorted_languages = sorted(language_counts.items(), key=lambda x: x[1], reverse=True)
    languages = [lang for lang, count in sorted_languages if count > 0]
    
    print(f"[language_detector] Detected languages: {languages}")
    return languages

def detect_per_file(repo_path):
    """Detect programming language for each file in the repository"""
    file_languages = {}
    
    for root, dirs, files in os.walk(repo_path):
        # Skip hidden directories and common non-source directories
        dirs[:] = [d for d in dirs if not d.startswith('.') and d not in {
            'node_modules', 'venv', '__pycache__', 'target', 'build', 'dist',
            'vendor', 'lib', 'libs', 'dependencies', 'external', 'third_party'
        }]
        
        for file in files:
            file_path = os.path.join(root, file)
            rel_path = os.path.relpath(file_path, repo_path)
            
            # First try extension-based detection
            language = detect_by_extension(file)
            if language:
                file_languages[rel_path] = language
                continue
            
            # If no extension match, try content-based detection
            language = detect_by_content(file_path)
            if language:
                file_languages[rel_path] = language
                continue
            
            # Default to unknown
            file_languages[rel_path] = 'unknown'
    
    return file_languages

def detect_by_extension(filename):
    """Detect language by file extension"""
    for ext, lang in EXTENSION_MAPPING.items():
        if filename.endswith(ext):
            return lang
    return None

def detect_by_content(file_path):
    """Detect language by analyzing file content"""
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read(1024)  # Read first 1KB for analysis
        
        # Score each language based on pattern matches
        language_scores = {}
        
        for lang, patterns in LANGUAGE_PATTERNS.items():
            score = 0
            for pattern in patterns:
                if re.search(pattern, content, re.MULTILINE | re.IGNORECASE):
                    score += 1
            language_scores[lang] = score
        
        # Return the language with the highest score
        if language_scores:
            best_lang = max(language_scores.items(), key=lambda x: x[1])
            if best_lang[1] > 0:  # Only return if we found at least one pattern
                return best_lang[0]
        
        return None
        
    except Exception as e:
        print(f"[language_detector] Error reading {file_path}: {e}")
        return None

def get_language_statistics(file_languages):
    """Get statistics about detected languages"""
    stats = {}
    total_files = len(file_languages)
    
    for lang in file_languages.values():
        if lang != 'unknown':
            stats[lang] = stats.get(lang, 0) + 1
    
    # Convert counts to percentages
    for lang in stats:
        stats[lang] = {
            'count': stats[lang],
            'percentage': round((stats[lang] / total_files) * 100, 2)
        }
    
    return stats

def is_supported_language(language):
    """Check if a language is supported for security scanning"""
    supported_languages = {
        'python', 'java', 'javascript', 'typescript', 'php', 'ruby', 
        'go', 'rust', 'c', 'cpp', 'csharp', 'swift', 'kotlin', 'scala',
        'clojure', 'haskell', 'ocaml', 'fsharp', 'vb', 'perl', 'shell',
        'sql', 'html', 'css', 'scss', 'sass', 'less', 'vue', 'jsx', 'tsx', 'mjs'
    }
    return language in supported_languages

def get_language_family(language):
    """Get the language family for a given language"""
    language_families = {
        'python': 'interpreted',
        'java': 'compiled',
        'javascript': 'interpreted',
        'typescript': 'compiled',
        'php': 'interpreted',
        'ruby': 'interpreted',
        'go': 'compiled',
        'rust': 'compiled',
        'c': 'compiled',
        'cpp': 'compiled',
        'csharp': 'compiled',
        'swift': 'compiled',
        'kotlin': 'compiled',
        'scala': 'compiled',
        'clojure': 'interpreted',
        'haskell': 'compiled',
        'ocaml': 'compiled',
        'fsharp': 'compiled',
        'vb': 'compiled',
        'perl': 'interpreted',
        'shell': 'interpreted',
        'sql': 'declarative',
        'html': 'markup',
        'css': 'stylesheet',
        'scss': 'stylesheet',
        'sass': 'stylesheet',
        'less': 'stylesheet',
        'vue': 'framework',
        'jsx': 'framework',
        'tsx': 'framework',
        'mjs': 'module'
    }
    return language_families.get(language, 'unknown')