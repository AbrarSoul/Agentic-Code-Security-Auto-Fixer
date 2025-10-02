# Detects insecure coding patterns using AST analysis and regex patterns
import os
import re
import ast
import json
from typing import List, Dict, Any

def scan(repo_path, languages):
    print(f"[pattern_detector] Scanning {repo_path} for {languages}")
    findings = []
    
    for root, _, files in os.walk(repo_path):
        for f in files:
            rel_path = os.path.relpath(os.path.join(root, f), repo_path)
            file_path = os.path.join(root, f)
            
            # Skip non-source files
            if not any(f.endswith(ext) for ext in ['.py', '.js', '.java', '.ts', '.php', '.rb', '.go', '.rs', '.c', '.cpp']):
                continue
            
            try:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as file:
                    content = file.read()
                    lines = content.split('\n')
                    
                    # Detect vulnerabilities based on file type
                    if f.endswith('.py') and 'python' in languages:
                        findings.extend(scan_python_file(rel_path, content, lines))
                    elif f.endswith('.js') and 'javascript' in languages:
                        findings.extend(scan_javascript_file(rel_path, content, lines))
                    elif f.endswith('.java') and 'java' in languages:
                        findings.extend(scan_java_file(rel_path, content, lines))
                    elif f.endswith('.ts') and 'typescript' in languages:
                        findings.extend(scan_javascript_file(rel_path, content, lines))  # Same as JS
                    elif f.endswith('.php') and 'php' in languages:
                        findings.extend(scan_php_file(rel_path, content, lines))
                    elif f.endswith('.rb') and 'ruby' in languages:
                        findings.extend(scan_ruby_file(rel_path, content, lines))
                    elif f.endswith('.go') and 'go' in languages:
                        findings.extend(scan_go_file(rel_path, content, lines))
                    elif f.endswith('.rs') and 'rust' in languages:
                        findings.extend(scan_rust_file(rel_path, content, lines))
                    elif f.endswith(('.c', '.cpp')) and ('c' in languages or 'cpp' in languages):
                        findings.extend(scan_c_cpp_file(rel_path, content, lines))
                        
            except Exception as e:
                print(f"[pattern_detector] Error scanning {rel_path}: {e}")
                continue
    
    return findings

def scan_python_file(file_path, content, lines):
    """Scan Python file for security vulnerabilities with detailed solutions"""
    findings = []
    
    # SQL Injection patterns with specific solutions
    sql_patterns = [
        {
            'pattern': r'execute\s*\(\s*["\'].*\+.*["\']',
            'issue_type': 'sql-injection',
            'severity': 'high',
            'description': 'SQL injection vulnerability detected - string concatenation in SQL query',
            'solution': 'Use parameterized queries with placeholders',
            'example_bad': 'cursor.execute("SELECT * FROM users WHERE id = " + user_id)',
            'example_good': 'cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))',
            'cwe': 'CWE-89'
        },
        {
            'pattern': r'cursor\.execute\s*\(\s*["\'].*\+.*["\']',
            'issue_type': 'sql-injection',
            'severity': 'high',
            'description': 'SQL injection vulnerability detected - string concatenation in cursor.execute',
            'solution': 'Use parameterized queries with placeholders',
            'example_bad': 'cursor.execute("INSERT INTO users VALUES (" + name + ")")',
            'example_good': 'cursor.execute("INSERT INTO users VALUES (%s)", (name,))',
            'cwe': 'CWE-89'
        },
        {
            'pattern': r'query\s*=\s*["\'].*\+.*["\']',
            'issue_type': 'sql-injection',
            'severity': 'high',
            'description': 'SQL injection vulnerability detected - string concatenation in query variable',
            'solution': 'Use parameterized queries instead of string concatenation',
            'example_bad': 'query = "SELECT * FROM users WHERE name = " + name',
            'example_good': 'query = "SELECT * FROM users WHERE name = %s"',
            'cwe': 'CWE-89'
        }
    ]
    
    # Command Injection patterns with specific solutions
    cmd_patterns = [
        {
            'pattern': r'os\.system\s*\(',
            'issue_type': 'command-injection',
            'severity': 'high',
            'description': 'Command injection vulnerability detected - os.system() with user input',
            'solution': 'Use subprocess.run() with shell=False and proper argument handling',
            'example_bad': 'os.system("ls " + user_input)',
            'example_good': 'subprocess.run(["ls", user_input], shell=False)',
            'cwe': 'CWE-78'
        },
        {
            'pattern': r'subprocess\.call\s*\(\s*["\'].*\+.*["\']',
            'issue_type': 'command-injection',
            'severity': 'high',
            'description': 'Command injection vulnerability detected - subprocess.call() with string concatenation',
            'solution': 'Use subprocess.run() with list arguments instead of string concatenation',
            'example_bad': 'subprocess.call("ping " + host)',
            'example_good': 'subprocess.run(["ping", host], shell=False)',
            'cwe': 'CWE-78'
        },
        {
            'pattern': r'eval\s*\(',
            'issue_type': 'code-injection',
            'severity': 'critical',
            'description': 'Code injection vulnerability detected - eval() function usage',
            'solution': 'Avoid eval() completely. Use safer alternatives like ast.literal_eval() for specific cases',
            'example_bad': 'result = eval(user_input)',
            'example_good': 'result = ast.literal_eval(user_input)  # Only for literals',
            'cwe': 'CWE-95'
        },
        {
            'pattern': r'exec\s*\(',
            'issue_type': 'code-injection',
            'severity': 'critical',
            'description': 'Code injection vulnerability detected - exec() function usage',
            'solution': 'Avoid exec() completely. Use safer alternatives or proper validation',
            'example_bad': 'exec(user_code)',
            'example_good': '# Use proper parsing and validation instead of exec()',
            'cwe': 'CWE-95'
        }
    ]
    
    # Hardcoded secrets with specific solutions
    secret_patterns = [
        {
            'pattern': r'password\s*=\s*["\'][^"\']+["\']',
            'issue_type': 'hardcoded-password',
            'severity': 'high',
            'description': 'Hardcoded password detected in source code',
            'solution': 'Use environment variables or secure configuration management',
            'example_bad': 'password = "mypassword123"',
            'example_good': 'password = os.getenv("DB_PASSWORD")',
            'cwe': 'CWE-798'
        },
        {
            'pattern': r'api_key\s*=\s*["\'][^"\']+["\']',
            'issue_type': 'hardcoded-secret',
            'severity': 'high',
            'description': 'Hardcoded API key detected in source code',
            'solution': 'Use environment variables or secure key management',
            'example_bad': 'api_key = "sk-1234567890abcdef"',
            'example_good': 'api_key = os.getenv("API_KEY")',
            'cwe': 'CWE-798'
        },
        {
            'pattern': r'secret\s*=\s*["\'][^"\']+["\']',
            'issue_type': 'hardcoded-secret',
            'severity': 'high',
            'description': 'Hardcoded secret detected in source code',
            'solution': 'Use environment variables or secure configuration management',
            'example_bad': 'secret = "mysecretkey123"',
            'example_good': 'secret = os.getenv("SECRET_KEY")',
            'cwe': 'CWE-798'
        }
    ]
    
    all_patterns = sql_patterns + cmd_patterns + secret_patterns
    
    for line_num, line in enumerate(lines, 1):
        for pattern_info in all_patterns:
            if re.search(pattern_info['pattern'], line, re.IGNORECASE):
                # Get the exact match
                match = re.search(pattern_info['pattern'], line, re.IGNORECASE)
                exact_match = match.group(0) if match else line.strip()
                
                findings.append({
                    'file': file_path,
                    'line': line_num,
                    'issue': pattern_info['issue_type'],
                    'severity': pattern_info['severity'],
                    'code': line.strip(),
                    'exact_match': exact_match,
                    'description': pattern_info['description'],
                    'solution': pattern_info['solution'],
                    'example_bad': pattern_info['example_bad'],
                    'example_good': pattern_info['example_good'],
                    'cwe': pattern_info['cwe'],
                    'context': get_context_lines(lines, line_num)
                })
    
    return findings

def scan_javascript_file(file_path, content, lines):
    """Scan JavaScript file for security vulnerabilities with detailed solutions"""
    findings = []
    
    # SQL Injection patterns with specific solutions
    sql_patterns = [
        {
            'pattern': r'query\s*\(\s*["\'].*\+.*["\']',
            'issue_type': 'sql-injection',
            'severity': 'high',
            'description': 'SQL injection vulnerability detected - string concatenation in query',
            'solution': 'Use parameterized queries or prepared statements',
            'example_bad': 'db.query("SELECT * FROM users WHERE id = " + userId)',
            'example_good': 'db.query("SELECT * FROM users WHERE id = ?", [userId])',
            'cwe': 'CWE-89'
        },
        {
            'pattern': r'execute\s*\(\s*["\'].*\+.*["\']',
            'issue_type': 'sql-injection',
            'severity': 'high',
            'description': 'SQL injection vulnerability detected - string concatenation in execute',
            'solution': 'Use parameterized queries with placeholders',
            'example_bad': 'db.execute("INSERT INTO users VALUES (" + name + ")")',
            'example_good': 'db.execute("INSERT INTO users VALUES (?)", [name])',
            'cwe': 'CWE-89'
        }
    ]
    
    # XSS patterns with specific solutions
    xss_patterns = [
        {
            'pattern': r'innerHTML\s*=\s*[^;]+',
            'issue_type': 'xss',
            'severity': 'medium',
            'description': 'Cross-site scripting (XSS) vulnerability detected - innerHTML with user input',
            'solution': 'Use textContent instead of innerHTML, or sanitize input',
            'example_bad': 'element.innerHTML = userInput',
            'example_good': 'element.textContent = userInput',
            'cwe': 'CWE-79'
        },
        {
            'pattern': r'document\.write\s*\(',
            'issue_type': 'xss',
            'severity': 'medium',
            'description': 'Cross-site scripting (XSS) vulnerability detected - document.write() usage',
            'solution': 'Avoid document.write(). Use DOM manipulation methods instead',
            'example_bad': 'document.write(userContent)',
            'example_good': 'document.getElementById("content").textContent = userContent',
            'cwe': 'CWE-79'
        },
        {
            'pattern': r'eval\s*\(',
            'issue_type': 'code-injection',
            'severity': 'critical',
            'description': 'Code injection vulnerability detected - eval() function usage',
            'solution': 'Avoid eval() completely. Use JSON.parse() for JSON data',
            'example_bad': 'result = eval(userInput)',
            'example_good': 'result = JSON.parse(userInput)',
            'cwe': 'CWE-95'
        }
    ]
    
    # Hardcoded secrets with specific solutions
    secret_patterns = [
        {
            'pattern': r'password\s*:\s*["\'][^"\']+["\']',
            'issue_type': 'hardcoded-password',
            'severity': 'high',
            'description': 'Hardcoded password detected in JavaScript code',
            'solution': 'Use environment variables or secure configuration management',
            'example_bad': 'const config = { password: "mypassword123" }',
            'example_good': 'const config = { password: process.env.DB_PASSWORD }',
            'cwe': 'CWE-798'
        },
        {
            'pattern': r'apiKey\s*:\s*["\'][^"\']+["\']',
            'issue_type': 'hardcoded-secret',
            'severity': 'high',
            'description': 'Hardcoded API key detected in JavaScript code',
            'solution': 'Use environment variables or secure key management',
            'example_bad': 'const apiKey = "sk-1234567890abcdef"',
            'example_good': 'const apiKey = process.env.API_KEY',
            'cwe': 'CWE-798'
        }
    ]
    
    all_patterns = sql_patterns + xss_patterns + secret_patterns
    
    for line_num, line in enumerate(lines, 1):
        for pattern_info in all_patterns:
            if re.search(pattern_info['pattern'], line, re.IGNORECASE):
                # Get the exact match
                match = re.search(pattern_info['pattern'], line, re.IGNORECASE)
                exact_match = match.group(0) if match else line.strip()
                
                findings.append({
                    'file': file_path,
                    'line': line_num,
                    'issue': pattern_info['issue_type'],
                    'severity': pattern_info['severity'],
                    'code': line.strip(),
                    'exact_match': exact_match,
                    'description': pattern_info['description'],
                    'solution': pattern_info['solution'],
                    'example_bad': pattern_info['example_bad'],
                    'example_good': pattern_info['example_good'],
                    'cwe': pattern_info['cwe'],
                    'context': get_context_lines(lines, line_num)
                })
    
    return findings

def scan_java_file(file_path, content, lines):
    """Scan Java file for security vulnerabilities with detailed solutions"""
    findings = []
    
    # SQL Injection patterns with specific solutions
    sql_patterns = [
        {
            'pattern': r'Statement\.executeQuery\s*\(\s*["\'].*\+.*["\']',
            'issue_type': 'sql-injection',
            'severity': 'high',
            'description': 'SQL injection vulnerability detected - Statement.executeQuery() with string concatenation',
            'solution': 'Use PreparedStatement with parameterized queries',
            'example_bad': 'stmt.executeQuery("SELECT * FROM users WHERE id = " + userId)',
            'example_good': 'PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?"); ps.setString(1, userId);',
            'cwe': 'CWE-89'
        },
        {
            'pattern': r'PreparedStatement.*\+.*["\']',
            'issue_type': 'sql-injection',
            'severity': 'high',
            'description': 'SQL injection vulnerability detected - PreparedStatement with string concatenation',
            'solution': 'Use proper parameterized queries with placeholders',
            'example_bad': 'PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE name = " + name)',
            'example_good': 'PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE name = ?"); ps.setString(1, name);',
            'cwe': 'CWE-89'
        }
    ]
    
    # Command Injection patterns with specific solutions
    cmd_patterns = [
        {
            'pattern': r'Runtime\.getRuntime\(\)\.exec\s*\(',
            'issue_type': 'command-injection',
            'severity': 'high',
            'description': 'Command injection vulnerability detected - Runtime.exec() with user input',
            'solution': 'Use ProcessBuilder with proper argument handling',
            'example_bad': 'Runtime.getRuntime().exec("ping " + host)',
            'example_good': 'ProcessBuilder pb = new ProcessBuilder("ping", host); pb.start();',
            'cwe': 'CWE-78'
        },
        {
            'pattern': r'ProcessBuilder\s*\(\s*["\'].*\+.*["\']',
            'issue_type': 'command-injection',
            'severity': 'high',
            'description': 'Command injection vulnerability detected - ProcessBuilder with string concatenation',
            'solution': 'Use ProcessBuilder with separate arguments',
            'example_bad': 'ProcessBuilder pb = new ProcessBuilder("ls " + directory)',
            'example_good': 'ProcessBuilder pb = new ProcessBuilder("ls", directory);',
            'cwe': 'CWE-78'
        }
    ]
    
    all_patterns = sql_patterns + cmd_patterns
    
    for line_num, line in enumerate(lines, 1):
        for pattern_info in all_patterns:
            if re.search(pattern_info['pattern'], line, re.IGNORECASE):
                # Get the exact match
                match = re.search(pattern_info['pattern'], line, re.IGNORECASE)
                exact_match = match.group(0) if match else line.strip()
                
                findings.append({
                    'file': file_path,
                    'line': line_num,
                    'issue': pattern_info['issue_type'],
                    'severity': pattern_info['severity'],
                    'code': line.strip(),
                    'exact_match': exact_match,
                    'description': pattern_info['description'],
                    'solution': pattern_info['solution'],
                    'example_bad': pattern_info['example_bad'],
                    'example_good': pattern_info['example_good'],
                    'cwe': pattern_info['cwe'],
                    'context': get_context_lines(lines, line_num)
                })
    
    return findings

def scan_php_file(file_path, content, lines):
    """Scan PHP file for security vulnerabilities with detailed solutions"""
    findings = []
    
    # SQL Injection patterns with specific solutions
    sql_patterns = [
        {
            'pattern': r'mysql_query\s*\(\s*["\'].*\$.*["\']',
            'issue_type': 'sql-injection',
            'severity': 'high',
            'description': 'SQL injection vulnerability detected - mysql_query() with variable interpolation',
            'solution': 'Use prepared statements with mysqli or PDO',
            'example_bad': 'mysql_query("SELECT * FROM users WHERE id = $id")',
            'example_good': '$stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?"); $stmt->execute([$id]);',
            'cwe': 'CWE-89'
        },
        {
            'pattern': r'mysqli_query\s*\(\s*[^,]*,\s*["\'].*\$.*["\']',
            'issue_type': 'sql-injection',
            'severity': 'high',
            'description': 'SQL injection vulnerability detected - mysqli_query() with variable interpolation',
            'solution': 'Use prepared statements with mysqli_prepare()',
            'example_bad': 'mysqli_query($conn, "SELECT * FROM users WHERE name = $name")',
            'example_good': '$stmt = mysqli_prepare($conn, "SELECT * FROM users WHERE name = ?"); mysqli_stmt_bind_param($stmt, "s", $name);',
            'cwe': 'CWE-89'
        }
    ]
    
    # Command Injection patterns with specific solutions
    cmd_patterns = [
        {
            'pattern': r'system\s*\(',
            'issue_type': 'command-injection',
            'severity': 'high',
            'description': 'Command injection vulnerability detected - system() function usage',
            'solution': 'Use proper input validation and escaping, or avoid system() calls',
            'example_bad': 'system("ls " . $directory)',
            'example_good': 'system("ls " . escapeshellarg($directory))',
            'cwe': 'CWE-78'
        },
        {
            'pattern': r'exec\s*\(',
            'issue_type': 'command-injection',
            'severity': 'high',
            'description': 'Command injection vulnerability detected - exec() function usage',
            'solution': 'Use proper input validation and escaping',
            'example_bad': 'exec("ping " . $host)',
            'example_good': 'exec("ping " . escapeshellarg($host))',
            'cwe': 'CWE-78'
        },
        {
            'pattern': r'eval\s*\(',
            'issue_type': 'code-injection',
            'severity': 'critical',
            'description': 'Code injection vulnerability detected - eval() function usage',
            'solution': 'Avoid eval() completely. Use proper parsing and validation',
            'example_bad': 'eval($userCode)',
            'example_good': '// Use proper parsing instead of eval()',
            'cwe': 'CWE-95'
        }
    ]
    
    all_patterns = sql_patterns + cmd_patterns
    
    for line_num, line in enumerate(lines, 1):
        for pattern_info in all_patterns:
            if re.search(pattern_info['pattern'], line, re.IGNORECASE):
                # Get the exact match
                match = re.search(pattern_info['pattern'], line, re.IGNORECASE)
                exact_match = match.group(0) if match else line.strip()
                
                findings.append({
                    'file': file_path,
                    'line': line_num,
                    'issue': pattern_info['issue_type'],
                    'severity': pattern_info['severity'],
                    'code': line.strip(),
                    'exact_match': exact_match,
                    'description': pattern_info['description'],
                    'solution': pattern_info['solution'],
                    'example_bad': pattern_info['example_bad'],
                    'example_good': pattern_info['example_good'],
                    'cwe': pattern_info['cwe'],
                    'context': get_context_lines(lines, line_num)
                })
    
    return findings

def scan_ruby_file(file_path, content, lines):
    """Scan Ruby file for security vulnerabilities with detailed solutions"""
    findings = []
    
    # SQL Injection patterns with specific solutions
    sql_patterns = [
        {
            'pattern': r'execute\s*\(\s*["\'].*\+.*["\']',
            'issue_type': 'sql-injection',
            'severity': 'high',
            'description': 'SQL injection vulnerability detected - execute() with string concatenation',
            'solution': 'Use parameterized queries with placeholders',
            'example_bad': 'db.execute("SELECT * FROM users WHERE id = " + user_id)',
            'example_good': 'db.execute("SELECT * FROM users WHERE id = ?", user_id)',
            'cwe': 'CWE-89'
        }
    ]
    
    # Command Injection patterns with specific solutions
    cmd_patterns = [
        {
            'pattern': r'system\s*\(',
            'issue_type': 'command-injection',
            'severity': 'high',
            'description': 'Command injection vulnerability detected - system() with user input',
            'solution': 'Use proper input validation and escaping',
            'example_bad': 'system("ls " + directory)',
            'example_good': 'system("ls", directory)',
            'cwe': 'CWE-78'
        },
        {
            'pattern': r'eval\s*\(',
            'issue_type': 'code-injection',
            'severity': 'critical',
            'description': 'Code injection vulnerability detected - eval() function usage',
            'solution': 'Avoid eval() completely. Use safer alternatives',
            'example_bad': 'result = eval(user_code)',
            'example_good': '# Use proper parsing instead of eval()',
            'cwe': 'CWE-95'
        }
    ]
    
    all_patterns = sql_patterns + cmd_patterns
    
    for line_num, line in enumerate(lines, 1):
        for pattern_info in all_patterns:
            if re.search(pattern_info['pattern'], line, re.IGNORECASE):
                # Get the exact match
                match = re.search(pattern_info['pattern'], line, re.IGNORECASE)
                exact_match = match.group(0) if match else line.strip()
                
                findings.append({
                    'file': file_path,
                    'line': line_num,
                    'issue': pattern_info['issue_type'],
                    'severity': pattern_info['severity'],
                    'code': line.strip(),
                    'exact_match': exact_match,
                    'description': pattern_info['description'],
                    'solution': pattern_info['solution'],
                    'example_bad': pattern_info['example_bad'],
                    'example_good': pattern_info['example_good'],
                    'cwe': pattern_info['cwe'],
                    'context': get_context_lines(lines, line_num)
                })
    
    return findings

def scan_go_file(file_path, content, lines):
    """Scan Go file for security vulnerabilities with detailed solutions"""
    findings = []
    
    # Command Injection patterns with specific solutions
    cmd_patterns = [
        {
            'pattern': r'exec\.Command\s*\(',
            'issue_type': 'command-injection',
            'severity': 'high',
            'description': 'Command injection vulnerability detected - exec.Command() with user input',
            'solution': 'Use exec.Command() with separate arguments, not shell execution',
            'example_bad': 'exec.Command("sh", "-c", "ping "+host)',
            'example_good': 'exec.Command("ping", host)',
            'cwe': 'CWE-78'
        },
        {
            'pattern': r'os\.Exec\s*\(',
            'issue_type': 'command-injection',
            'severity': 'high',
            'description': 'Command injection vulnerability detected - os.Exec() usage',
            'solution': 'Use exec.Command() with proper argument handling',
            'example_bad': 'os.Exec("ping " + host)',
            'example_good': 'exec.Command("ping", host).Run()',
            'cwe': 'CWE-78'
        }
    ]
    
    # SQL Injection patterns with specific solutions
    sql_patterns = [
        {
            'pattern': r'Query\s*\(\s*["\'].*\+.*["\']',
            'issue_type': 'sql-injection',
            'severity': 'high',
            'description': 'SQL injection vulnerability detected - Query() with string concatenation',
            'solution': 'Use parameterized queries with placeholders',
            'example_bad': 'db.Query("SELECT * FROM users WHERE id = " + userID)',
            'example_good': 'db.Query("SELECT * FROM users WHERE id = ?", userID)',
            'cwe': 'CWE-89'
        }
    ]
    
    all_patterns = cmd_patterns + sql_patterns
    
    for line_num, line in enumerate(lines, 1):
        for pattern_info in all_patterns:
            if re.search(pattern_info['pattern'], line, re.IGNORECASE):
                # Get the exact match
                match = re.search(pattern_info['pattern'], line, re.IGNORECASE)
                exact_match = match.group(0) if match else line.strip()
                
                findings.append({
                    'file': file_path,
                    'line': line_num,
                    'issue': pattern_info['issue_type'],
                    'severity': pattern_info['severity'],
                    'code': line.strip(),
                    'exact_match': exact_match,
                    'description': pattern_info['description'],
                    'solution': pattern_info['solution'],
                    'example_bad': pattern_info['example_bad'],
                    'example_good': pattern_info['example_good'],
                    'cwe': pattern_info['cwe'],
                    'context': get_context_lines(lines, line_num)
                })
    
    return findings

def scan_rust_file(file_path, content, lines):
    """Scan Rust file for security vulnerabilities with detailed solutions"""
    findings = []
    
    # Command Injection patterns with specific solutions
    cmd_patterns = [
        {
            'pattern': r'Command::new\s*\(',
            'issue_type': 'command-injection',
            'severity': 'high',
            'description': 'Command injection vulnerability detected - Command::new() with user input',
            'solution': 'Use Command::new() with separate arguments, validate input',
            'example_bad': 'Command::new("sh").arg("-c").arg(format!("ping {}", host))',
            'example_good': 'Command::new("ping").arg(host)',
            'cwe': 'CWE-78'
        }
    ]
    
    all_patterns = cmd_patterns
    
    for line_num, line in enumerate(lines, 1):
        for pattern_info in all_patterns:
            if re.search(pattern_info['pattern'], line, re.IGNORECASE):
                # Get the exact match
                match = re.search(pattern_info['pattern'], line, re.IGNORECASE)
                exact_match = match.group(0) if match else line.strip()
                
                findings.append({
                    'file': file_path,
                    'line': line_num,
                    'issue': pattern_info['issue_type'],
                    'severity': pattern_info['severity'],
                    'code': line.strip(),
                    'exact_match': exact_match,
                    'description': pattern_info['description'],
                    'solution': pattern_info['solution'],
                    'example_bad': pattern_info['example_bad'],
                    'example_good': pattern_info['example_good'],
                    'cwe': pattern_info['cwe'],
                    'context': get_context_lines(lines, line_num)
                })
    
    return findings

def scan_c_cpp_file(file_path, content, lines):
    """Scan C/C++ file for security vulnerabilities with detailed solutions"""
    findings = []
    
    # Buffer overflow patterns with specific solutions
    buffer_patterns = [
        {
            'pattern': r'strcpy\s*\(',
            'issue_type': 'buffer-overflow',
            'severity': 'high',
            'description': 'Buffer overflow vulnerability detected - strcpy() usage',
            'solution': 'Use strncpy() with proper bounds checking or strcpy_s()',
            'example_bad': 'strcpy(dest, src)',
            'example_good': 'strncpy(dest, src, sizeof(dest) - 1); dest[sizeof(dest) - 1] = "\\0";',
            'cwe': 'CWE-120'
        },
        {
            'pattern': r'strcat\s*\(',
            'issue_type': 'buffer-overflow',
            'severity': 'high',
            'description': 'Buffer overflow vulnerability detected - strcat() usage',
            'solution': 'Use strncat() with proper bounds checking',
            'example_bad': 'strcat(dest, src)',
            'example_good': 'strncat(dest, src, sizeof(dest) - strlen(dest) - 1);',
            'cwe': 'CWE-120'
        },
        {
            'pattern': r'sprintf\s*\(',
            'issue_type': 'buffer-overflow',
            'severity': 'high',
            'description': 'Buffer overflow vulnerability detected - sprintf() usage',
            'solution': 'Use snprintf() with proper bounds checking',
            'example_bad': 'sprintf(buffer, "Hello %s", name)',
            'example_good': 'snprintf(buffer, sizeof(buffer), "Hello %s", name)',
            'cwe': 'CWE-120'
        },
        {
            'pattern': r'gets\s*\(',
            'issue_type': 'buffer-overflow',
            'severity': 'critical',
            'description': 'Buffer overflow vulnerability detected - gets() usage',
            'solution': 'Use fgets() or getline() instead of gets()',
            'example_bad': 'gets(buffer)',
            'example_good': 'fgets(buffer, sizeof(buffer), stdin)',
            'cwe': 'CWE-120'
        }
    ]
    
    all_patterns = buffer_patterns
    
    for line_num, line in enumerate(lines, 1):
        for pattern_info in all_patterns:
            if re.search(pattern_info['pattern'], line, re.IGNORECASE):
                # Get the exact match
                match = re.search(pattern_info['pattern'], line, re.IGNORECASE)
                exact_match = match.group(0) if match else line.strip()
                
                findings.append({
                    'file': file_path,
                    'line': line_num,
                    'issue': pattern_info['issue_type'],
                    'severity': pattern_info['severity'],
                    'code': line.strip(),
                    'exact_match': exact_match,
                    'description': pattern_info['description'],
                    'solution': pattern_info['solution'],
                    'example_bad': pattern_info['example_bad'],
                    'example_good': pattern_info['example_good'],
                    'cwe': pattern_info['cwe'],
                    'context': get_context_lines(lines, line_num)
                })
    
    return findings

def get_context_lines(lines, line_num, context_size=3):
    """Get context lines around the vulnerable line"""
    start = max(0, line_num - context_size - 1)
    end = min(len(lines), line_num + context_size)
    return lines[start:end]

def normalize_and_prioritize(findings):
    """Normalize and prioritize findings"""
    # Simple prioritization based on severity
    severity_order = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1}
    
    def priority_key(finding):
        return severity_order.get(finding.get('severity', 'low'), 1)
    
    return sorted(findings, key=priority_key, reverse=True)

def explain_and_suggest(findings, detailed=False):
    """Generate explanations and suggestions for findings"""
    explanations = []
    
    for finding in findings:
        explanation = {
            'file': finding['file'],
            'line': finding['line'],
            'issue': finding['issue'],
            'severity': finding['severity'],
            'code': finding['code'],
            'exact_match': finding.get('exact_match', finding['code']),
            'description': finding.get('description', f"This line contains a {finding['issue']} vulnerability with {finding['severity']} severity."),
            'solution': finding.get('solution', f"Review and fix the {finding['issue']} vulnerability on line {finding['line']}."),
            'example_bad': finding.get('example_bad', ''),
            'example_good': finding.get('example_good', ''),
            'cwe': finding.get('cwe', ''),
            'context': finding['context']
        }
        explanations.append(explanation)
    
    return explanations