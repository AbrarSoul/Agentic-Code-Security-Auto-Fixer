# Security Policies Configuration
# Centralized security policy definitions for vulnerability detection

# CWE (Common Weakness Enumeration) mappings
CWE_MAPPINGS = {
    'sql-injection': {'cwe': 'CWE-89', 'owasp': 'A03:2021 - Injection', 'severity': 'high'},
    'nosql-injection': {'cwe': 'CWE-943', 'owasp': 'A03:2021 - Injection', 'severity': 'high'},
    'command-injection': {'cwe': 'CWE-78', 'owasp': 'A03:2021 - Injection', 'severity': 'high'},
    'ldap-injection': {'cwe': 'CWE-90', 'owasp': 'A03:2021 - Injection', 'severity': 'high'},
    'xss': {'cwe': 'CWE-79', 'owasp': 'A03:2021 - Injection', 'severity': 'high'},
    'path-traversal': {'cwe': 'CWE-22', 'owasp': 'A01:2021 - Broken Access Control', 'severity': 'high'},
    'weak-crypto': {'cwe': 'CWE-327', 'owasp': 'A02:2021 - Cryptographic Failures', 'severity': 'medium'},
    'insecure-randomness': {'cwe': 'CWE-330', 'owasp': 'A02:2021 - Cryptographic Failures', 'severity': 'medium'},
    'tls-issues': {'cwe': 'CWE-295', 'owasp': 'A02:2021 - Cryptographic Failures', 'severity': 'high'},
    'hardcoded-secret': {'cwe': 'CWE-798', 'owasp': 'A07:2021 - Identification and Authentication Failures', 'severity': 'high'},
    'code-injection': {'cwe': 'CWE-94', 'owasp': 'A03:2021 - Injection', 'severity': 'critical'},
    'buffer-overflow': {'cwe': 'CWE-120', 'owasp': 'A06:2021 - Vulnerable and Outdated Components', 'severity': 'high'},
    'memory-leak': {'cwe': 'CWE-401', 'owasp': 'A06:2021 - Vulnerable and Outdated Components', 'severity': 'medium'},
    'unsafe-code': {'cwe': 'CWE-119', 'owasp': 'A06:2021 - Vulnerable and Outdated Components', 'severity': 'medium'},
    'banned-api': {'cwe': 'CWE-477', 'owasp': 'A06:2021 - Vulnerable and Outdated Components', 'severity': 'medium'},
    'insecure-deserialization': {'cwe': 'CWE-502', 'owasp': 'A08:2021 - Software and Data Integrity Failures', 'severity': 'high'},
    'ssrf': {'cwe': 'CWE-918', 'owasp': 'A10:2021 - Server-Side Request Forgery', 'severity': 'high'},
    'xxe': {'cwe': 'CWE-611', 'owasp': 'A05:2021 - Security Misconfiguration', 'severity': 'high'},
    'race-condition': {'cwe': 'CWE-362', 'owasp': 'A04:2021 - Insecure Design', 'severity': 'medium'},
    'privilege-escalation': {'cwe': 'CWE-269', 'owasp': 'A01:2021 - Broken Access Control', 'severity': 'high'}
}

# Banned APIs and insecure patterns by language
BANNED_APIS = {
    'python': [
        'eval', 'exec', 'compile', '__import__', 'getattr', 'setattr', 'delattr',
        'hasattr', 'globals', 'locals', 'vars', 'dir', 'open', 'file', 'input',
        'raw_input', 'os.system', 'os.popen', 'os.exec*', 'subprocess.call',
        'subprocess.run', 'subprocess.Popen', 'pickle.loads', 'pickle.load',
        'marshal.loads', 'marshal.load', 'yaml.load', 'yaml.safe_load',
        'hashlib.md5', 'hashlib.sha1', 'random.random', 'random.randint',
        'ssl.wrap_socket', 'ssl.SSLContext', 'urllib.urlopen', 'urllib2.urlopen'
    ],
    'java': [
        'Runtime.exec', 'ProcessBuilder', 'Process.exec', 'System.exec',
        'Class.forName', 'ClassLoader.loadClass', 'Method.invoke',
        'Constructor.newInstance', 'ObjectInputStream.readObject',
        'XMLDecoder.readObject', 'XPath.evaluate', 'MessageDigest.getInstance',
        'Cipher.getInstance', 'SecureRandom.getInstance', 'SSLContext.getInstance',
        'TrustManager', 'HostnameVerifier', 'javax.net.ssl', 'java.security'
    ],
    'javascript': [
        'eval', 'Function', 'setTimeout', 'setInterval', 'document.write',
        'innerHTML', 'outerHTML', 'insertAdjacentHTML', 'execScript',
        'child_process.exec', 'child_process.spawn', 'child_process.fork',
        'fs.readFileSync', 'fs.writeFileSync', 'require', 'import',
        'Buffer.from', 'Buffer.alloc', 'crypto.createHash', 'crypto.randomBytes'
    ],
    'php': [
        'eval', 'exec', 'system', 'shell_exec', 'passthru', 'popen',
        'proc_open', 'file_get_contents', 'file_put_contents', 'fopen',
        'fwrite', 'fread', 'include', 'require', 'include_once', 'require_once',
        'create_function', 'call_user_func', 'call_user_func_array',
        'mysql_query', 'mysqli_query', 'PDO::query', 'md5', 'sha1'
    ],
    'c': [
        'strcpy', 'strcat', 'sprintf', 'gets', 'scanf', 'malloc', 'calloc',
        'realloc', 'free', 'memcpy', 'memmove', 'strncpy', 'strncat',
        'snprintf', 'fgets', 'fscanf', 'vfprintf', 'vsprintf', 'vsnprintf'
    ],
    'cpp': [
        'strcpy', 'strcat', 'sprintf', 'gets', 'scanf', 'malloc', 'calloc',
        'realloc', 'free', 'memcpy', 'memmove', 'strncpy', 'strncat',
        'snprintf', 'fgets', 'fscanf', 'vfprintf', 'vsprintf', 'vsnprintf',
        'std::string::c_str', 'std::vector::data', 'std::array::data'
    ]
}

# Security pattern definitions by vulnerability type
SECURITY_PATTERNS = {
    'python': {
        'sql-injection': [
            (r'execute\s*\(\s*["\'].*%[sd].*["\']', 'sql-injection', 'high'),
            (r'execute\s*\(\s*f["\'].*\{.*\}.*["\']', 'sql-injection', 'high'),
            (r'execute\s*\(\s*["\'].*\+.*["\']', 'sql-injection', 'high'),
            (r'cursor\.execute\s*\(\s*["\'].*%[sd].*["\']', 'sql-injection', 'high'),
            (r'cursor\.execute\s*\(\s*f["\'].*\{.*\}.*["\']', 'sql-injection', 'high'),
            (r'query\s*\(\s*["\'].*\+.*["\']', 'sql-injection', 'high'),
            (r'query\s*\(\s*f["\'].*\{.*\}.*["\']', 'sql-injection', 'high'),
        ],
        'command-injection': [
            (r'os\.system\s*\(', 'command-injection', 'high'),
            (r'subprocess\.call\s*\([^)]*shell\s*=\s*True', 'command-injection', 'high'),
            (r'subprocess\.run\s*\([^)]*shell\s*=\s*True', 'command-injection', 'high'),
            (r'subprocess\.Popen\s*\([^)]*shell\s*=\s*True', 'command-injection', 'high'),
            (r'os\.popen\s*\(', 'command-injection', 'high'),
            (r'os\.execv\s*\(', 'command-injection', 'high'),
            (r'os\.execve\s*\(', 'command-injection', 'high'),
        ],
        'code-injection': [
            (r'eval\s*\(', 'code-injection', 'critical'),
            (r'exec\s*\(', 'code-injection', 'critical'),
            (r'compile\s*\(', 'code-injection', 'critical'),
            (r'__import__\s*\(', 'code-injection', 'critical'),
            (r'getattr\s*\([^)]*,\s*[^)]*\)', 'code-injection', 'high'),
            (r'setattr\s*\([^)]*,\s*[^)]*\)', 'code-injection', 'high'),
        ],
        'xss': [
            (r'innerHTML\s*=', 'xss', 'high'),
            (r'outerHTML\s*=', 'xss', 'high'),
            (r'insertAdjacentHTML\s*\(', 'xss', 'high'),
            (r'document\.write\s*\(', 'xss', 'high'),
            (r'print\s*\(\s*[^)]*\+.*\)', 'xss', 'medium'),
            (r'echo\s*\(\s*[^)]*\+.*\)', 'xss', 'medium'),
        ],
        'path-traversal': [
            (r'open\s*\(\s*[^)]*\+.*\)', 'path-traversal', 'high'),
            (r'file\s*\(\s*[^)]*\+.*\)', 'path-traversal', 'high'),
            (r'os\.path\.join\s*\([^)]*\+.*\)', 'path-traversal', 'high'),
            (r'os\.path\.abspath\s*\(\s*[^)]*\+.*\)', 'path-traversal', 'high'),
            (r'os\.path\.realpath\s*\(\s*[^)]*\+.*\)', 'path-traversal', 'high'),
            (r'\.\./', 'path-traversal', 'high'),
            (r'\.\.\\', 'path-traversal', 'high'),
        ],
        'weak-crypto': [
            (r'hashlib\.md5\s*\(', 'weak-crypto', 'medium'),
            (r'hashlib\.sha1\s*\(', 'weak-crypto', 'medium'),
            (r'DES\s*\(', 'weak-crypto', 'high'),
            (r'RC4\s*\(', 'weak-crypto', 'high'),
            (r'MD5\s*\(', 'weak-crypto', 'medium'),
            (r'SHA1\s*\(', 'weak-crypto', 'medium'),
        ],
        'hardcoded-secret': [
            (r'["\'](?:password|passwd|pwd|secret|key|token|api_key|apikey)\s*["\']\s*:\s*["\'][^"\']+["\']', 'hardcoded-secret', 'high'),
            (r'password\s*=\s*["\'][^"\']+["\']', 'hardcoded-secret', 'high'),
            (r'secret\s*=\s*["\'][^"\']+["\']', 'hardcoded-secret', 'high'),
            (r'api_key\s*=\s*["\'][^"\']+["\']', 'hardcoded-secret', 'high'),
            (r'token\s*=\s*["\'][^"\']+["\']', 'hardcoded-secret', 'high'),
        ],
        'banned-api': [
            # Dangerous deserialization APIs
            (r'pickle\.loads?\s*\(', 'banned-api', 'high'),
            (r'marshal\.loads?\s*\(', 'banned-api', 'high'),
            (r'yaml\.load\s*\(', 'banned-api', 'high'),
            (r'json\.loads?\s*\([^)]*\)', 'banned-api', 'medium'),
            
            # Dangerous input functions
            (r'input\s*\(', 'banned-api', 'medium'),
            (r'raw_input\s*\(', 'banned-api', 'medium'),
            
            # Dangerous code execution APIs
            (r'eval\s*\(', 'banned-api', 'critical'),
            (r'exec\s*\(', 'banned-api', 'critical'),
            (r'compile\s*\(', 'banned-api', 'critical'),
            (r'__import__\s*\(', 'banned-api', 'critical'),
            
            # Dangerous reflection APIs
            (r'getattr\s*\([^)]*,\s*[^)]*\)', 'banned-api', 'high'),
            (r'setattr\s*\([^)]*,\s*[^)]*\)', 'banned-api', 'high'),
            (r'delattr\s*\([^)]*,\s*[^)]*\)', 'banned-api', 'high'),
            (r'hasattr\s*\([^)]*,\s*[^)]*\)', 'banned-api', 'medium'),
            
            # Dangerous global access APIs
            (r'globals\s*\(', 'banned-api', 'high'),
            (r'locals\s*\(', 'banned-api', 'high'),
            (r'vars\s*\(', 'banned-api', 'medium'),
            (r'dir\s*\(', 'banned-api', 'low'),
            
            # Dangerous file operations
            (r'open\s*\([^)]*\)', 'banned-api', 'medium'),
            (r'file\s*\([^)]*\)', 'banned-api', 'medium'),
            
            # Dangerous subprocess APIs
            (r'os\.system\s*\(', 'banned-api', 'high'),
            (r'os\.popen\s*\(', 'banned-api', 'high'),
            (r'os\.execv\s*\(', 'banned-api', 'high'),
            (r'os\.execve\s*\(', 'banned-api', 'high'),
            (r'subprocess\.call\s*\([^)]*shell\s*=\s*True', 'banned-api', 'high'),
            (r'subprocess\.run\s*\([^)]*shell\s*=\s*True', 'banned-api', 'high'),
            (r'subprocess\.Popen\s*\([^)]*shell\s*=\s*True', 'banned-api', 'high'),
            
            # Weak cryptographic APIs
            (r'hashlib\.md5\s*\(', 'banned-api', 'medium'),
            (r'hashlib\.sha1\s*\(', 'banned-api', 'medium'),
            (r'random\.random\s*\(', 'banned-api', 'medium'),
            (r'random\.randint\s*\(', 'banned-api', 'medium'),
            
            # Deprecated SSL APIs
            (r'ssl\.wrap_socket\s*\(', 'banned-api', 'medium'),
            (r'urllib\.urlopen\s*\(', 'banned-api', 'medium'),
            (r'urllib2\.urlopen\s*\(', 'banned-api', 'medium'),
        ]
    },
    'javascript': {
        'sql-injection': [
            (r'query\s*\(\s*["\'].*\+.*["\']', 'sql-injection', 'high'),
            (r'execute\s*\(\s*["\'].*\+.*["\']', 'sql-injection', 'high'),
            (r'query\s*\(\s*`.*\$\{.*\}.*`', 'sql-injection', 'high'),
            (r'execute\s*\(\s*`.*\$\{.*\}.*`', 'sql-injection', 'high'),
            (r'connection\.query\s*\(\s*["\'].*\+.*["\']', 'sql-injection', 'high'),
            (r'db\.query\s*\(\s*["\'].*\+.*["\']', 'sql-injection', 'high'),
        ],
        'command-injection': [
            (r'child_process\.exec\s*\(', 'command-injection', 'high'),
            (r'child_process\.spawn\s*\(', 'command-injection', 'high'),
            (r'child_process\.fork\s*\(', 'command-injection', 'high'),
            (r'child_process\.execFile\s*\(', 'command-injection', 'high'),
            (r'require\s*\(\s*["\']child_process["\']', 'command-injection', 'medium'),
        ],
        'code-injection': [
            (r'eval\s*\(', 'code-injection', 'critical'),
            (r'Function\s*\(', 'code-injection', 'critical'),
            (r'setTimeout\s*\(\s*[^)]*\+.*\)', 'code-injection', 'high'),
            (r'setInterval\s*\(\s*[^)]*\+.*\)', 'code-injection', 'high'),
            (r'new Function\s*\(', 'code-injection', 'critical'),
        ],
        'xss': [
            (r'innerHTML\s*=', 'xss', 'high'),
            (r'outerHTML\s*=', 'xss', 'high'),
            (r'insertAdjacentHTML\s*\(', 'xss', 'high'),
            (r'document\.write\s*\(', 'xss', 'high'),
            (r'document\.writeln\s*\(', 'xss', 'high'),
            (r'\.html\s*\(', 'xss', 'high'),
        ],
        'path-traversal': [
            (r'fs\.readFile\s*\(\s*[^)]*\+.*\)', 'path-traversal', 'high'),
            (r'fs\.writeFile\s*\(\s*[^)]*\+.*\)', 'path-traversal', 'high'),
            (r'fs\.readFileSync\s*\(\s*[^)]*\+.*\)', 'path-traversal', 'high'),
            (r'fs\.writeFileSync\s*\(\s*[^)]*\+.*\)', 'path-traversal', 'high'),
            (r'path\.join\s*\([^)]*\+.*\)', 'path-traversal', 'high'),
            (r'\.\./', 'path-traversal', 'high'),
        ],
        'weak-crypto': [
            (r'crypto\.createHash\s*\(\s*["\']md5["\']', 'weak-crypto', 'medium'),
            (r'crypto\.createHash\s*\(\s*["\']sha1["\']', 'weak-crypto', 'medium'),
            (r'crypto\.createHash\s*\(\s*["\']md4["\']', 'weak-crypto', 'high'),
            (r'crypto\.createCipher\s*\(', 'weak-crypto', 'high'),
            (r'crypto\.createDecipher\s*\(', 'weak-crypto', 'high'),
        ],
        'hardcoded-secret': [
            (r'["\'](?:password|passwd|pwd|secret|key|token|api_key|apikey)\s*["\']\s*:\s*["\'][^"\']+["\']', 'hardcoded-secret', 'high'),
            (r'password\s*:\s*["\'][^"\']+["\']', 'hardcoded-secret', 'high'),
            (r'secret\s*:\s*["\'][^"\']+["\']', 'hardcoded-secret', 'high'),
            (r'apiKey\s*:\s*["\'][^"\']+["\']', 'hardcoded-secret', 'high'),
            (r'const\s+\w*[Ss]ecret\s*=\s*["\'][^"\']+["\']', 'hardcoded-secret', 'high'),
        ],
        'banned-api': [
            # Dangerous code execution APIs
            (r'eval\s*\(', 'banned-api', 'critical'),
            (r'Function\s*\(', 'banned-api', 'critical'),
            (r'setTimeout\s*\(\s*[^)]*\+.*\)', 'banned-api', 'high'),
            (r'setInterval\s*\(\s*[^)]*\+.*\)', 'banned-api', 'high'),
            (r'new Function\s*\(', 'banned-api', 'critical'),
            
            # Dangerous DOM manipulation APIs
            (r'innerHTML\s*=', 'banned-api', 'high'),
            (r'outerHTML\s*=', 'banned-api', 'high'),
            (r'insertAdjacentHTML\s*\(', 'banned-api', 'high'),
            (r'document\.write\s*\(', 'banned-api', 'high'),
            (r'document\.writeln\s*\(', 'banned-api', 'high'),
            
            # Dangerous subprocess APIs
            (r'child_process\.exec\s*\(', 'banned-api', 'high'),
            (r'child_process\.spawn\s*\(', 'banned-api', 'high'),
            (r'child_process\.fork\s*\(', 'banned-api', 'high'),
            (r'child_process\.execFile\s*\(', 'banned-api', 'high'),
            
            # Dangerous file system APIs
            (r'fs\.readFileSync\s*\(', 'banned-api', 'medium'),
            (r'fs\.writeFileSync\s*\(', 'banned-api', 'medium'),
            
            # Dangerous require/import APIs
            (r'require\s*\(\s*["\']child_process["\']', 'banned-api', 'medium'),
            (r'import\s*.*from\s*["\']child_process["\']', 'banned-api', 'medium'),
            
            # Weak cryptographic APIs
            (r'crypto\.createHash\s*\(\s*["\']md5["\']', 'banned-api', 'medium'),
            (r'crypto\.createHash\s*\(\s*["\']sha1["\']', 'banned-api', 'medium'),
            (r'crypto\.createHash\s*\(\s*["\']md4["\']', 'banned-api', 'high'),
            (r'crypto\.createCipher\s*\(', 'banned-api', 'high'),
            (r'crypto\.createDecipher\s*\(', 'banned-api', 'high'),
            
            # Dangerous Buffer APIs
            (r'Buffer\.from\s*\(', 'banned-api', 'medium'),
            (r'Buffer\.alloc\s*\(', 'banned-api', 'medium'),
        ]
    },
    'java': {
        'sql-injection': [
            (r'Statement\.executeQuery\s*\(\s*["\'].*\+.*["\']', 'sql-injection', 'high'),
            (r'Statement\.executeUpdate\s*\(\s*["\'].*\+.*["\']', 'sql-injection', 'high'),
            (r'Statement\.execute\s*\(\s*["\'].*\+.*["\']', 'sql-injection', 'high'),
            (r'createStatement\s*\(\)', 'sql-injection', 'medium'),
            (r'PreparedStatement\s*\(\s*["\'].*\+.*["\']', 'sql-injection', 'high'),
        ],
        'command-injection': [
            (r'Runtime\.getRuntime\(\)\.exec\s*\(', 'command-injection', 'high'),
            (r'ProcessBuilder\s*\(', 'command-injection', 'high'),
            (r'Process\.exec\s*\(', 'command-injection', 'high'),
            (r'System\.exec\s*\(', 'command-injection', 'high'),
        ],
        'code-injection': [
            (r'Class\.forName\s*\(', 'code-injection', 'high'),
            (r'ClassLoader\.loadClass\s*\(', 'code-injection', 'high'),
            (r'Method\.invoke\s*\(', 'code-injection', 'high'),
            (r'Constructor\.newInstance\s*\(', 'code-injection', 'high'),
        ],
        'xss': [
            (r'response\.getWriter\(\)\.print\s*\(', 'xss', 'high'),
            (r'response\.getWriter\(\)\.println\s*\(', 'xss', 'high'),
            (r'out\.print\s*\(', 'xss', 'high'),
            (r'out\.println\s*\(', 'xss', 'high'),
            (r'System\.out\.print\s*\(', 'xss', 'medium'),
        ],
        'path-traversal': [
            (r'new File\s*\(\s*[^)]*\+.*\)', 'path-traversal', 'high'),
            (r'FileInputStream\s*\(\s*[^)]*\+.*\)', 'path-traversal', 'high'),
            (r'FileOutputStream\s*\(\s*[^)]*\+.*\)', 'path-traversal', 'high'),
            (r'Paths\.get\s*\(\s*[^)]*\+.*\)', 'path-traversal', 'high'),
            (r'\.\./', 'path-traversal', 'high'),
        ],
        'weak-crypto': [
            (r'MessageDigest\.getInstance\s*\(\s*["\']MD5["\']', 'weak-crypto', 'medium'),
            (r'MessageDigest\.getInstance\s*\(\s*["\']SHA1["\']', 'weak-crypto', 'medium'),
            (r'MessageDigest\.getInstance\s*\(\s*["\']MD4["\']', 'weak-crypto', 'high'),
            (r'Cipher\.getInstance\s*\(\s*["\']DES["\']', 'weak-crypto', 'high'),
            (r'Cipher\.getInstance\s*\(\s*["\']RC4["\']', 'weak-crypto', 'high'),
        ],
        'hardcoded-secret': [
            (r'["\'](?:password|passwd|pwd|secret|key|token|apiKey|api_key)\s*["\']\s*:\s*["\'][^"\']+["\']', 'hardcoded-secret', 'high'),
            (r'password\s*=\s*["\'][^"\']+["\']', 'hardcoded-secret', 'high'),
            (r'secret\s*=\s*["\'][^"\']+["\']', 'hardcoded-secret', 'high'),
            (r'String\s+\w*[Ss]ecret\s*=\s*["\'][^"\']+["\']', 'hardcoded-secret', 'high'),
        ],
        'banned-api': [
            # Dangerous command execution APIs
            (r'Runtime\.getRuntime\(\)\.exec\s*\(', 'banned-api', 'high'),
            (r'ProcessBuilder\s*\(', 'banned-api', 'high'),
            (r'Process\.exec\s*\(', 'banned-api', 'high'),
            (r'System\.exec\s*\(', 'banned-api', 'high'),
            
            # Dangerous reflection APIs
            (r'Class\.forName\s*\(', 'banned-api', 'high'),
            (r'ClassLoader\.loadClass\s*\(', 'banned-api', 'high'),
            (r'Method\.invoke\s*\(', 'banned-api', 'high'),
            (r'Constructor\.newInstance\s*\(', 'banned-api', 'high'),
            
            # Dangerous deserialization APIs
            (r'ObjectInputStream\.readObject\s*\(', 'banned-api', 'high'),
            (r'XMLDecoder\.readObject\s*\(', 'banned-api', 'high'),
            (r'XPath\.evaluate\s*\(', 'banned-api', 'high'),
            
            # Weak cryptographic APIs
            (r'MessageDigest\.getInstance\s*\(\s*["\']MD5["\']', 'banned-api', 'medium'),
            (r'MessageDigest\.getInstance\s*\(\s*["\']SHA1["\']', 'banned-api', 'medium'),
            (r'MessageDigest\.getInstance\s*\(\s*["\']MD4["\']', 'banned-api', 'high'),
            (r'Cipher\.getInstance\s*\(\s*["\']DES["\']', 'banned-api', 'high'),
            (r'Cipher\.getInstance\s*\(\s*["\']RC4["\']', 'banned-api', 'high'),
            (r'SecureRandom\.getInstance\s*\(\s*["\']SHA1PRNG["\']', 'banned-api', 'medium'),
            
            # Dangerous SSL APIs
            (r'SSLContext\.getInstance\s*\(\s*["\']SSL["\']', 'banned-api', 'medium'),
            (r'TrustManager\s*', 'banned-api', 'medium'),
            (r'HostnameVerifier\s*', 'banned-api', 'medium'),
            (r'javax\.net\.ssl\s*', 'banned-api', 'medium'),
            (r'java\.security\s*', 'banned-api', 'medium'),
        ]
    }
}

# Severity scoring weights
SEVERITY_WEIGHTS = {
    'critical': 100,
    'high': 80,
    'medium': 60,
    'low': 40,
    'info': 20
}

# CWE priority weights (higher = more critical)
CWE_PRIORITY_WEIGHTS = {
    'CWE-89': 95,    # SQL Injection
    'CWE-78': 95,    # Command Injection
    'CWE-79': 90,    # XSS
    'CWE-22': 90,    # Path Traversal
    'CWE-94': 100,   # Code Injection
    'CWE-327': 70,   # Weak Crypto
    'CWE-330': 70,   # Insecure Randomness
    'CWE-295': 85,   # TLS Issues
    'CWE-798': 85,   # Hardcoded Secrets
    'CWE-120': 90,   # Buffer Overflow
    'CWE-401': 60,   # Memory Leak
    'CWE-119': 70,   # Unsafe Code
    'CWE-477': 60,   # Banned API
    'CWE-502': 85,   # Insecure Deserialization
    'CWE-918': 80,   # SSRF
    'CWE-611': 80,   # XXE
    'CWE-362': 50,   # Race Condition
    'CWE-269': 75,   # Privilege Escalation
    'CWE-90': 90,    # LDAP Injection
    'CWE-943': 90,   # NoSQL Injection
}

# Security category mappings
SECURITY_CATEGORIES = {
    'CWE-89': 'Injection',
    'CWE-78': 'Injection',
    'CWE-79': 'Injection',
    'CWE-22': 'Access Control',
    'CWE-94': 'Injection',
    'CWE-327': 'Cryptography',
    'CWE-330': 'Cryptography',
    'CWE-295': 'Cryptography',
    'CWE-798': 'Authentication',
    'CWE-120': 'Memory Management',
    'CWE-401': 'Memory Management',
    'CWE-119': 'Memory Management',
    'CWE-477': 'API Misuse',
    'CWE-502': 'Data Integrity',
    'CWE-918': 'Network Security',
    'CWE-611': 'Configuration',
    'CWE-362': 'Concurrency',
    'CWE-269': 'Access Control',
    'CWE-90': 'Injection',
    'CWE-943': 'Injection',
}

# CWE descriptions
CWE_DESCRIPTIONS = {
    'CWE-89': 'SQL Injection - Improper neutralization of special elements used in an SQL command',
    'CWE-78': 'Command Injection - Improper neutralization of special elements used in an OS command',
    'CWE-79': 'Cross-site Scripting - Improper neutralization of input during web page generation',
    'CWE-22': 'Path Traversal - Improper limitation of a pathname to a restricted directory',
    'CWE-94': 'Code Injection - Improper control of generation of code',
    'CWE-327': 'Use of a Broken or Risky Cryptographic Algorithm',
    'CWE-330': 'Use of Insufficiently Random Values',
    'CWE-295': 'Improper Certificate Validation',
    'CWE-798': 'Use of Hard-coded Credentials',
    'CWE-120': 'Buffer Copy without Checking Size of Input',
    'CWE-401': 'Missing Release of Memory after Effective Lifetime',
    'CWE-119': 'Improper Restriction of Operations within the Bounds of a Memory Buffer',
    'CWE-477': 'Use of Obsolete Function',
    'CWE-502': 'Deserialization of Untrusted Data',
    'CWE-918': 'Server-Side Request Forgery',
    'CWE-611': 'Improper Restriction of XML External Entity Reference',
    'CWE-362': 'Concurrent Execution using Shared Resource with Improper Synchronization',
    'CWE-269': 'Improper Privilege Management',
    'CWE-90': 'LDAP Injection - Improper neutralization of special elements used in an LDAP query',
    'CWE-943': 'NoSQL Injection - Improper neutralization of special elements used in a NoSQL command',
}

# Policy configuration functions
def get_cwe_mapping(issue_type):
    """Get CWE mapping for an issue type"""
    return CWE_MAPPINGS.get(issue_type, {'cwe': 'CWE-000', 'owasp': 'Unknown', 'severity': 'medium'})

def get_banned_apis(language):
    """Get banned APIs for a specific language"""
    return BANNED_APIS.get(language, [])

def get_security_patterns(language, vulnerability_type=None):
    """Get security patterns for a language and optionally specific vulnerability type"""
    if language not in SECURITY_PATTERNS:
        return []
    
    if vulnerability_type:
        return SECURITY_PATTERNS[language].get(vulnerability_type, [])
    else:
        # Return all patterns for the language
        all_patterns = []
        for patterns in SECURITY_PATTERNS[language].values():
            all_patterns.extend(patterns)
        return all_patterns

def get_severity_weight(severity):
    """Get severity weight for scoring"""
    return SEVERITY_WEIGHTS.get(severity, 60)

def get_cwe_priority(cwe):
    """Get CWE priority weight"""
    return CWE_PRIORITY_WEIGHTS.get(cwe, 50)

def get_security_category(cwe):
    """Get security category from CWE"""
    return SECURITY_CATEGORIES.get(cwe, 'General')

def get_cwe_description(cwe):
    """Get CWE description"""
    return CWE_DESCRIPTIONS.get(cwe, 'Security vulnerability detected')

def calculate_priority_score(severity, cwe):
    """Calculate combined priority score"""
    severity_score = get_severity_weight(severity)
    cwe_score = get_cwe_priority(cwe)
    return (severity_score * 0.6) + (cwe_score * 0.4)

def is_vulnerability_enabled(vulnerability_type):
    """Check if a vulnerability type is enabled for scanning"""
    return vulnerability_type in CWE_MAPPINGS

def get_all_vulnerability_types():
    """Get all supported vulnerability types"""
    return list(CWE_MAPPINGS.keys())

def get_supported_languages():
    """Get all supported languages"""
    return list(SECURITY_PATTERNS.keys())

def validate_policy():
    """Validate the security policy configuration"""
    errors = []
    
    # Check for missing CWE mappings
    for vuln_type in get_all_vulnerability_types():
        if vuln_type not in CWE_MAPPINGS:
            errors.append(f"Missing CWE mapping for {vuln_type}")
    
    # Check for missing patterns
    for language in get_supported_languages():
        if language not in SECURITY_PATTERNS:
            errors.append(f"Missing security patterns for {language}")
    
    return errors

# Export all policy data
POLICY_EXPORTS = {
    'CWE_MAPPINGS': CWE_MAPPINGS,
    'BANNED_APIS': BANNED_APIS,
    'SECURITY_PATTERNS': SECURITY_PATTERNS,
    'SEVERITY_WEIGHTS': SEVERITY_WEIGHTS,
    'CWE_PRIORITY_WEIGHTS': CWE_PRIORITY_WEIGHTS,
    'SECURITY_CATEGORIES': SECURITY_CATEGORIES,
    'CWE_DESCRIPTIONS': CWE_DESCRIPTIONS,
}

