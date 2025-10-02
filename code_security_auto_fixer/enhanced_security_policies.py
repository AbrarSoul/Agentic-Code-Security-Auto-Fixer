# Enhanced Security Policies with Exact Solutions
# Provides precise detection with exact line numbers, lines, issues, and solutions

import re
from typing import Dict, List, Tuple, Any

# Enhanced security pattern definitions with exact solutions
ENHANCED_SECURITY_PATTERNS = {
    'python': {
        'sql-injection': [
            {
                'pattern': r'execute\s*\(\s*["\'].*%[sd].*["\']',
                'issue_type': 'sql-injection',
                'severity': 'high',
                'description': 'SQL Injection via string formatting in execute()',
                'exact_solution': '''# VULNERABLE CODE:
cursor.execute("SELECT * FROM users WHERE id = %s" % user_id)

# SECURE SOLUTION:
cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))
# OR use parameterized queries:
cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))'''
            },
            {
                'pattern': r'execute\s*\(\s*f["\'].*\{.*\}.*["\']',
                'issue_type': 'sql-injection',
                'severity': 'high',
                'description': 'SQL Injection via f-string formatting in execute()',
                'exact_solution': '''# VULNERABLE CODE:
cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")

# SECURE SOLUTION:
cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))
# OR use parameterized queries:
cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))'''
            },
            {
                'pattern': r'execute\s*\(\s*["\'].*\+.*["\']',
                'issue_type': 'sql-injection',
                'severity': 'high',
                'description': 'SQL Injection via string concatenation in execute()',
                'exact_solution': '''# VULNERABLE CODE:
cursor.execute("SELECT * FROM users WHERE name = '" + user_name + "'")

# SECURE SOLUTION:
cursor.execute("SELECT * FROM users WHERE name = %s", (user_name,))
# OR use parameterized queries:
cursor.execute("SELECT * FROM users WHERE name = ?", (user_name,))'''
            }
        ],
        'command-injection': [
            {
                'pattern': r'os\.system\s*\(',
                'issue_type': 'command-injection',
                'severity': 'high',
                'description': 'Command Injection via os.system()',
                'exact_solution': '''# VULNERABLE CODE:
os.system(f"echo {user_input}")

# SECURE SOLUTION:
import subprocess
# Use subprocess with shell=False and proper argument handling:
subprocess.run(['echo', user_input], shell=False, check=True)
# OR use shlex.quote for shell commands:
import shlex
subprocess.run(f"echo {shlex.quote(user_input)}", shell=True)'''
            },
            {
                'pattern': r'subprocess\.call\s*\([^)]*shell\s*=\s*True',
                'issue_type': 'command-injection',
                'severity': 'high',
                'description': 'Command Injection via subprocess.call with shell=True',
                'exact_solution': '''# VULNERABLE CODE:
subprocess.call(f"echo {user_input}", shell=True)

# SECURE SOLUTION:
import subprocess
# Use shell=False and pass arguments as list:
subprocess.call(['echo', user_input], shell=False)
# OR use shlex.quote for shell commands:
import shlex
subprocess.call(f"echo {shlex.quote(user_input)}", shell=True)'''
            }
        ],
        'code-injection': [
            {
                'pattern': r'eval\s*\(',
                'issue_type': 'code-injection',
                'severity': 'critical',
                'description': 'Code Injection via eval() function',
                'exact_solution': '''# VULNERABLE CODE:
result = eval(user_input)

# SECURE SOLUTION:
# Use safe alternatives based on your needs:
# For mathematical expressions:
import ast
result = ast.literal_eval(user_input)  # Only for literals
# For JSON data:
import json
result = json.loads(user_input)
# For configuration, use config parsers or safe evaluation libraries'''
            },
            {
                'pattern': r'exec\s*\(',
                'issue_type': 'code-injection',
                'severity': 'critical',
                'description': 'Code Injection via exec() function',
                'exact_solution': '''# VULNERABLE CODE:
exec(user_input)

# SECURE SOLUTION:
# Avoid exec() entirely. Use alternatives:
# For dynamic imports:
import importlib
module = importlib.import_module(module_name)
# For configuration:
import configparser
config = configparser.ConfigParser()
config.read('config.ini')
# For safe code execution, use restricted environments or sandboxing'''
            }
        ],
        'xss': [
            {
                'pattern': r'innerHTML\s*=',
                'issue_type': 'xss',
                'severity': 'high',
                'description': 'Cross-Site Scripting via innerHTML assignment',
                'exact_solution': '''# VULNERABLE CODE:
element.innerHTML = user_input

# SECURE SOLUTION:
# Use textContent for plain text:
element.textContent = user_input
# OR sanitize HTML input:
import html
element.innerHTML = html.escape(user_input)
# OR use a proper HTML sanitizer library like bleach'''
            }
        ],
        'path-traversal': [
            {
                'pattern': r'open\s*\(\s*[^)]*\+.*\)',
                'issue_type': 'path-traversal',
                'severity': 'high',
                'description': 'Path Traversal via string concatenation in open()',
                'exact_solution': '''# VULNERABLE CODE:
with open("/uploads/" + filename, "r") as f:
    content = f.read()

# SECURE SOLUTION:
import os
# Validate and sanitize the filename:
safe_filename = os.path.basename(filename)
if ".." in safe_filename or safe_filename.startswith("/"):
    raise ValueError("Invalid filename")
safe_path = os.path.join("/uploads", safe_filename)
# Ensure the path is within allowed directory:
if not safe_path.startswith("/uploads/"):
    raise ValueError("Path traversal detected")
with open(safe_path, "r") as f:
    content = f.read()'''
            },
            {
                'pattern': r'\.\./',
                'issue_type': 'path-traversal',
                'severity': 'high',
                'description': 'Path Traversal via ../ directory traversal',
                'exact_solution': '''# VULNERABLE CODE:
file_path = "/uploads/" + user_input  # user_input = "../../etc/passwd"

# SECURE SOLUTION:
import os
# Use os.path.basename to prevent directory traversal:
safe_filename = os.path.basename(user_input)
# Validate filename doesn't contain dangerous patterns:
if ".." in safe_filename or safe_filename.startswith("/"):
    raise ValueError("Invalid filename")
# Use os.path.join for safe path construction:
safe_path = os.path.join("/uploads", safe_filename)
# Verify path is within allowed directory:
if not os.path.abspath(safe_path).startswith(os.path.abspath("/uploads")):
    raise ValueError("Path traversal detected")'''
            }
        ],
        'weak-crypto': [
            {
                'pattern': r'hashlib\.md5\s*\(',
                'issue_type': 'weak-crypto',
                'severity': 'medium',
                'description': 'Weak cryptographic hash function MD5',
                'exact_solution': '''# VULNERABLE CODE:
import hashlib
hash_value = hashlib.md5(password.encode()).hexdigest()

# SECURE SOLUTION:
import hashlib
# Use SHA-256 or stronger:
hash_value = hashlib.sha256(password.encode()).hexdigest()
# For password hashing, use bcrypt or Argon2:
import bcrypt
hash_value = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())
# OR use Argon2:
from argon2 import PasswordHasher
ph = PasswordHasher()
hash_value = ph.hash(password)'''
            }
        ],
        'hardcoded-secret': [
            {
                'pattern': r'password\s*=\s*["\'][^"\']+["\']',
                'issue_type': 'hardcoded-secret',
                'severity': 'high',
                'description': 'Hardcoded password in source code',
                'exact_solution': '''# VULNERABLE CODE:
password = "mysecretpassword123"

# SECURE SOLUTION:
import os
# Use environment variables:
password = os.getenv('DB_PASSWORD')
if not password:
    raise ValueError("DB_PASSWORD environment variable not set")
# OR use a configuration file (not in version control):
import configparser
config = configparser.ConfigParser()
config.read('config.ini')
password = config.get('database', 'password')
# OR use a secrets management system like HashiCorp Vault'''
            }
        ],
        'banned-api': [
            {
                'pattern': r'pickle\.loads?\s*\(',
                'issue_type': 'banned-api',
                'severity': 'high',
                'description': 'Dangerous pickle deserialization - can execute arbitrary code',
                'exact_solution': '''# VULNERABLE CODE:
import pickle
data = pickle.loads(user_input)

# SECURE SOLUTION:
# Avoid pickle entirely for untrusted data. Use alternatives:
import json
data = json.loads(user_input)  # For JSON data
# OR use safe serialization formats like YAML with safe_load:
import yaml
data = yaml.safe_load(user_input)
# OR use protocol buffers or other safe serialization libraries'''
            },
            {
                'pattern': r'marshal\.loads?\s*\(',
                'issue_type': 'banned-api',
                'severity': 'high',
                'description': 'Dangerous marshal deserialization - can execute arbitrary code',
                'exact_solution': '''# VULNERABLE CODE:
import marshal
data = marshal.loads(user_input)

# SECURE SOLUTION:
# Avoid marshal entirely for untrusted data. Use alternatives:
import json
data = json.loads(user_input)  # For JSON data
# OR use safe serialization formats:
import yaml
data = yaml.safe_load(user_input)
# OR use protocol buffers or other safe serialization libraries'''
            },
            {
                'pattern': r'yaml\.load\s*\(',
                'issue_type': 'banned-api',
                'severity': 'high',
                'description': 'Dangerous YAML deserialization - can execute arbitrary code',
                'exact_solution': '''# VULNERABLE CODE:
import yaml
data = yaml.load(user_input)

# SECURE SOLUTION:
# Use yaml.safe_load instead of yaml.load:
import yaml
data = yaml.safe_load(user_input)
# OR use json for simple data structures:
import json
data = json.loads(user_input)'''
            },
            {
                'pattern': r'json\.loads?\s*\([^)]*\)',
                'issue_type': 'banned-api',
                'severity': 'medium',
                'description': 'Potentially unsafe JSON deserialization',
                'exact_solution': '''# VULNERABLE CODE:
data = json.loads(user_input)

# SECURE SOLUTION:
import json
# Validate input before parsing:
if not isinstance(user_input, str):
    raise ValueError("Input must be a string")
# Use json.loads with proper error handling:
try:
    data = json.loads(user_input)
except json.JSONDecodeError as e:
    raise ValueError(f"Invalid JSON: {e}")
# For untrusted data, consider using a JSON schema validator'''
            },
            {
                'pattern': r'eval\s*\(',
                'issue_type': 'banned-api',
                'severity': 'critical',
                'description': 'Dangerous eval() function - can execute arbitrary code',
                'exact_solution': '''# VULNERABLE CODE:
result = eval(user_input)

# SECURE SOLUTION:
# Use safe alternatives based on your needs:
# For mathematical expressions:
import ast
result = ast.literal_eval(user_input)  # Only for literals
# For JSON data:
import json
result = json.loads(user_input)
# For configuration, use config parsers or safe evaluation libraries'''
            },
            {
                'pattern': r'exec\s*\(',
                'issue_type': 'banned-api',
                'severity': 'critical',
                'description': 'Dangerous exec() function - can execute arbitrary code',
                'exact_solution': '''# VULNERABLE CODE:
exec(user_input)

# SECURE SOLUTION:
# Avoid exec() entirely. Use alternatives:
# For dynamic imports:
import importlib
module = importlib.import_module(module_name)
# For configuration:
import configparser
config = configparser.ConfigParser()
config.read('config.ini')
# For safe code execution, use restricted environments or sandboxing'''
            },
            {
                'pattern': r'compile\s*\(',
                'issue_type': 'banned-api',
                'severity': 'critical',
                'description': 'Dangerous compile() function - can compile arbitrary code',
                'exact_solution': '''# VULNERABLE CODE:
code = compile(user_input, '<string>', 'exec')

# SECURE SOLUTION:
# Avoid compile() with user input entirely. Use alternatives:
# For configuration parsing:
import configparser
config = configparser.ConfigParser()
config.read('config.ini')
# For safe code execution, use restricted environments or sandboxing
# If you must use compile(), validate the input thoroughly'''
            },
            {
                'pattern': r'__import__\s*\(',
                'issue_type': 'banned-api',
                'severity': 'critical',
                'description': 'Dangerous __import__() function - can import arbitrary modules',
                'exact_solution': '''# VULNERABLE CODE:
module = __import__(user_input)

# SECURE SOLUTION:
# Use importlib.import_module with validation:
import importlib
# Validate module name against whitelist:
allowed_modules = ['os', 'sys', 'json', 'math']
if user_input in allowed_modules:
    module = importlib.import_module(user_input)
else:
    raise ValueError("Module not allowed")
# OR use a predefined mapping of allowed modules'''
            },
            {
                'pattern': r'getattr\s*\([^)]*,\s*[^)]*\)',
                'issue_type': 'banned-api',
                'severity': 'high',
                'description': 'Dangerous getattr() function - can access arbitrary attributes',
                'exact_solution': '''# VULNERABLE CODE:
value = getattr(obj, user_input)

# SECURE SOLUTION:
# Validate attribute name against whitelist:
allowed_attrs = ['name', 'value', 'status']
if user_input in allowed_attrs:
    value = getattr(obj, user_input)
else:
    raise ValueError("Attribute not allowed")
# OR use a predefined mapping of allowed attributes'''
            },
            {
                'pattern': r'setattr\s*\([^)]*,\s*[^)]*\)',
                'issue_type': 'banned-api',
                'severity': 'high',
                'description': 'Dangerous setattr() function - can modify arbitrary attributes',
                'exact_solution': '''# VULNERABLE CODE:
setattr(obj, user_input, value)

# SECURE SOLUTION:
# Validate attribute name against whitelist:
allowed_attrs = ['name', 'value', 'status']
if user_input in allowed_attrs:
    setattr(obj, user_input, value)
else:
    raise ValueError("Attribute not allowed")
# OR use a predefined mapping of allowed attributes'''
            },
            {
                'pattern': r'os\.system\s*\(',
                'issue_type': 'banned-api',
                'severity': 'high',
                'description': 'Dangerous os.system() - can execute arbitrary commands',
                'exact_solution': '''# VULNERABLE CODE:
os.system(f"echo {user_input}")

# SECURE SOLUTION:
import subprocess
# Use subprocess with shell=False and proper argument handling:
subprocess.run(['echo', user_input], shell=False, check=True)
# OR use shlex.quote for shell commands:
import shlex
subprocess.run(f"echo {shlex.quote(user_input)}", shell=True)'''
            },
            {
                'pattern': r'subprocess\.call\s*\([^)]*shell\s*=\s*True',
                'issue_type': 'banned-api',
                'severity': 'high',
                'description': 'Dangerous subprocess.call with shell=True - can execute arbitrary commands',
                'exact_solution': '''# VULNERABLE CODE:
subprocess.call(f"echo {user_input}", shell=True)

# SECURE SOLUTION:
import subprocess
# Use shell=False and pass arguments as list:
subprocess.call(['echo', user_input], shell=False)
# OR use shlex.quote for shell commands:
import shlex
subprocess.call(f"echo {shlex.quote(user_input)}", shell=True)'''
            },
            {
                'pattern': r'hashlib\.md5\s*\(',
                'issue_type': 'banned-api',
                'severity': 'medium',
                'description': 'Weak cryptographic hash function MD5',
                'exact_solution': '''# VULNERABLE CODE:
import hashlib
hash_value = hashlib.md5(password.encode()).hexdigest()

# SECURE SOLUTION:
import hashlib
# Use SHA-256 or stronger:
hash_value = hashlib.sha256(password.encode()).hexdigest()
# For password hashing, use bcrypt or Argon2:
import bcrypt
hash_value = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())
# OR use Argon2:
from argon2 import PasswordHasher
ph = PasswordHasher()
hash_value = ph.hash(password)'''
            },
            {
                'pattern': r'hashlib\.sha1\s*\(',
                'issue_type': 'banned-api',
                'severity': 'medium',
                'description': 'Weak cryptographic hash function SHA-1',
                'exact_solution': '''# VULNERABLE CODE:
import hashlib
hash_value = hashlib.sha1(password.encode()).hexdigest()

# SECURE SOLUTION:
import hashlib
# Use SHA-256 or stronger:
hash_value = hashlib.sha256(password.encode()).hexdigest()
# For password hashing, use bcrypt or Argon2:
import bcrypt
hash_value = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())'''
            },
            {
                'pattern': r'random\.random\s*\(',
                'issue_type': 'banned-api',
                'severity': 'medium',
                'description': 'Insecure random number generation',
                'exact_solution': '''# VULNERABLE CODE:
import random
value = random.random()

# SECURE SOLUTION:
import secrets
# Use secrets module for cryptographically secure random numbers:
value = secrets.randbelow(100)  # Random integer below 100
# OR for random bytes:
random_bytes = secrets.token_bytes(16)
# OR for random hex:
random_hex = secrets.token_hex(16)'''
            },
            {
                'pattern': r'random\.randint\s*\(',
                'issue_type': 'banned-api',
                'severity': 'medium',
                'description': 'Insecure random integer generation',
                'exact_solution': '''# VULNERABLE CODE:
import random
value = random.randint(1, 100)

# SECURE SOLUTION:
import secrets
# Use secrets.randbelow for cryptographically secure random integers:
value = secrets.randbelow(100) + 1  # Random integer between 1 and 100
# OR use secrets.randbits for random bits:
random_bits = secrets.randbits(32)'''
            },
            {
                'pattern': r'input\s*\(',
                'issue_type': 'banned-api',
                'severity': 'medium',
                'description': 'Dangerous input() function - can read arbitrary input',
                'exact_solution': '''# VULNERABLE CODE:
user_input = input("Enter value: ")

# SECURE SOLUTION:
# Validate and sanitize input:
user_input = input("Enter value: ")
# Sanitize input:
user_input = user_input.strip()
# Validate input format:
if not user_input.isalnum():
    raise ValueError("Invalid input format")
# OR use specific input validation based on expected format'''
            },
            {
                'pattern': r'raw_input\s*\(',
                'issue_type': 'banned-api',
                'severity': 'medium',
                'description': 'Dangerous raw_input() function - deprecated and can read arbitrary input',
                'exact_solution': '''# VULNERABLE CODE:
user_input = raw_input("Enter value: ")

# SECURE SOLUTION:
# Use input() instead (Python 3) and validate input:
user_input = input("Enter value: ")
# Sanitize input:
user_input = user_input.strip()
# Validate input format:
if not user_input.isalnum():
    raise ValueError("Invalid input format")'''
            }
        ]
    },
    'javascript': {
        'sql-injection': [
            {
                'pattern': r'query\s*\(\s*["\'].*\+.*["\']',
                'issue_type': 'sql-injection',
                'severity': 'high',
                'description': 'SQL Injection via string concatenation in query()',
                'exact_solution': '''// VULNERABLE CODE:
db.query("SELECT * FROM users WHERE id = " + userId)

// SECURE SOLUTION:
// Use parameterized queries:
db.query("SELECT * FROM users WHERE id = ?", [userId])
// OR with named parameters:
db.query("SELECT * FROM users WHERE id = :id", { id: userId })
// OR use prepared statements:
const stmt = db.prepare("SELECT * FROM users WHERE id = ?");
stmt.run(userId);'''
            }
        ],
        'command-injection': [
            {
                'pattern': r'child_process\.exec\s*\(',
                'issue_type': 'command-injection',
                'severity': 'high',
                'description': 'Command Injection via child_process.exec()',
                'exact_solution': '''// VULNERABLE CODE:
const { exec } = require('child_process');
exec(`echo ${userInput}`);

// SECURE SOLUTION:
const { spawn } = require('child_process');
// Use spawn with array of arguments:
const child = spawn('echo', [userInput]);
// OR use execFile for safer execution:
const { execFile } = require('child_process');
execFile('echo', [userInput], (error, stdout, stderr) => {
    // Handle result
});'''
            }
        ],
        'code-injection': [
            {
                'pattern': r'eval\s*\(',
                'issue_type': 'code-injection',
                'severity': 'critical',
                'description': 'Code Injection via eval() function',
                'exact_solution': '''// VULNERABLE CODE:
const result = eval(userInput);

// SECURE SOLUTION:
// Avoid eval() entirely. Use alternatives:
// For JSON parsing:
const result = JSON.parse(userInput);
// For mathematical expressions, use a safe math parser
// For dynamic property access:
const obj = { prop: 'value' };
const result = obj[propertyName]; // Instead of eval
// For configuration, use proper config parsers'''
            }
        ],
        'xss': [
            {
                'pattern': r'innerHTML\s*=',
                'issue_type': 'xss',
                'severity': 'high',
                'description': 'Cross-Site Scripting via innerHTML assignment',
                'exact_solution': '''// VULNERABLE CODE:
element.innerHTML = userInput;

// SECURE SOLUTION:
// Use textContent for plain text:
element.textContent = userInput;
// OR escape HTML:
function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}
element.innerHTML = escapeHtml(userInput);
// OR use a proper HTML sanitizer library like DOMPurify'''
            }
        ],
        'banned-api': [
            {
                'pattern': r'eval\s*\(',
                'issue_type': 'banned-api',
                'severity': 'critical',
                'description': 'Dangerous eval() function - can execute arbitrary code',
                'exact_solution': '''// VULNERABLE CODE:
const result = eval(userInput);

// SECURE SOLUTION:
// Avoid eval() entirely. Use alternatives:
// For JSON parsing:
const result = JSON.parse(userInput);
// For mathematical expressions, use a safe math parser
// For dynamic property access:
const obj = { prop: 'value' };
const result = obj[propertyName]; // Instead of eval
// For configuration, use proper config parsers'''
            },
            {
                'pattern': r'Function\s*\(',
                'issue_type': 'banned-api',
                'severity': 'critical',
                'description': 'Dangerous Function() constructor - can execute arbitrary code',
                'exact_solution': '''// VULNERABLE CODE:
const func = new Function(userInput);

// SECURE SOLUTION:
// Avoid Function() constructor entirely. Use alternatives:
// For dynamic property access:
const obj = { prop: 'value' };
const result = obj[propertyName];
// For configuration, use proper config parsers
// For safe code execution, use restricted environments'''
            },
            {
                'pattern': r'child_process\.exec\s*\(',
                'issue_type': 'banned-api',
                'severity': 'high',
                'description': 'Dangerous child_process.exec() - can execute arbitrary commands',
                'exact_solution': '''// VULNERABLE CODE:
const { exec } = require('child_process');
exec(`echo ${userInput}`);

// SECURE SOLUTION:
const { spawn } = require('child_process');
// Use spawn with array of arguments:
const child = spawn('echo', [userInput]);
// OR use execFile for safer execution:
const { execFile } = require('child_process');
execFile('echo', [userInput], (error, stdout, stderr) => {
    // Handle result
});'''
            },
            {
                'pattern': r'innerHTML\s*=',
                'issue_type': 'banned-api',
                'severity': 'high',
                'description': 'Dangerous innerHTML assignment - can lead to XSS',
                'exact_solution': '''// VULNERABLE CODE:
element.innerHTML = userInput;

// SECURE SOLUTION:
// Use textContent for plain text:
element.textContent = userInput;
// OR escape HTML:
function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}
element.innerHTML = escapeHtml(userInput);
// OR use a proper HTML sanitizer library like DOMPurify'''
            },
            {
                'pattern': r'document\.write\s*\(',
                'issue_type': 'banned-api',
                'severity': 'high',
                'description': 'Dangerous document.write() - can lead to XSS',
                'exact_solution': '''// VULNERABLE CODE:
document.write(userInput);

// SECURE SOLUTION:
// Use DOM manipulation instead:
const element = document.createElement('div');
element.textContent = userInput;
document.body.appendChild(element);
// OR use innerHTML with sanitization:
element.innerHTML = escapeHtml(userInput);'''
            },
            {
                'pattern': r'crypto\.createHash\s*\(\s*["\']md5["\']',
                'issue_type': 'banned-api',
                'severity': 'medium',
                'description': 'Weak cryptographic hash function MD5',
                'exact_solution': '''// VULNERABLE CODE:
const crypto = require('crypto');
const hash = crypto.createHash('md5').update(data).digest('hex');

// SECURE SOLUTION:
const crypto = require('crypto');
// Use SHA-256 or stronger:
const hash = crypto.createHash('sha256').update(data).digest('hex');
// For password hashing, use bcrypt:
const bcrypt = require('bcrypt');
const hash = bcrypt.hashSync(password, 10);'''
            },
            {
                'pattern': r'crypto\.createHash\s*\(\s*["\']sha1["\']',
                'issue_type': 'banned-api',
                'severity': 'medium',
                'description': 'Weak cryptographic hash function SHA-1',
                'exact_solution': '''// VULNERABLE CODE:
const crypto = require('crypto');
const hash = crypto.createHash('sha1').update(data).digest('hex');

// SECURE SOLUTION:
const crypto = require('crypto');
// Use SHA-256 or stronger:
const hash = crypto.createHash('sha256').update(data).digest('hex');
// For password hashing, use bcrypt:
const bcrypt = require('bcrypt');
const hash = bcrypt.hashSync(password, 10);'''
            }
        ]
    },
    'java': {
        'sql-injection': [
            {
                'pattern': r'Statement\.executeQuery\s*\(\s*["\'].*\+.*["\']',
                'issue_type': 'sql-injection',
                'severity': 'high',
                'description': 'SQL Injection via string concatenation in Statement.executeQuery()',
                'exact_solution': '''// VULNERABLE CODE:
Statement stmt = conn.createStatement();
ResultSet rs = stmt.executeQuery("SELECT * FROM users WHERE id = " + userId);

// SECURE SOLUTION:
// Use PreparedStatement:
PreparedStatement pstmt = conn.prepareStatement("SELECT * FROM users WHERE id = ?");
pstmt.setInt(1, userId);
ResultSet rs = pstmt.executeQuery();
// OR use parameterized queries with named parameters:
PreparedStatement pstmt = conn.prepareStatement("SELECT * FROM users WHERE id = :id");
pstmt.setInt("id", userId);
ResultSet rs = pstmt.executeQuery();'''
            }
        ],
        'command-injection': [
            {
                'pattern': r'Runtime\.getRuntime\(\)\.exec\s*\(',
                'issue_type': 'command-injection',
                'severity': 'high',
                'description': 'Command Injection via Runtime.getRuntime().exec()',
                'exact_solution': '''// VULNERABLE CODE:
Runtime.getRuntime().exec("echo " + userInput);

// SECURE SOLUTION:
// Use ProcessBuilder with array of arguments:
ProcessBuilder pb = new ProcessBuilder("echo", userInput);
Process process = pb.start();
// OR validate and sanitize input:
if (userInput.matches("[a-zA-Z0-9\\s]+")) {
    ProcessBuilder pb = new ProcessBuilder("echo", userInput);
    Process process = pb.start();
} else {
    throw new IllegalArgumentException("Invalid input");
}'''
            }
        ],
        'code-injection': [
            {
                'pattern': r'Class\.forName\s*\(',
                'issue_type': 'code-injection',
                'severity': 'high',
                'description': 'Code Injection via Class.forName()',
                'exact_solution': '''// VULNERABLE CODE:
Class<?> clazz = Class.forName(userInput);

// SECURE SOLUTION:
// Validate class name against whitelist:
Set<String> allowedClasses = Set.of("java.lang.String", "java.util.List");
if (allowedClasses.contains(userInput)) {
    Class<?> clazz = Class.forName(userInput);
} else {
    throw new IllegalArgumentException("Class not allowed");
}
// OR use reflection with proper access controls and validation'''
            }
        ],
        'xss': [
            {
                'pattern': r'response\.getWriter\(\)\.print\s*\(',
                'issue_type': 'xss',
                'severity': 'high',
                'description': 'Cross-Site Scripting via response.getWriter().print()',
                'exact_solution': '''// VULNERABLE CODE:
response.getWriter().print(userInput);

// SECURE SOLUTION:
// Escape HTML output:
import org.apache.commons.text.StringEscapeUtils;
response.getWriter().print(StringEscapeUtils.escapeHtml4(userInput));
// OR use JSP with proper escaping:
<c:out value="${userInput}" />
// OR use OWASP Java Encoder:
import org.owasp.encoder.Encode;
response.getWriter().print(Encode.forHtml(userInput));'''
            }
        ],
        'banned-api': [
            {
                'pattern': r'Runtime\.getRuntime\(\)\.exec\s*\(',
                'issue_type': 'banned-api',
                'severity': 'high',
                'description': 'Dangerous Runtime.getRuntime().exec() - can execute arbitrary commands',
                'exact_solution': '''// VULNERABLE CODE:
Runtime.getRuntime().exec("echo " + userInput);

// SECURE SOLUTION:
// Use ProcessBuilder with array of arguments:
ProcessBuilder pb = new ProcessBuilder("echo", userInput);
Process process = pb.start();
// OR validate and sanitize input:
if (userInput.matches("[a-zA-Z0-9\\s]+")) {
    ProcessBuilder pb = new ProcessBuilder("echo", userInput);
    Process process = pb.start();
} else {
    throw new IllegalArgumentException("Invalid input");
}'''
            },
            {
                'pattern': r'ProcessBuilder\s*\(',
                'issue_type': 'banned-api',
                'severity': 'high',
                'description': 'Dangerous ProcessBuilder - can execute arbitrary commands',
                'exact_solution': '''// VULNERABLE CODE:
ProcessBuilder pb = new ProcessBuilder(userInput);

// SECURE SOLUTION:
// Validate command against whitelist:
String[] allowedCommands = {"ls", "pwd", "whoami"};
if (Arrays.asList(allowedCommands).contains(userInput)) {
    ProcessBuilder pb = new ProcessBuilder(userInput);
    Process process = pb.start();
} else {
    throw new IllegalArgumentException("Command not allowed");
}'''
            },
            {
                'pattern': r'Class\.forName\s*\(',
                'issue_type': 'banned-api',
                'severity': 'high',
                'description': 'Dangerous Class.forName() - can load arbitrary classes',
                'exact_solution': '''// VULNERABLE CODE:
Class<?> clazz = Class.forName(userInput);

// SECURE SOLUTION:
// Validate class name against whitelist:
Set<String> allowedClasses = Set.of("java.lang.String", "java.util.List");
if (allowedClasses.contains(userInput)) {
    Class<?> clazz = Class.forName(userInput);
} else {
    throw new IllegalArgumentException("Class not allowed");
}
// OR use reflection with proper access controls and validation'''
            },
            {
                'pattern': r'ObjectInputStream\.readObject\s*\(',
                'issue_type': 'banned-api',
                'severity': 'high',
                'description': 'Dangerous ObjectInputStream.readObject() - can deserialize arbitrary objects',
                'exact_solution': '''// VULNERABLE CODE:
ObjectInputStream ois = new ObjectInputStream(inputStream);
Object obj = ois.readObject();

// SECURE SOLUTION:
// Avoid ObjectInputStream entirely for untrusted data. Use alternatives:
// For JSON data:
import com.fasterxml.jackson.databind.ObjectMapper;
ObjectMapper mapper = new ObjectMapper();
MyClass obj = mapper.readValue(jsonString, MyClass.class);
// OR use safe serialization formats like Protocol Buffers
// OR implement custom deserialization with validation'''
            },
            {
                'pattern': r'MessageDigest\.getInstance\s*\(\s*["\']MD5["\']',
                'issue_type': 'banned-api',
                'severity': 'medium',
                'description': 'Weak cryptographic hash function MD5',
                'exact_solution': '''// VULNERABLE CODE:
MessageDigest digest = MessageDigest.getInstance("MD5");
byte[] hash = digest.digest(data.getBytes());

// SECURE SOLUTION:
// Use SHA-256 instead of MD5:
MessageDigest digest = MessageDigest.getInstance("SHA-256");
byte[] hash = digest.digest(data.getBytes());
// For password hashing, use BCrypt:
String hashedPassword = BCrypt.hashpw(password, BCrypt.gensalt());'''
            },
            {
                'pattern': r'MessageDigest\.getInstance\s*\(\s*["\']SHA1["\']',
                'issue_type': 'banned-api',
                'severity': 'medium',
                'description': 'Weak cryptographic hash function SHA-1',
                'exact_solution': '''// VULNERABLE CODE:
MessageDigest digest = MessageDigest.getInstance("SHA1");
byte[] hash = digest.digest(data.getBytes());

// SECURE SOLUTION:
// Use SHA-256 instead of SHA-1:
MessageDigest digest = MessageDigest.getInstance("SHA-256");
byte[] hash = digest.digest(data.getBytes());
// For password hashing, use BCrypt:
String hashedPassword = BCrypt.hashpw(password, BCrypt.gensalt());'''
            },
            {
                'pattern': r'Cipher\.getInstance\s*\(\s*["\']DES["\']',
                'issue_type': 'banned-api',
                'severity': 'high',
                'description': 'Weak cryptographic cipher DES',
                'exact_solution': '''// VULNERABLE CODE:
Cipher cipher = Cipher.getInstance("DES");

// SECURE SOLUTION:
// Use AES-256 instead of DES:
Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
SecretKeySpec keySpec = new SecretKeySpec(key, "AES");
cipher.init(Cipher.ENCRYPT_MODE, keySpec);
// OR use ChaCha20-Poly1305 for authenticated encryption'''
            },
            {
                'pattern': r'Cipher\.getInstance\s*\(\s*["\']RC4["\']',
                'issue_type': 'banned-api',
                'severity': 'high',
                'description': 'Weak cryptographic cipher RC4',
                'exact_solution': '''// VULNERABLE CODE:
Cipher cipher = Cipher.getInstance("RC4");

// SECURE SOLUTION:
// Use AES-256 instead of RC4:
Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
SecretKeySpec keySpec = new SecretKeySpec(key, "AES");
cipher.init(Cipher.ENCRYPT_MODE, keySpec);
// OR use ChaCha20-Poly1305 for authenticated encryption'''
            }
        ]
    }
}

# Enhanced detection functions
def get_enhanced_patterns(language: str, vulnerability_type: str = None) -> List[Dict]:
    """Get enhanced security patterns with exact solutions"""
    if language not in ENHANCED_SECURITY_PATTERNS:
        return []
    
    if vulnerability_type:
        return ENHANCED_SECURITY_PATTERNS[language].get(vulnerability_type, [])
    else:
        # Return all patterns for the language
        all_patterns = []
        for patterns in ENHANCED_SECURITY_PATTERNS[language].values():
            all_patterns.extend(patterns)
        return all_patterns

def detect_exact_vulnerability(file_path: str, content: str, lines: List[str], language: str) -> List[Dict]:
    """Detect vulnerabilities with exact line information and solutions"""
    findings = []
    patterns = get_enhanced_patterns(language)
    
    for line_num, line in enumerate(lines, 1):
        for pattern_info in patterns:
            pattern = pattern_info['pattern']
            if re.search(pattern, line, re.IGNORECASE):
                # Get exact match details
                match = re.search(pattern, line, re.IGNORECASE)
                exact_match = match.group(0) if match else line.strip()
                
                # Get context lines
                context_lines = get_context_lines(lines, line_num, context_size=3)
                
                finding = {
                    'file': file_path,
                    'line_number': line_num,
                    'exact_line': line.strip(),
                    'exact_match': exact_match,
                    'issue_type': pattern_info['issue_type'],
                    'severity': pattern_info['severity'],
                    'description': pattern_info['description'],
                    'exact_solution': pattern_info['exact_solution'],
                    'context_lines': context_lines,
                    'vulnerability_category': get_vulnerability_category(pattern_info['issue_type']),
                    'risk_level': get_risk_level(pattern_info['severity']),
                    'remediation_priority': get_remediation_priority(pattern_info['severity'])
                }
                findings.append(finding)
    
    return findings

def get_context_lines(lines: List[str], line_num: int, context_size: int = 3) -> List[str]:
    """Get context lines around the vulnerable line"""
    start = max(0, line_num - context_size - 1)
    end = min(len(lines), line_num + context_size)
    return lines[start:end]

def get_vulnerability_category(issue_type: str) -> str:
    """Get vulnerability category"""
    categories = {
        'sql-injection': 'Injection',
        'command-injection': 'Injection',
        'code-injection': 'Injection',
        'xss': 'Cross-Site Scripting',
        'path-traversal': 'Path Traversal',
        'weak-crypto': 'Cryptographic Issues',
        'hardcoded-secret': 'Information Disclosure',
        'banned-api': 'API Misuse'
    }
    return categories.get(issue_type, 'Security Issue')

def get_risk_level(severity: str) -> str:
    """Get risk level description"""
    risk_levels = {
        'critical': 'Critical Risk - Immediate Action Required',
        'high': 'High Risk - Address Soon',
        'medium': 'Medium Risk - Plan Remediation',
        'low': 'Low Risk - Monitor'
    }
    return risk_levels.get(severity, 'Unknown Risk')

def get_remediation_priority(severity: str) -> str:
    """Get remediation priority"""
    priorities = {
        'critical': 'P0 - Fix Immediately',
        'high': 'P1 - Fix This Week',
        'medium': 'P2 - Fix This Month',
        'low': 'P3 - Fix When Possible'
    }
    return priorities.get(severity, 'Unknown Priority')

# Export enhanced functions
__all__ = [
    'ENHANCED_SECURITY_PATTERNS',
    'get_enhanced_patterns',
    'detect_exact_vulnerability',
    'get_context_lines',
    'get_vulnerability_category',
    'get_risk_level',
    'get_remediation_priority'
]

