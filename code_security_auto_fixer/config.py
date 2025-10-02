# Handles configuration, security policies, and OpenAI API key
import os
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

# OpenAI API Configuration
OPENAI_API_KEY = os.getenv('OPENAI_API_KEY')
OPENAI_MODEL = os.getenv('OPENAI_MODEL', 'gpt-3.5-turbo')
OPENAI_MAX_TOKENS = int(os.getenv('OPENAI_MAX_TOKENS', '1000'))

# Security Policy Configuration
SECURITY_POLICIES = {
    'severity_thresholds': {
        'critical': 100,
        'high': 80,
        'medium': 60,
        'low': 40,
        'info': 20
    },
    'enabled_checks': {
        'injection': True,
        'xss': True,
        'path_traversal': True,
        'cryptography': True,
        'hardcoded_secrets': True,
        'banned_apis': True,
        'general_issues': True
    },
    'language_specific_policies': {
        'python': {
            'banned_imports': ['pickle', 'marshal', 'yaml', 'eval', 'exec'],
            'required_imports': ['os', 'sys', 'subprocess'],
            'severity_overrides': {
                'eval': 'critical',
                'exec': 'critical',
                'pickle.loads': 'high'
            }
        },
        'java': {
            'banned_imports': ['java.io.ObjectInputStream', 'java.beans.XMLDecoder'],
            'required_imports': ['java.sql', 'java.security'],
            'severity_overrides': {
                'ObjectInputStream.readObject': 'high',
                'XMLDecoder.readObject': 'high'
            }
        },
        'javascript': {
            'banned_imports': ['eval', 'Function', 'child_process'],
            'required_imports': ['fs', 'path', 'crypto'],
            'severity_overrides': {
                'eval': 'critical',
                'Function': 'critical',
                'child_process.exec': 'high'
            }
        }
    }
}

# CWE (Common Weakness Enumeration) Configuration
CWE_CONFIG = {
    'enabled_cwes': [
        'CWE-89',   # SQL Injection
        'CWE-78',   # Command Injection
        'CWE-79',   # XSS
        'CWE-22',   # Path Traversal
        'CWE-94',   # Code Injection
        'CWE-327',  # Weak Crypto
        'CWE-330',  # Insecure Randomness
        'CWE-295',  # TLS Issues
        'CWE-798',  # Hardcoded Secrets
        'CWE-120',  # Buffer Overflow
        'CWE-401',  # Memory Leak
        'CWE-119',  # Unsafe Code
        'CWE-477',  # Banned API
        'CWE-502',  # Insecure Deserialization
        'CWE-918',  # SSRF
        'CWE-611',  # XXE
        'CWE-362',  # Race Condition
        'CWE-269',  # Privilege Escalation
        'CWE-90',   # LDAP Injection
        'CWE-943'   # NoSQL Injection
    ],
    'cwe_priorities': {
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
}

# OWASP Top 10 2021 Configuration
OWASP_CONFIG = {
    'enabled_categories': [
        'A01:2021 - Broken Access Control',
        'A02:2021 - Cryptographic Failures',
        'A03:2021 - Injection',
        'A04:2021 - Insecure Design',
        'A05:2021 - Security Misconfiguration',
        'A06:2021 - Vulnerable and Outdated Components',
        'A07:2021 - Identification and Authentication Failures',
        'A08:2021 - Software and Data Integrity Failures',
        'A09:2021 - Security Logging and Monitoring Failures',
        'A10:2021 - Server-Side Request Forgery'
    ],
    'category_weights': {
        'A01:2021 - Broken Access Control': 90,
        'A02:2021 - Cryptographic Failures': 85,
        'A03:2021 - Injection': 95,
        'A04:2021 - Insecure Design': 80,
        'A05:2021 - Security Misconfiguration': 75,
        'A06:2021 - Vulnerable and Outdated Components': 70,
        'A07:2021 - Identification and Authentication Failures': 85,
        'A08:2021 - Software and Data Integrity Failures': 80,
        'A09:2021 - Security Logging and Monitoring Failures': 60,
        'A10:2021 - Server-Side Request Forgery': 80
    }
}

# Reporting Configuration
REPORT_CONFIG = {
    'include_cwe_mappings': True,
    'include_owasp_classifications': True,
    'include_severity_scores': True,
    'include_priority_rankings': True,
    'include_remediation_suggestions': True,
    'include_code_context': True,
    'max_findings_per_report': 1000,
    'group_by_file': True,
    'group_by_severity': True,
    'group_by_cwe': True,
    'group_by_owasp': True
}

# File Processing Configuration
FILE_CONFIG = {
    'max_file_size_mb': 10,
    'supported_extensions': [
        '.py', '.java', '.js', '.ts', '.php', '.rb', '.go', '.rs', 
        '.c', '.cpp', '.h', '.hpp', '.cs', '.swift', '.kt', '.scala',
        '.clj', '.hs', '.ml', '.fs', '.vb', '.pl', '.sh', '.sql',
        '.html', '.css', '.scss', '.sass', '.less', '.vue', '.jsx', 
        '.tsx', '.mjs'
    ],
    'excluded_directories': [
        'node_modules', 'venv', '__pycache__', 'target', 'build', 
        'dist', '.git', '.svn', '.hg', '.bzr', 'vendor', 'lib',
        'libs', 'dependencies', 'external', 'third_party'
    ],
    'excluded_files': [
        'package-lock.json', 'yarn.lock', 'composer.lock',
        'requirements.txt', 'Pipfile.lock', 'Gemfile.lock',
        'go.sum', 'Cargo.lock', 'yarn.lock'
    ]
}

# Scan Configuration
SCAN_CONFIG = {
    'parallel_processing': True,
    'max_workers': 4,
    'timeout_seconds': 300,
    'memory_limit_mb': 1024,
    'enable_ast_analysis': True,
    'enable_regex_analysis': True,
    'enable_semantic_analysis': False,  # Requires additional setup
    'enable_dependency_analysis': False,  # Requires additional setup
    'enable_secret_detection': True,
    'enable_hardcoded_credentials': True,
    'enable_api_misuse_detection': True
}

def get_config():
    """Get the complete configuration dictionary"""
    return {
        'openai': {
            'api_key': OPENAI_API_KEY,
            'model': OPENAI_MODEL,
            'max_tokens': OPENAI_MAX_TOKENS
        },
        'security_policies': SECURITY_POLICIES,
        'cwe_config': CWE_CONFIG,
        'owasp_config': OWASP_CONFIG,
        'report_config': REPORT_CONFIG,
        'file_config': FILE_CONFIG,
        'scan_config': SCAN_CONFIG
    }

def is_check_enabled(check_type):
    """Check if a specific security check is enabled"""
    return SECURITY_POLICIES['enabled_checks'].get(check_type, True)

def get_severity_threshold(severity):
    """Get the threshold value for a severity level"""
    return SECURITY_POLICIES['severity_thresholds'].get(severity, 60)

def get_language_policy(language):
    """Get language-specific security policy"""
    return SECURITY_POLICIES['language_specific_policies'].get(language, {})

def is_cwe_enabled(cwe):
    """Check if a CWE is enabled for scanning"""
    return cwe in CWE_CONFIG['enabled_cwes']

def get_cwe_priority(cwe):
    """Get the priority score for a CWE"""
    return CWE_CONFIG['cwe_priorities'].get(cwe, 50)

def is_owasp_category_enabled(category):
    """Check if an OWASP category is enabled"""
    return category in OWASP_CONFIG['enabled_categories']

def get_owasp_weight(category):
    """Get the weight for an OWASP category"""
    return OWASP_CONFIG['category_weights'].get(category, 50)
