# 🔒 Agentic Code Security Auto-Fixer

A comprehensive security analysis and automated remediation tool that detects insecure coding patterns, generates detailed reports, and optionally applies fixes with intelligent rollback capabilities. Built with LangGraph agentic workflow support for advanced orchestration.

## 🌟 Features

### Core Capabilities
- **🔍 Intelligent Security Scanning**: Detects vulnerabilities across multiple programming languages
- **⚡ Pattern-Based Detection**: Advanced AST analysis and regex pattern matching
- **🤖 Automated Remediation**: Optional auto-fix with intelligent testing and rollback
- **📊 Comprehensive Reporting**: Detailed markdown and Excel reports with priority scoring
- **🌐 Web Interface**: User-friendly Flask-based GUI with real-time progress tracking
- **🔧 CLI Tools**: Command-line interface for automation and CI/CD integration
- **🔄 LangGraph Orchestration**: Agentic workflow with intelligent decision making
- **📋 Multi-Format Export**: Reports in Markdown, HTML, and Excel formats

### Supported Languages
- **Python** - SQL injection, command injection, code injection, banned APIs
- **JavaScript/TypeScript** - XSS, eval vulnerabilities, insecure random generation
- **Java** - SQL injection, command injection, unsafe deserialization
- **PHP, Ruby, Go, Rust, C/C++** - Language-specific security patterns

### Security Pattern Detection
- **SQL/NoSQL Injection** - Parameterized query violations
- **Command Injection** - Unsafe command execution patterns
- **Code Injection** - `eval()`, `exec()`, dynamic compilation
- **Cross-Site Scripting (XSS)** - Unsafe HTML/DOM manipulation
- **Path Traversal** - Directory traversal vulnerabilities
- **Weak Cryptography** - MD5, SHA1, weak cipher implementations
- **Banned API Usage** - Dangerous functions like `pickle`, `marshal`, `os.system`
- **Hardcoded Secrets** - Password and API key exposure

## 🚀 Quick Start

### Installation

1. **Clone the repository**
```bash
git clone <repository-url>
cd Agentic-Code-Security-Auto-Fixer
```

2. **Install dependencies**
```bash
pip install -r requirements.txt
```

3. **Set up environment variables**
```bash
# Create .env file (optional for enhanced AI explanations)
echo "OPENAI_API_KEY=your_openai_api_key_here" > .env
```

### Usage Options

#### 🌐 Web Interface (Recommended)
```bash
python run_web.py
```
Access at: `http://localhost:5000`

#### 🔧 Command Line Interface
```bash
# Scan a repository
python -m code_security_auto_fixer.cli /path/to/repo

# Scan with auto-fix
python -m code_security_auto_fixer.cli /path/to/repo --fix

# Use LangGraph orchestration
python -m code_security_auto_fixer.cli /path/to/repo --graph

# Custom report output
python -m code_security_auto_fixer.cli /path/to/repo --report my_report.md
```

#### 🤖 LangGraph Orchestration
```python
from code_security_auto_fixer.langgraph_graph import build_graph

# Build and run the agent graph
graph = build_graph()
state = {
    'repo': '/path/to/repo',
    'fix': True,
    'report_path': 'security_report.md'
}
final_state = graph.invoke(state)
```

## 📊 Architecture Overview

### Core Components

```
┌─────────────────┐    ┌──────────────────┐    ┌─────────────────┐
│   Repository    │───▶│  Language        │───▶│   Pattern       │
│   Scanner       │    │  Detector        │    │   Detector      │
└─────────────────┘    └──────────────────┘    └─────────────────┘
                                │                        │
                                ▼                        ▼
┌─────────────────┐    ┌──────────────────┐    ┌─────────────────┐
│   Reporter      │◀───│   Security       │◀───│   Prioritizer   │
│   Generator     │    │   Analyzer       │    │                 │
└─────────────────┘    └──────────────────┘    └─────────────────┘
        ▲                        ▲                        ▲
        │                        │                        │
┌─────────────────┐    ┌──────────────────┐    ┌─────────────────┐
│   Report        │    │   Auto-Fixer     │    │   Test Runner   │
│   (MD/Excel)    │    │   (AST Patcher)  │    │   (Rollback)    │
└─────────────────┘    └──────────────────┘    └─────────────────┘
```

### Workflow Phases

#### 1. **Repository Scanning**
- Supports local directories and GitHub URLs
- Handles ZIP file uploads in web interface
- Recursive scanning of source code files

#### 2. **Language Detection**
- Tree-sitter based language identification
- Per-file language mapping
- Support for 10+ programming languages

#### 3. **Pattern Detection**
- AST analysis for structural vulnerabilities
- Regex pattern matching for syntax-based issues
- Enhanced security policies with exact solutions

#### 4. **Prioritization & Analysis**
- CWE/OWASP classification
- Severity-based prioritization (Critical → High → Medium → Low)
- Risk scoring and remediation priority assignment

#### 5. **Automated Remediation** (Optional)
- AST-based code patching
- Safe modification tracking
- Test validation before committing changes
- Automatic rollback on test failures

#### 6. **Comprehensive Reporting**
- Detailed vulnerability descriptions
- Line-by-line side-by-side comparisons
- Secure code examples and explanations
- Progress tracking and status updates

## 🎯 Advanced Features

### Enhanced Security Policies
```python
from code_security_auto_fixer.enhanced_security_policies import detect_exact_vulnerability

# Get exact vulnerability details with solutions
findings = detect_exact_vulnerability(
    file_path="example.py",
    content=file_content,
    lines=file_lines,
    language="python"
)
```

### LangGraph Agent Orchestration
```python
# Intelligent workflow with conditional logic
graph = StateGraph(SecState)

# Nodes for each phase
graph.add_node('scan_repo', node_scan_repo)
graph.add_node('detect_langs', node_detect_langs)
graph.add_node('scan_patterns', node_scan_patterns)
graph.add_node('prioritize', node_prioritize)
graph.add_node('apply_patches', node_apply_patches)
graph.add_node('run_tests', node_run_tests)
graph.add_node('write_report', node_write_report)

# Conditional edge for retry logic
graph.add_conditional_edges('run_tests', should_repair_or_report, {
    'repair': 'apply_patches',  # Retry if tests fail
    'report': 'write_report'    # Proceed if tests pass
})
```

### Web Interface Features
- **Real-time Progress Tracking**: Live updates during scanning
- **File Upload Support**: Single files and ZIP archives
- **Interactive Results**: Detailed vulnerability browsing
- **Export Options**: Download reports in multiple formats
- **Repository Integration**: Direct GitHub URL scanning

## 📋 Report Formats

### Markdown Reports
- Executive summary with metrics
- Detailed vulnerability listings
- Side-by-side code comparisons
- Remediation suggestions and examples
- File-by-file status overview

### Excel Reports
- Summary worksheet with project metrics
- Issues worksheet with detailed vulnerability data
- Files worksheet with per-file status
- Languages worksheet with detected technologies

### Key Report Sections
1. **Project Overview**: Repository information, scan metadata
2. **Security Score**: Overall risk assessment
3. **Vulnerability Details**: Categorized findings with priority
4. **Remediation Guidance**: Specific fix recommendations
5. **Compliance Mapping**: CWE/OWASP classifications
6. **File Analysis**: Clean vs. vulnerable file classification

## 🔧 Configuration

### CLI Options
```bash
usage: cli.py [-h] [--fix] [--report REPORT] [--graph] repo

Code Security Auto-Fixer CLI

positional arguments:
  repo               Path to local repo or GitHub URL

options:
  -h, --help         Show help message
  --fix              Auto-fix detected issues
  --report REPORT    Output report file (default: remediation_report.md)
  --graph           Use LangGraph orchestration
```

### Environment Variables
```bash
# Optional: OpenAI API key for enhanced explanations
OPENAI_API_KEY=your_api_key_here

# Optional: Custom patterns and policies
SECURITY_PATTERNS_FILE=path/to/custom_patterns.json
```

## 🧪 Integration Examples

### GitHub Actions Workflow
```yaml
name: Security Scan
on: [push, pull_request]
jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout code
        uses: actions/checkout@v3
      
      - name: Security Scan
        run: |
          python -m code_security_auto_fixer.cli . --report security_report.md
      
      - name: Upload Results
        uses: actions/upload-artifact@v3
        with:
          name: security-report
          path: security_report.md
```

### CI/CD Integration
```bash
# In your CI pipeline
python -m code_security_auto_fixer.cli . --fix --report ci_security_report.md
if [ $? -eq 0 ]; then
    echo "Security scan passed"
else
    echo "Security issues detected - check report"
fi
```

## 🛡️ Security Considerations

### What This Tool Provides
- ✅ Identifies common vulnerability patterns
- ✅ Provides remediation guidance
- ✅ Offers automated fix capabilities
- ✅ Generates compliance reports

### What This Tool Doesn't Replace
- ❌ Manual security code reviews
- ❌ Dynamic application security testing (DAST)
- ❌ Runtime security monitoring
- ❌ Infrastructure security assessment

## 📚 Dependencies

### Core Requirements
```
tree_sitter>=0.20.0      # Language parsing
semgrep>=1.0.0           # Pattern matching
openai>=1.0.0            # AI explanations
pytest>=7.0.0            # Testing framework
flask>=2.0.0             # Web interface
langgraph>=0.6.8         # Agentic workflow
```

### Language Support Dependencies
```bash
# For enhanced language detection
pip install tree-sitter-python tree-sitter-javascript tree-sitter-java
pip install tree-sitter-rust tree-sitter-go tree-sitter-cpp
```

## 🤝 Contributing

### Development Setup
```bash
# Clone and setup development environment
git clone <repository-url>
cd Agentic-Code-Security-Auto-Fixer

# Install development dependencies
pip install -r requirements.txt
pip install -e .

# Run tests
python -m pytest tests/
```

### Adding New Patterns
```python
# Add to enhanced_security_policies.py
ENHANCED_SECURITY_PATTERNS['python']['new-vulnerability'] = [
    {
        'pattern': r'your_regex_pattern',
        'issue_type': 'new-vulnerability',
        'severity': 'medium',
        'description': 'Description of the vulnerability',
        'exact_solution': '''# Simple fix example'''
    }
]
```

## 📄 License

This project is licensed under the MIT License - see the LICENSE file for details.

## 🆘 Support

### Common Issues

**Q: The web interface isn't loading**
A: Ensure Flask dependencies are installed and port 5000 is available

**Q: Language detection is inaccurate**
A: Install tree-sitter language parsers for better detection

**Q: Auto-fix is reverting changes**
A: Check that tests pass - patches are automatically reverted if tests fail

### Getting Help
- 📖 Check the documentation in `/docs`
- 🐛 Report issues on GitHub
- 💬 Join our community discussions

---

**Made with ❤️ by the Security Development Team**