# Generates remediation reports with line-specific details
import os
from datetime import datetime

def _extract_secure_code(suggestion, line_num):
	"""Extract the secure code from the suggestion for side-by-side comparison"""
	lines = suggestion.split('\n')
	secure_lines = []
	in_secure_section = False
	
	for line in lines:
		# Look for SECURE CODE section
		if '# SECURE CODE:' in line or '// SECURE CODE:' in line:
			in_secure_section = True
			continue
		elif '# VULNERABLE CODE:' in line or '// VULNERABLE CODE:' in line:
			in_secure_section = False
			continue
		elif line.strip().startswith('#') or line.strip().startswith('//'):
			# Skip comment lines
			continue
		elif in_secure_section and line.strip():
			# This is secure code
			secure_lines.append(line)
	
	# If no SECURE CODE section found, try to extract code after comments
	if not secure_lines:
		for line in lines:
			if line.strip() and not line.strip().startswith('#') and not line.strip().startswith('//'):
				# This might be code
				if '=' in line or '(' in line or 'import' in line or 'from' in line:
					secure_lines.append(line)
	
	# Format the secure code
	if secure_lines:
		# Take the first few lines of secure code
		max_lines = 5
		selected_lines = secure_lines[:max_lines]
		return '\n'.join(selected_lines)
	else:
		# Fallback: show a generic secure example
		return f"# Line {line_num}: Replace with secure implementation\n# Use proper security practices"

def _extract_original_code(vulnerable_code, line_num):
	"""Extract and format the original vulnerable code"""
	if vulnerable_code:
		return f"{line_num:4d}| {vulnerable_code}"
	else:
		return f"{line_num:4d}| [Code not available]"

def _get_severity_emoji(severity):
	"""Get emoji for severity level"""
	severity_emojis = {
		'critical': '🔴',
		'high': '🟠',
		'medium': '🟡',
		'low': '🟢',
		'info': '🔵'
	}
	return severity_emojis.get(severity, '🟡')

def _get_cwe_description(cwe):
	"""Get description for CWE identifier"""
	cwe_descriptions = {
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
	return cwe_descriptions.get(cwe, 'Security vulnerability detected')

def _get_owasp_category_description(owasp):
	"""Get description for OWASP category"""
	owasp_descriptions = {
		'A01:2021 - Broken Access Control': 'Access control enforces policy such that users cannot act outside of their intended permissions.',
		'A02:2021 - Cryptographic Failures': 'Failures related to cryptography which often lead to sensitive data exposure or system compromise.',
		'A03:2021 - Injection': 'Injection flaws occur when untrusted data is sent to an interpreter as part of a command or query.',
		'A04:2021 - Insecure Design': 'Insecure design is a broad category representing different weaknesses expressed as "missing or ineffective control design."',
		'A05:2021 - Security Misconfiguration': 'Security misconfiguration is the most commonly seen issue and is often the result of insecure default configurations.',
		'A06:2021 - Vulnerable and Outdated Components': 'Components with known vulnerabilities are a common issue and can lead to serious security breaches.',
		'A07:2021 - Identification and Authentication Failures': 'Confirmation of the user identity, authentication, and session management is critical to protect against authentication-related attacks.',
		'A08:2021 - Software and Data Integrity Failures': 'Software and data integrity failures relate to code and infrastructure that does not protect against integrity violations.',
		'A09:2021 - Security Logging and Monitoring Failures': 'Logging and monitoring is critical for detecting, escalating, and responding to active breaches.',
		'A10:2021 - Server-Side Request Forgery': 'SSRF flaws occur whenever a web application is fetching a remote resource without validating the user-supplied URL.',
	}
	return owasp_descriptions.get(owasp, 'Security vulnerability category')

def generate(report_path, explanations, prioritized, file_status):
	print(f"[reporter] Generating enhanced report at {report_path}")
	with open(report_path, 'w', encoding='utf-8') as f:
		# Header
		f.write('# Security Vulnerability Report\n\n')
		f.write(f'**Generated:** {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}\n\n')
		
		# Executive Summary
		f.write('## Executive Summary\n\n')
		
		# Count issues by severity
		severity_counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0}
		cwe_counts = {}
		owasp_counts = {}
		category_counts = {}
		
		for e in explanations:
			severity = e.get('severity', 'medium')
			severity_counts[severity] = severity_counts.get(severity, 0) + 1
			
			# Count CWE occurrences
			cwe = e.get('cwe', 'CWE-000')
			cwe_counts[cwe] = cwe_counts.get(cwe, 0) + 1
			
			# Count OWASP occurrences
			owasp = e.get('owasp', 'Unknown')
			owasp_counts[owasp] = owasp_counts.get(owasp, 0) + 1
			
			# Count category occurrences
			category = e.get('category', 'General')
			category_counts[category] = category_counts.get(category, 0) + 1
		
		# Severity breakdown
		f.write('### Severity Breakdown\n\n')
		f.write('| Severity | Count | Percentage |\n')
		f.write('|----------|-------|------------|\n')
		total_issues = len(explanations)
		for severity in ['critical', 'high', 'medium', 'low', 'info']:
			count = severity_counts.get(severity, 0)
			percentage = round((count / total_issues) * 100, 1) if total_issues > 0 else 0
			emoji = _get_severity_emoji(severity)
			f.write(f'| {emoji} {severity.title()} | {count} | {percentage}% |\n')
		f.write('\n')
		
		# Top CWE vulnerabilities
		f.write('### Top CWE Vulnerabilities\n\n')
		f.write('| CWE | Count | Description |\n')
		f.write('|-----|-------|-------------|\n')
		sorted_cwes = sorted(cwe_counts.items(), key=lambda x: x[1], reverse=True)[:10]
		for cwe, count in sorted_cwes:
			description = _get_cwe_description(cwe)
			f.write(f'| {cwe} | {count} | {description} |\n')
		f.write('\n')
		
		# OWASP Top 10 2021 breakdown
		f.write('### OWASP Top 10 2021 Breakdown\n\n')
		f.write('| OWASP Category | Count | Description |\n')
		f.write('|----------------|-------|-------------|\n')
		sorted_owasp = sorted(owasp_counts.items(), key=lambda x: x[1], reverse=True)
		for owasp, count in sorted_owasp:
			description = _get_owasp_category_description(owasp)
			f.write(f'| {owasp} | {count} | {description} |\n')
		f.write('\n')
		
		# Security category breakdown
		f.write('### Security Category Breakdown\n\n')
		f.write('| Category | Count | Percentage |\n')
		f.write('|----------|-------|------------|\n')
		sorted_categories = sorted(category_counts.items(), key=lambda x: x[1], reverse=True)
		for category, count in sorted_categories:
			percentage = round((count / total_issues) * 100, 1) if total_issues > 0 else 0
			f.write(f'| {category} | {count} | {percentage}% |\n')
		f.write('\n')
		
		# File status summary
		f.write('## File Status Summary\n\n')
		clean_files = sum(1 for fs in file_status if fs['status'] == 'clean')
		issue_files = sum(1 for fs in file_status if fs['status'] == 'issue')
		total_files = len(file_status)
		
		f.write(f'- **Total Files Scanned**: {total_files}\n')
		f.write(f'- **Files with Issues**: {issue_files}\n')
		f.write(f'- **Clean Files**: {clean_files}\n')
		f.write(f'- **Issue Rate**: {round((issue_files / total_files) * 100, 1) if total_files > 0 else 0}%\n\n')
		
		# Language breakdown
		language_counts = {}
		for fs in file_status:
			lang = fs['language']
			language_counts[lang] = language_counts.get(lang, 0) + 1
		
		f.write('### Language Breakdown\n\n')
		f.write('| Language | Files | Percentage |\n')
		f.write('|----------|-------|------------|\n')
		sorted_languages = sorted(language_counts.items(), key=lambda x: x[1], reverse=True)
		for lang, count in sorted_languages:
			percentage = round((count / total_files) * 100, 1) if total_files > 0 else 0
			f.write(f'| {lang.title()} | {count} | {percentage}% |\n')
		f.write('\n')
		
		# Detailed findings
		f.write('## Detailed Findings\n\n')
		
		# Group issues by file
		issues_by_file = {}
		for e in explanations:
			file_path = e['file']
			if file_path not in issues_by_file:
				issues_by_file[file_path] = []
			issues_by_file[file_path].append(e)
		
		# Sort files by number of issues (most issues first)
		sorted_files = sorted(issues_by_file.items(), key=lambda x: len(x[1]), reverse=True)
		
		for file_path, file_issues in sorted_files:
			# Get language for this file
			file_lang = 'unknown'
			for fs in file_status:
				if fs['file'] == file_path:
					file_lang = fs['language']
					break
			
			f.write(f'### {file_path} [{file_lang}]\n\n')
			
			# Sort issues by priority score (highest first)
			file_issues.sort(key=lambda x: x.get('priority_score', 0), reverse=True)
			
			for issue in file_issues:
				line_num = issue.get('line', 0)
				severity = issue.get('severity', 'medium')
				vulnerable_code = issue.get('code', '')
				context = issue.get('context', [])
				cwe = issue.get('cwe', 'CWE-000')
				owasp = issue.get('owasp', 'Unknown')
				category = issue.get('category', 'General')
				description = issue.get('description', 'Security vulnerability detected')
				priority_score = issue.get('priority_score', 0)
				
				# Severity badge
				severity_emoji = _get_severity_emoji(severity)
				severity_badge = f'{severity_emoji} **{severity.upper()}**'
				
				f.write(f'#### Line {line_num} - {issue["issue"].replace("-", " ").title()} {severity_badge}\n\n')
				
				# Security metadata
				f.write('**Security Information:**\n')
				f.write(f'- **CWE**: {cwe} - {description}\n')
				f.write(f'- **OWASP**: {owasp}\n')
				f.write(f'- **Category**: {category}\n')
				f.write(f'- **Priority Score**: {priority_score}/100\n\n')
				
				# Show explanation (robust to missing key)
				f.write('**Issue Description:**\n')
				explanation_text = issue.get('explanation', 'No detailed explanation available for this issue.')
				f.write(f'{explanation_text}\n\n')
				
				# Show context if available
				if context and len(context) > 1:
					f.write('**Code Context:**\n')
					f.write('```\n')
					for i, context_line in enumerate(context):
						context_line_num = line_num - len(context) + i + 1
						marker = '>>> ' if context_line_num == line_num else '    '
						f.write(f'{marker}{context_line_num:4d}| {context_line}\n')
					f.write('```\n\n')
				
				# Show side-by-side comparison
				f.write('**Code Comparison:**\n\n')
				f.write('<table>\n')
				f.write('<tr>\n')
				f.write('<th style="width: 50%; background-color: #ffebee; padding: 10px; border: 1px solid #ccc;">❌ Vulnerable Code</th>\n')
				f.write('<th style="width: 50%; background-color: #e8f5e8; padding: 10px; border: 1px solid #ccc;">✅ Secure Solution</th>\n')
				f.write('</tr>\n')
				f.write('<tr>\n')
				
				# Left column - Vulnerable code
				f.write('<td style="padding: 10px; border: 1px solid #ccc; vertical-align: top;">\n')
				f.write('<pre style="background-color: #fff5f5; padding: 10px; border-radius: 5px; margin: 0; overflow-x: auto;">\n')
				if vulnerable_code:
					f.write(f'{line_num:4d}| {vulnerable_code}\n')
				f.write('</pre>\n')
				f.write('</td>\n')
				
				# Right column - Secure solution
				f.write('<td style="padding: 10px; border: 1px solid #ccc; vertical-align: top;">\n')
				f.write('<pre style="background-color: #f0fff0; padding: 10px; border-radius: 5px; margin: 0; overflow-x: auto;">\n')
				
				# Extract the secure code from the suggestion (robust to missing key)
				suggestion_text = issue.get("suggestion", "")
				secure_code = _extract_secure_code(suggestion_text, line_num)
				f.write(secure_code)
				f.write('</pre>\n')
				f.write('</td>\n')
				
				f.write('</tr>\n')
				f.write('</table>\n\n')
				
				# Show detailed fix suggestion (robust to missing key)
				f.write('**Detailed Fix:**\n')
				f.write('```\n')
				f.write(suggestion_text if suggestion_text else 'No specific fix suggestion available.')
				f.write('\n```\n\n')
				
				f.write('---\n\n')
		
		# Recommendations
		f.write('## Security Recommendations\n\n')
		
		# Priority-based recommendations
		if severity_counts.get('critical', 0) > 0:
			f.write('### 🔴 Critical Priority\n\n')
			f.write('1. **Immediate Action Required**: Address all Critical severity issues immediately\n')
			f.write('2. **Emergency Response**: Consider temporary workarounds or disabling affected features\n')
			f.write('3. **Security Review**: Conduct thorough security review of affected components\n\n')
		
		if severity_counts.get('high', 0) > 0:
			f.write('### 🟠 High Priority\n\n')
			f.write('1. **Urgent Fixes**: Address High severity issues within 48 hours\n')
			f.write('2. **Code Review**: Implement mandatory code review for security-sensitive changes\n')
			f.write('3. **Testing**: Add comprehensive security testing for affected areas\n\n')
		
		if severity_counts.get('medium', 0) > 0:
			f.write('### 🟡 Medium Priority\n\n')
			f.write('1. **Scheduled Fixes**: Address Medium severity issues within 1 week\n')
			f.write('2. **Process Improvement**: Update development processes to prevent similar issues\n')
			f.write('3. **Training**: Provide security training for development team\n\n')
		
		# General recommendations
		f.write('### General Security Improvements\n\n')
		f.write('1. **Security-First Development**: Integrate security considerations into the development lifecycle\n')
		f.write('2. **Automated Security Testing**: Implement SAST, DAST, and dependency scanning in CI/CD\n')
		f.write('3. **Security Monitoring**: Deploy runtime application security monitoring (RASM)\n')
		f.write('4. **Regular Assessments**: Schedule regular security assessments and penetration testing\n')
		f.write('5. **Security Training**: Provide ongoing security training for all development staff\n')
		f.write('6. **Incident Response**: Develop and test incident response procedures\n')
		f.write('7. **Secure Coding Standards**: Establish and enforce secure coding standards\n')
		f.write('8. **Dependency Management**: Implement automated dependency vulnerability scanning\n\n')
		
		# Next steps
		f.write('## Next Steps\n\n')
		f.write('1. **Prioritize Fixes**: Address issues in order of severity and business impact\n')
		f.write('2. **Test Thoroughly**: Test all fixes in a secure environment before deployment\n')
		f.write('3. **Re-scan**: Re-scan the codebase after implementing fixes\n')
		f.write('4. **Monitor**: Implement continuous security monitoring\n')
		f.write('5. **Document**: Document security improvements and lessons learned\n')
		f.write('6. **Review Policies**: Update security policies and procedures based on findings\n')
		f.write('7. **Schedule Regular Scans**: Establish regular security scanning schedule\n\n')
		
		# Footer
		f.write('---\n\n')
		f.write('*This report was generated by the Code Security Auto-Fixer tool.*\n')
		f.write('*For questions or support, please contact your security team.*\n')
	
	return True

def _get_language_from_file(file_path):
	"""Get language from file extension"""
	ext = os.path.splitext(file_path)[1].lower()
	language_map = {
		'.py': 'python',
		'.js': 'javascript',
		'.ts': 'typescript',
		'.java': 'java',
		'.php': 'php',
		'.rb': 'ruby',
		'.go': 'go',
		'.rs': 'rust',
		'.c': 'c',
		'.cpp': 'cpp',
		'.h': 'c',
		'.hpp': 'cpp'
	}
	return language_map.get(ext, 'text')

def generate_enhanced(report_path, explanations, findings, file_status):
	"""Generate enhanced security report with exact solutions"""
	print(f"[reporter] Generating enhanced report at {report_path}")
	
	# Create reports directory if it doesn't exist
	os.makedirs(os.path.dirname(report_path), exist_ok=True)
	
	with open(report_path, 'w', encoding='utf-8') as f:
		# Header
		f.write("# 🔒 Enhanced Security Analysis Report\n\n")
		f.write(f"**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
		
		# Executive Summary
		f.write("## 📊 Executive Summary\n\n")
		f.write(f"- **Total Issues Found:** {len(findings)}\n")
		f.write(f"- **Files Scanned:** {len(file_status)}\n")
		f.write(f"- **Files with Issues:** {len([f for f in file_status if f['status'] == 'issue'])}\n")
		f.write(f"- **Clean Files:** {len([f for f in file_status if f['status'] == 'clean'])}\n\n")
		
		# Severity Breakdown
		severity_counts = {}
		for finding in findings:
			severity = finding.get('severity', 'unknown')
			severity_counts[severity] = severity_counts.get(severity, 0) + 1
		
		f.write("### 🚨 Severity Breakdown\n\n")
		for severity, count in sorted(severity_counts.items(), key=lambda x: ['critical', 'high', 'medium', 'low'].index(x[0]) if x[0] in ['critical', 'high', 'medium', 'low'] else 999):
			emoji = _get_severity_emoji(severity)
			f.write(f"- {emoji} **{severity.title()}:** {count} issues\n")
		f.write("\n")
		
		# Vulnerability Categories
		category_counts = {}
		for finding in findings:
			category = finding.get('vulnerability_category', 'Unknown')
			category_counts[category] = category_counts.get(category, 0) + 1
		
		f.write("### 🎯 Vulnerability Categories\n\n")
		for category, count in sorted(category_counts.items(), key=lambda x: x[1], reverse=True):
			f.write(f"- **{category}:** {count} issues\n")
		f.write("\n")
		
		# Detailed Findings
		f.write("## 🔍 Detailed Security Findings\n\n")
		
		for i, finding in enumerate(findings, 1):
			severity = finding.get('severity', 'unknown')
			emoji = _get_severity_emoji(severity)
			
			f.write(f"### {i}. {emoji} {finding.get('description', 'Security Issue')}\n\n")
			
			# Basic Information
			f.write("**📋 Basic Information:**\n")
			f.write(f"- **File:** `{finding['file']}`\n")
			f.write(f"- **Line:** {finding['line']}\n")
			f.write(f"- **Severity:** {severity.title()}\n")
			f.write(f"- **CWE:** {finding.get('cwe', 'N/A')}\n")
			f.write(f"- **OWASP:** {finding.get('owasp', 'N/A')}\n")
			f.write(f"- **Category:** {finding.get('vulnerability_category', 'N/A')}\n")
			f.write(f"- **Risk Level:** {finding.get('risk_level', 'N/A')}\n")
			f.write(f"- **Priority:** {finding.get('remediation_priority', 'N/A')}\n\n")
			
			# Exact Code
			f.write("**💻 Exact Vulnerable Code:**\n")
			f.write(f"```{_get_language_from_file(finding['file'])}\n")
			f.write(f"{finding['code']}\n")
			f.write("```\n\n")
			
			# Exact Match
			if 'exact_match' in finding:
				f.write("**🎯 Exact Match:**\n")
				f.write(f"```{_get_language_from_file(finding['file'])}\n")
				f.write(f"{finding['exact_match']}\n")
				f.write("```\n\n")
			
			# Context
			f.write("**📝 Code Context:**\n")
			f.write(f"```{_get_language_from_file(finding['file'])}\n")
			for j, context_line in enumerate(finding.get('context', []), 1):
				line_num = finding['line'] - len(finding.get('context', [])) + j
				marker = ">>> " if line_num == finding['line'] else "    "
				f.write(f"{marker}{line_num:4d}: {context_line}\n")
			f.write("```\n\n")
			
			# Exact Solution
			if 'exact_solution' in finding:
				f.write("**✅ Exact Solution:**\n")
				f.write(f"```{_get_language_from_file(finding['file'])}\n")
				f.write(f"{finding['exact_solution']}\n")
				f.write("```\n\n")
			
			f.write("---\n\n")
		
		# File Status Summary
		f.write("## 📁 File Status Summary\n\n")
		f.write("| File | Status | Language | Issues |\n")
		f.write("|------|--------|----------|--------|\n")
		
		for file_info in file_status:
			file_issues = [f for f in findings if f['file'] == file_info['file']]
			status_emoji = "🔴" if file_info['status'] == 'issue' else "🟢"
			f.write(f"| `{file_info['file']}` | {status_emoji} {file_info['status'].title()} | {file_info['language']} | {len(file_issues)} |\n")
		
		f.write("\n")
		
		# Recommendations
		f.write("## 🛠️ Security Recommendations\n\n")
		f.write("### High Priority Actions:\n")
		f.write("1. **Address Critical and High Severity Issues First**\n")
		f.write("2. **Implement Input Validation** for all user inputs\n")
		f.write("3. **Use Parameterized Queries** for database operations\n")
		f.write("4. **Sanitize Output** to prevent XSS attacks\n")
		f.write("5. **Implement Proper Authentication** and authorization\n\n")
		
		f.write("### General Security Best Practices:\n")
		f.write("- Regular security code reviews\n")
		f.write("- Automated security testing in CI/CD pipeline\n")
		f.write("- Keep dependencies updated\n")
		f.write("- Use security headers and HTTPS\n")
		f.write("- Implement proper error handling\n")
		f.write("- Follow the principle of least privilege\n\n")
		
		# Footer
		f.write("---\n")
		f.write("*Report generated by Code Security Auto-Fixer*\n")
		f.write(f"*Scan completed at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}*\n")
	
	return True
