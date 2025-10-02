from flask import Flask, render_template, request, jsonify, redirect, url_for, send_file
import os
import tempfile
import shutil
import threading
import time
from datetime import datetime
import json
import zipfile
from werkzeug.utils import secure_filename
from io import BytesIO

try:
    from openpyxl import Workbook
    from openpyxl.styles import Font
except Exception:
    Workbook = None
    Font = None

# Import your existing modules
from code_security_auto_fixer import repo_scanner, language_detector, pattern_detector, patcher, test_runner, reporter

app = Flask(__name__)
app.secret_key = 'your-secret-key-here'

# Configuration for file uploads
UPLOAD_FOLDER = 'uploads'
ALLOWED_EXTENSIONS = {'txt', 'py', 'js', 'java', 'html', 'css', 'php', 'rb', 'go', 'rs', 'ts', 'cpp', 'c', 'cc', 'cxx', 'h', 'hpp', 'json', 'xml', 'md', 'zip'}
MAX_FILE_SIZE = 50 * 1024 * 1024  # 50MB

# Ensure upload directory exists
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = MAX_FILE_SIZE

# Global variable to store scan results
scan_results = {}
scan_status = {}

# Helper function to get language from file extension
def get_language_from_file(filename):
    if filename.endswith('.py'):
        return 'python'
    elif filename.endswith('.js'):
        return 'javascript'
    elif filename.endswith('.java'):
        return 'java'
    elif filename.endswith('.html'):
        return 'html'
    elif filename.endswith('.css'):
        return 'css'
    elif filename.endswith('.c'):
        return 'c'
    elif filename.endswith('.cpp') or filename.endswith('.cc'):
        return 'cpp'
    elif filename.endswith('.php'):
        return 'php'
    elif filename.endswith('.rb'):
        return 'ruby'
    elif filename.endswith('.go'):
        return 'go'
    elif filename.endswith('.rs'):
        return 'rust'
    elif filename.endswith('.ts'):
        return 'typescript'
    else:
        return 'text'

# Make the function available in templates
app.jinja_env.globals.update(get_language_from_file=get_language_from_file)

def allowed_file(filename):
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def extract_zip_file(zip_path, extract_to):
    """Extract zip file to a directory"""
    try:
        with zipfile.ZipFile(zip_path, 'r') as zip_ref:
            zip_ref.extractall(extract_to)
        return True
    except Exception as e:
        print(f"Error extracting zip file: {e}")
        return False

def process_uploaded_file(file_path, filename):
    """Process uploaded file and return the directory to scan"""
    print(f"[DEBUG] Processing file: {file_path}, filename: {filename}")
    if filename.endswith('.zip'):
        # Extract zip file to a temporary directory
        temp_dir = tempfile.mkdtemp()
        print(f"[DEBUG] Extracting zip to: {temp_dir}")
        if extract_zip_file(file_path, temp_dir):
            return temp_dir
        else:
            raise Exception("Failed to extract zip file")
    else:
        # For single files, create a temporary directory and copy the file
        temp_dir = tempfile.mkdtemp()
        temp_file_path = os.path.join(temp_dir, filename)
        print(f"[DEBUG] Copying file to: {temp_file_path}")
        shutil.copy2(file_path, temp_file_path)
        return temp_dir

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/upload', methods=['POST'])
def upload_file():
    if 'file' not in request.files:
        return jsonify({'error': 'No file provided'}), 400
    
    file = request.files['file']
    if file.filename == '':
        return jsonify({'error': 'No file selected'}), 400
    
    if file and allowed_file(file.filename):
        filename = secure_filename(file.filename)
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        file.save(file_path)
        
        # Generate a unique scan ID
        scan_id = f"scan_{int(time.time())}"
        print(f"[DEBUG] Generated scan ID: {scan_id}")
        
        # Initialize scan status FIRST
        scan_status[scan_id] = {
            'status': 'started',
            'progress': 0,
            'current_step': 'Processing uploaded file...',
            'started_at': datetime.now().isoformat()
        }
        print(f"[DEBUG] Initialized scan status for {scan_id}")
        
        # Start scanning in background
        thread = threading.Thread(target=run_file_scan, args=(scan_id, file_path, filename))
        thread.daemon = True
        thread.start()
        print(f"[DEBUG] Started background thread for {scan_id}")
        
        return jsonify({'scan_id': scan_id})
    else:
        return jsonify({'error': 'Invalid file type'}), 400

@app.route('/scan', methods=['POST'])
def scan_repository():
    data = request.get_json()
    repo_path = data.get('repository')
    auto_fix = data.get('auto_fix', False)
    
    if not repo_path:
        return jsonify({'error': 'Repository path is required'}), 400
    
    # Generate a unique scan ID
    scan_id = f"scan_{int(time.time())}"
    
    # Start scanning in background
    thread = threading.Thread(target=run_scan, args=(scan_id, repo_path, auto_fix))
    thread.daemon = True
    thread.start()
    
    # Initialize scan status
    scan_status[scan_id] = {
        'status': 'started',
        'progress': 0,
        'current_step': 'Initializing...',
        'started_at': datetime.now().isoformat()
    }
    
    return jsonify({'scan_id': scan_id})

def run_file_scan(scan_id, file_path, filename):
    try:
        print(f"[DEBUG] Starting file scan for {filename} with ID {scan_id}")
        
        # Step 1: Process uploaded file into a temporary directory (or extract zip)
        update_status(scan_id, 'processing', 10, 'Processing uploaded file...')
        upload_dir = process_uploaded_file(file_path, filename)
        print(f"[DEBUG] Uploaded content prepared at: {upload_dir}")
        
        # The repository workflow handles scanning comprehensively. Reuse it.
        # Remove the original uploaded file (no longer needed) then delegate.
        try:
            if os.path.exists(file_path):
                os.remove(file_path)
        except Exception:
            pass
        
        # Delegate to repository scan to ensure identical behavior and reporting
        run_scan(scan_id, upload_dir, auto_fix=False)
        
    except Exception as e:
        print(f"[DEBUG] Error in file scan: {str(e)}")
        import traceback
        traceback.print_exc()
        update_status(scan_id, 'error', 0, f'Error: {str(e)}')
        scan_results[scan_id] = {'error': str(e)}
        
        # Clean up on error
        try:
            if 'file_path' in locals() and os.path.exists(file_path):
                os.remove(file_path)
        except:
            pass
        try:
            if 'upload_dir' in locals() and os.path.exists(upload_dir):
                shutil.rmtree(upload_dir)
        except:
            pass

def run_scan(scan_id, repo_path, auto_fix):
    try:
        # Step 1: Scanning repository
        update_status(scan_id, 'scanning', 10, 'Scanning repository...')
        repo_location = repo_scanner.scan(repo_path)
        
        if not repo_location or not os.path.exists(repo_location):
            raise Exception(f"Repository not found or invalid: {repo_path}")
        
        # Step 2: Detecting languages
        update_status(scan_id, 'detecting_languages', 25, 'Detecting programming languages...')
        file_languages = language_detector.detect_per_file(repo_location)
        # Unique languages, excluding non-languages like 'unknown' or 'text'
        languages = [
            lang for lang in sorted(set(file_languages.values()))
            if lang and lang.lower() not in {'unknown', 'text'}
        ]
        
        # Step 3: Scanning for patterns
        update_status(scan_id, 'scanning_patterns', 40, 'Scanning for insecure patterns...')
        findings = pattern_detector.scan(repo_location, languages)
        
        # Step 4: Normalizing findings
        update_status(scan_id, 'normalizing', 55, 'Normalizing and prioritizing findings...')
        prioritized = pattern_detector.normalize_and_prioritize(findings)
        
        # Step 5: Generating explanations
        update_status(scan_id, 'generating_explanations', 70, 'Generating explanations and suggestions...')
        # Use detailed suggestions to include 'explanation' and 'suggestion' needed by the reporter
        explanations = pattern_detector.explain_and_suggest(prioritized, detailed=True)
        
        # Step 6: Building file status
        update_status(scan_id, 'building_status', 80, 'Building file status...')
        all_files = set(file_languages.keys())
        files_with_issues = set(f['file'] for f in prioritized)
        file_status = []
        for f in all_files:
            status = 'issue' if f in files_with_issues else 'clean'
            lang = file_languages.get(f, 'unknown')
            file_status.append({'file': f, 'status': status, 'language': lang})
        
        # Step 7: Auto-fix if requested
        patch_results = None
        if auto_fix:
            update_status(scan_id, 'applying_patches', 85, 'Applying patches...')
            patch_results = patcher.apply(repo_location, prioritized)
            
            update_status(scan_id, 'running_tests', 90, 'Running tests...')
            test_ok = test_runner.run(repo_location)
            if not test_ok:
                update_status(scan_id, 'reverting', 95, 'Tests failed, reverting patches...')
                patcher.revert(repo_location)
        
        # Step 8: Generate report
        update_status(scan_id, 'generating_report', 95, 'Generating final report...')
        report_path = f"reports/scan_{scan_id}_report.md"
        os.makedirs("reports", exist_ok=True)
        reporter.generate(report_path, explanations, prioritized, file_status)
        
        # Store results
        scan_results[scan_id] = {
            'repo_path': repo_path,
            'repo_location': repo_location,
            'file_languages': file_languages,
            'languages': languages,
            'findings': findings,
            'prioritized': prioritized,
            'explanations': explanations,
            'file_status': file_status,
            'patch_results': patch_results,
            'report_path': report_path,
            'completed_at': datetime.now().isoformat()
        }
        
        # Clean up temporary directory if it was created
        if repo_location != repo_path and os.path.exists(repo_location):
            try:
                shutil.rmtree(repo_location)
            except:
                pass
        
        update_status(scan_id, 'completed', 100, 'Scan completed successfully!')
        
    except Exception as e:
        update_status(scan_id, 'error', 0, f'Error: {str(e)}')
        scan_results[scan_id] = {'error': str(e)}

def update_status(scan_id, status, progress, current_step):
    print(f"[DEBUG] update_status called: {scan_id}, {status}, {progress}, {current_step}")
    print(f"[DEBUG] Current scan_status keys: {list(scan_status.keys())}")
    
    if scan_id in scan_status:
        scan_status[scan_id].update({
            'status': status,
            'progress': progress,
            'current_step': current_step
        })
        print(f"[DEBUG] Updated existing status for {scan_id}")
    else:
        # Initialize the scan status if it doesn't exist
        scan_status[scan_id] = {
            'status': status,
            'progress': progress,
            'current_step': current_step,
            'started_at': datetime.now().isoformat()
        }
        print(f"[DEBUG] Created new status for {scan_id}")
    
    print(f"[DEBUG] Final scan_status keys: {list(scan_status.keys())}")
    print(f"[DEBUG] Status for {scan_id}: {scan_status.get(scan_id)}")

@app.route('/status/<scan_id>')
def get_status(scan_id):
    print(f"[DEBUG] Status request for scan_id: {scan_id}")
    print(f"[DEBUG] Available scan_ids: {list(scan_status.keys())}")
    if scan_id not in scan_status:
        print(f"[DEBUG] Scan ID {scan_id} not found in scan_status")
        return jsonify({'error': 'Scan not found'}), 404
    
    status = scan_status[scan_id]
    print(f"[DEBUG] Returning status: {status}")
    return jsonify(status)

@app.route('/results/<scan_id>')
def get_results(scan_id):
    if scan_id not in scan_results:
        return jsonify({'error': 'Results not found'}), 404
    
    results = scan_results[scan_id]
    
    # Check if there was an error during scanning
    if 'error' in results:
        return jsonify({'error': results['error']}), 500
    
    return jsonify(results)

@app.route('/results/<scan_id>/view')
def view_results(scan_id):
    if scan_id not in scan_results:
        return render_template('error.html', message='Results not found')
    
    return render_template('results.html', scan_id=scan_id, results=scan_results[scan_id])

def _auto_fit_columns(ws):
    try:
        for column_cells in ws.columns:
            max_length = 0
            column = column_cells[0].column_letter
            for cell in column_cells:
                try:
                    value = str(cell.value) if cell.value is not None else ""
                except Exception:
                    value = ""
                if len(value) > max_length:
                    max_length = len(value)
            adjusted_width = min(max_length + 2, 60)
            ws.column_dimensions[column].width = adjusted_width
    except Exception:
        pass

def _build_excel(results):
    if Workbook is None:
        raise RuntimeError("Excel export requires openpyxl. Please install dependencies.")
    wb = Workbook()
    ws_summary = wb.active
    ws_summary.title = 'Summary'
    bold = Font(bold=True) if Font else None

    # Summary sheet
    summary_rows = [
        ['Repository', results.get('repo_path')],
        ['Completed At', results.get('completed_at')],
        ['Languages Detected', ', '.join(results.get('languages') or [])],
        ['Total Files', len(results.get('file_status') or [])],
        ['Files with Issues', (len(results.get('file_status') or []) - sum(1 for f in (results.get('file_status') or []) if f.get('status') == 'clean'))]
    ]
    ws_summary.append(['Field', 'Value'])
    if bold:
        ws_summary['A1'].font = bold
        ws_summary['B1'].font = bold
    for row in summary_rows:
        ws_summary.append(row)
    _auto_fit_columns(ws_summary)

    # Issues sheet
    ws_issues = wb.create_sheet('Issues')
    ws_issues.append(['File', 'Line', 'Issue', 'Severity', 'CWE', 'OWASP', 'Category', 'Priority', 'Description', 'Code', 'Suggestion'])
    if bold:
        for cell in ws_issues[1]:
            cell.font = bold
    for issue in results.get('explanations') or []:
        ws_issues.append([
            issue.get('file'),
            issue.get('line'),
            issue.get('issue'),
            issue.get('severity'),
            issue.get('cwe'),
            issue.get('owasp'),
            issue.get('category'),
            issue.get('priority_score'),
            issue.get('description') or issue.get('explanation'),
            issue.get('code'),
            issue.get('suggestion')
        ])
    _auto_fit_columns(ws_issues)

    # Files sheet
    ws_files = wb.create_sheet('Files')
    ws_files.append(['File', 'Status', 'Language'])
    if bold:
        for cell in ws_files[1]:
            cell.font = bold
    for f in results.get('file_status') or []:
        ws_files.append([f.get('file'), f.get('status'), f.get('language')])
    _auto_fit_columns(ws_files)

    # Languages sheet
    ws_lang = wb.create_sheet('Languages')
    ws_lang.append(['Language'])
    if bold:
        ws_lang['A1'].font = bold
    for l in results.get('languages') or []:
        ws_lang.append([l])
    _auto_fit_columns(ws_lang)

    bio = BytesIO()
    wb.save(bio)
    bio.seek(0)
    return bio

@app.route('/results/<scan_id>/download.xlsx')
def download_results_excel(scan_id):
    if scan_id not in scan_results:
        return render_template('error.html', message='Results not found')
    try:
        bio = _build_excel(scan_results[scan_id])
    except Exception as e:
        return render_template('error.html', message=f'Failed to build Excel: {str(e)}')
    filename = f"{scan_id}_report.xlsx"
    return send_file(bio, as_attachment=True, download_name=filename, mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet')

@app.route('/results/<scan_id>/download')
def download_results_default(scan_id):
    # Backward-compatible endpoint used by existing UI; serve Excel by default
    return download_results_excel(scan_id)

if __name__ == '__main__':
    # Disable the reloader to ensure a single process holds in-memory scan state
    app.run(debug=True, use_reloader=False, host='0.0.0.0', port=5000)
