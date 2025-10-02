// Global variables
let currentScanId = null;
let statusInterval = null;
let charts = {};
let cachedResults = null;
let animationFrameId = null;
let currentMode = 'repo'; // 'repo' or 'upload'

// Enhanced Chart.js configuration
const chartConfig = {
    responsive: true,
    maintainAspectRatio: false,
    animation: {
        duration: 2000,
        easing: 'easeInOutQuart'
    },
    plugins: {
        legend: {
            position: 'bottom',
            labels: {
                usePointStyle: true,
                padding: 20,
                font: {
                    size: 12,
                    family: 'Inter, sans-serif'
                }
            }
        },
        tooltip: {
            backgroundColor: 'rgba(0, 0, 0, 0.8)',
            titleFont: {
                family: 'Inter, sans-serif',
                size: 14,
                weight: '600'
            },
            bodyFont: {
                family: 'Inter, sans-serif',
                size: 12
            },
            cornerRadius: 8,
            displayColors: true
        }
    }
};

// Dark mode chart colors
const lightColors = {
    primary: ['#667eea', '#764ba2', '#f093fb', '#f5576c', '#4facfe', '#00f2fe', '#43e97b', '#38f9d7'],
    background: '#ffffff',
    text: '#333333'
};

const darkColors = {
    primary: ['#667eea', '#764ba2', '#f093fb', '#f5576c', '#4facfe', '#00f2fe', '#43e97b', '#38f9d7'],
    background: 'rgba(45, 55, 72, 0.8)',
    text: '#e2e8f0'
};

// DOM elements
const scanForm = document.getElementById('scanForm');
const uploadForm = document.getElementById('uploadForm');
const scanButton = document.getElementById('scanButton');
const uploadButton = document.getElementById('uploadButton');
const progressSection = document.getElementById('progressSection');
const resultsSection = document.getElementById('resultsSection');
const progressFill = document.getElementById('progressFill');
const progressPercent = document.getElementById('progressPercent');
const currentStep = document.getElementById('currentStep');
const scanId = document.getElementById('scanId');
const fileInput = document.getElementById('file');
const fileUploadWrapper = document.querySelector('.file-upload-wrapper');

// Initialize the application
document.addEventListener('DOMContentLoaded', function() {
    initializeApp();
});

function initializeApp() {
    // Add form submission handlers
    scanForm.addEventListener('submit', handleScanSubmit);
    uploadForm.addEventListener('submit', handleUploadSubmit);
    
    // Add input validation with enhanced feedback
    const repositoryInput = document.getElementById('repository');
    repositoryInput.addEventListener('input', validateInput);
    repositoryInput.addEventListener('focus', addInputFocusEffects);
    repositoryInput.addEventListener('blur', removeInputFocusEffects);
    
    // Add button click ripple effect
    scanButton.addEventListener('click', addRippleEffect);
    uploadButton.addEventListener('click', addRippleEffect);
    
    // Initialize file upload functionality
    initializeFileUpload();
    
    // Initialize scan type selector
    initializeScanTypeSelector();
    
    // Initialize theme
    initializeTheme();
    
    // Add scroll animations
    initializeScrollAnimations();
    
    // Add number counting animations
    initializeNumberAnimations();
    
    // Check for scan ID in URL parameters
    const urlParams = new URLSearchParams(window.location.search);
    const scanIdParam = urlParams.get('scan_id');
    if (scanIdParam) {
        loadExistingScan(scanIdParam);
    }
    
    // Add keyboard shortcuts
    addKeyboardShortcuts();

    // Hook up filters if available (index only)
    wireUpFilters();
}

// File upload functionality
function initializeFileUpload() {
    if (!fileInput || !fileUploadWrapper) return;
    
    // Handle file selection
    fileInput.addEventListener('change', handleFileSelection);
    
    // Handle drag and drop
    fileUploadWrapper.addEventListener('dragover', handleDragOver);
    fileUploadWrapper.addEventListener('dragleave', handleDragLeave);
    fileUploadWrapper.addEventListener('drop', handleDrop);
    
    // Handle click to open file dialog (avoid double-open when clicking the actual input)
    fileUploadWrapper.addEventListener('click', (event) => {
        // If the native input was clicked, let it handle the dialog itself
        if (event.target === fileInput || event.target.closest('input[type="file"]')) {
            return;
        }
        event.preventDefault();
        fileInput.click();
    });
}

function handleFileSelection(event) {
    const file = event.target.files[0];
    if (file) {
        updateFileDisplay(file);
    }
}

function handleDragOver(event) {
    event.preventDefault();
    fileUploadWrapper.classList.add('dragover');
}

function handleDragLeave(event) {
    event.preventDefault();
    fileUploadWrapper.classList.remove('dragover');
}

function handleDrop(event) {
    event.preventDefault();
    fileUploadWrapper.classList.remove('dragover');
    
    const files = event.dataTransfer.files;
    if (files.length > 0) {
        const file = files[0];
        fileInput.files = files;
        updateFileDisplay(file);
    }
}

function updateFileDisplay(file) {
    const fileUploadLabel = document.querySelector('.file-upload-label');
    const fileUploadInfo = document.querySelector('.file-upload-info');
    
    if (fileUploadLabel && fileUploadInfo) {
        fileUploadLabel.textContent = file.name;
        fileUploadInfo.textContent = `Size: ${formatFileSize(file.size)}`;
        fileUploadWrapper.classList.add('has-file');
        
        // Add file name display
        let fileNameDisplay = document.querySelector('.file-name-display');
        if (!fileNameDisplay) {
            fileNameDisplay = document.createElement('div');
            fileNameDisplay.className = 'file-name-display';
            fileUploadWrapper.appendChild(fileNameDisplay);
        }
        
        const fileIcon = getFileIcon(file.name);
        fileNameDisplay.innerHTML = `
            <i class="${fileIcon}"></i>
            <span>${escapeHtml(file.name)}</span>
            <span class="file-size">${formatFileSize(file.size)}</span>
        `;
    }
}

function getFileIcon(filename) {
    const extension = filename.split('.').pop().toLowerCase();
    const iconMap = {
        'py': 'fab fa-python',
        'js': 'fab fa-js-square',
        'java': 'fab fa-java',
        'html': 'fab fa-html5',
        'css': 'fab fa-css3-alt',
        'php': 'fab fa-php',
        'rb': 'fas fa-gem',
        'go': 'fas fa-code',
        'rs': 'fas fa-code',
        'ts': 'fab fa-js-square',
        'cpp': 'fas fa-code',
        'c': 'fas fa-code',
        'zip': 'fas fa-file-archive',
        'json': 'fas fa-file-code',
        'xml': 'fas fa-file-code',
        'md': 'fab fa-markdown',
        'txt': 'fas fa-file-alt'
    };
    
    return iconMap[extension] || 'fas fa-file';
}

function formatFileSize(bytes) {
    if (bytes === 0) return '0 Bytes';
    const k = 1024;
    const sizes = ['Bytes', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

// Scan type selector functionality
function initializeScanTypeSelector() {
    const typeOptions = document.querySelectorAll('.type-option');
    
    typeOptions.forEach(option => {
        option.addEventListener('click', () => {
            const type = option.dataset.type;
            switchScanType(type);
        });
    });
}

function switchScanType(type) {
    // Update active state
    document.querySelectorAll('.type-option').forEach(option => {
        option.classList.toggle('active', option.dataset.type === type);
    });
    
    // Show/hide forms
    if (type === 'repository') {
        scanForm.style.display = 'block';
        uploadForm.style.display = 'none';
    } else if (type === 'upload') {
        scanForm.style.display = 'none';
        uploadForm.style.display = 'block';
    }
}

// Upload form submission handler
async function handleUploadSubmit(e) {
    e.preventDefault();
    currentMode = 'upload';
    
    const formData = new FormData(uploadForm);
    const file = formData.get('file');
    
    if (!file || file.size === 0) {
        showError('Please select a file to upload');
        return;
    }
    
    // Check file size (50MB limit)
    if (file.size > 50 * 1024 * 1024) {
        showError('File size must be less than 50MB');
        return;
    }
    
    // Disable form and show progress
    disableUploadForm();
    showProgress();
    
    try {
        const response = await fetch('/upload', {
            method: 'POST',
            body: formData
        });
        
        const data = await response.json();
        
        if (response.ok) {
            currentScanId = data.scan_id;
            scanId.textContent = currentScanId;
            startStatusPolling();
        } else {
            throw new Error(data.error || 'Failed to upload file');
        }
    } catch (error) {
        showError('Failed to upload file: ' + error.message);
        enableUploadForm();
        hideProgress();
    }
}

function disableUploadForm() {
    uploadButton.disabled = true;
    uploadButton.innerHTML = '<i class="fas fa-spinner fa-spin"></i><span>Uploading...</span>';
    fileInput.disabled = true;
}

function enableUploadForm() {
    uploadButton.disabled = false;
    uploadButton.innerHTML = '<i class="fas fa-upload"></i><span>Upload & Scan</span>';
    fileInput.disabled = false;
}

// Theme management
function initializeTheme() {
    const savedTheme = localStorage.getItem('theme') || 'dark';
    document.body.classList.toggle('light-mode', savedTheme === 'light');
    updateThemeIcon(savedTheme);
}

function toggleTheme() {
    const isLight = document.body.classList.toggle('light-mode');
    const theme = isLight ? 'light' : 'dark';
    localStorage.setItem('theme', theme);
    updateThemeIcon(theme);
    
    // Update charts if they exist
    if (Object.keys(charts).length > 0) {
        updateChartsTheme();
    }
}

function updateThemeIcon(theme) {
    const themeToggle = document.getElementById('themeToggle');
    if (themeToggle) {
        themeToggle.innerHTML = theme === 'light' ? '<i class="fas fa-moon"></i>' : '<i class="fas fa-sun"></i>';
    }
}

function updateChartsTheme() {
    const isLight = document.body.classList.contains('light-mode');
    const colors = isLight ? lightColors : darkColors;
    
    Object.values(charts).forEach(chart => {
        if (chart && typeof chart.update === 'function') {
            chart.options.plugins.legend.labels.color = colors.text;
            chart.update();
        }
    });
}

// Input validation and effects
function validateInput(e) {
    const input = e.target;
    const value = input.value.trim();
    
    // Remove any existing validation classes
    input.classList.remove('valid', 'invalid');
    
    if (value.length === 0) {
        return; // Don't show validation for empty input
    }
    
    // Basic validation - check if it looks like a path or URL
    const isValid = value.includes('/') || value.includes('\\') || value.startsWith('http');
    
    if (isValid) {
        input.classList.add('valid');
    } else {
        input.classList.add('invalid');
    }
}

// Form submission handler
async function handleScanSubmit(e) {
    e.preventDefault();
    currentMode = 'repo';
    
    const formData = new FormData(scanForm);
    const repository = formData.get('repository').trim();
    
    if (!repository) {
        showError('Please enter a repository path or URL');
        return;
    }
    
    // Disable form and show progress
    disableForm();
    showProgress();
    
    try {
        const response = await fetch('/scan', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({
                repository: repository
            })
        });
        
        const data = await response.json();
        
        if (response.ok) {
            currentScanId = data.scan_id;
            scanId.textContent = currentScanId;
            startStatusPolling();
        } else {
            throw new Error(data.error || 'Failed to start scan');
        }
    } catch (error) {
        showError('Failed to start scan: ' + error.message);
        enableForm();
        hideProgress();
    }
}

function disableForm() {
    scanButton.disabled = true;
    scanButton.innerHTML = '<i class="fas fa-spinner fa-spin"></i><span>Starting Scan...</span>';
    document.getElementById('repository').disabled = true;
}

function enableForm() {
    scanButton.disabled = false;
    scanButton.innerHTML = '<i class="fas fa-play"></i><span>Start Security Scan</span>';
    document.getElementById('repository').disabled = false;
}

function createCharts(results) {
    const isLight = document.body.classList.contains('light-mode');
    const colors = isLight ? lightColors : darkColors;
    
    // Issue Type Distribution Chart
    if (results.issues && results.issues.length > 0) {
        createIssueTypeChart(results.issues, colors);
    }
    
    // Language Distribution Chart
    if (results.file_status) {
        createLanguageChart(results.file_status, colors);
    }
    
    // Severity Distribution Chart
    if (results.issues && results.issues.length > 0) {
        createSeverityChart(results.issues, colors);
    }
    
    // File Status Chart
    if (results.file_status) {
        createFileStatusChart(results.file_status, colors);
    }
}

function createIssueTypeChart(issues, colors) {
    const ctx = document.getElementById('issueTypeChart');
    if (!ctx) return;
    
    // Count issue types
    const issueTypes = {};
    issues.forEach(issue => {
        issueTypes[issue.type] = (issueTypes[issue.type] || 0) + 1;
    });
    
    const labels = Object.keys(issueTypes);
    const data = Object.values(issueTypes);
    
    // Destroy existing chart
    if (charts.issueType) {
        charts.issueType.destroy();
    }
    
    charts.issueType = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: labels,
            datasets: [{
                data: data,
                backgroundColor: colors.primary.slice(0, labels.length),
                borderColor: colors.background,
                borderWidth: 2
            }]
        },
        options: {
            ...chartConfig,
            plugins: {
                ...chartConfig.plugins,
                legend: {
                    ...chartConfig.plugins.legend,
                    labels: {
                        ...chartConfig.plugins.legend.labels,
                        color: colors.text
                    }
                }
            }
        }
    });
}

function createLanguageChart(fileStatus, colors) {
    const ctx = document.getElementById('languageChart');
    if (!ctx) return;
    
    // Count files by language, excluding unknown/text buckets
    const languageCounts = {};
    Object.entries(fileStatus).forEach(([language, count]) => {
        if (language !== 'unknown' && language !== 'text') {
            languageCounts[language] = count;
        }
    });
    
    const labels = Object.keys(languageCounts);
    const data = Object.values(languageCounts);
    
    // Destroy existing chart
    if (charts.language) {
        charts.language.destroy();
    }
    
    charts.language = new Chart(ctx, {
        type: 'pie',
        data: {
            labels: labels,
            datasets: [{
                data: data,
                backgroundColor: colors.primary.slice(0, labels.length),
                borderColor: colors.background,
                borderWidth: 2
            }]
        },
        options: {
            ...chartConfig,
            plugins: {
                ...chartConfig.plugins,
                legend: {
                    ...chartConfig.plugins.legend,
                    labels: {
                        ...chartConfig.plugins.legend.labels,
                        color: colors.text
                    }
                }
            }
        }
    });
}

function createSeverityChart(issues, colors) {
    const ctx = document.getElementById('severityChart');
    if (!ctx) return;
    
    // Categorize issues by provided severity (fallback to heuristic)
    const severityCounts = { high: 0, medium: 0, low: 0 };
    
    issues.forEach(issue => {
        const severity = issue.severity || getSeverityFromType(issue.type);
        severityCounts[severity] = (severityCounts[severity] || 0) + 1;
    });
    
    const labels = Object.keys(severityCounts);
    const data = Object.values(severityCounts);
    
    // Destroy existing chart
    if (charts.severity) {
        charts.severity.destroy();
    }
    
    charts.severity = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: labels,
            datasets: [{
                data: data,
                backgroundColor: [
                    colors.error,
                    colors.warning,
                    colors.success
                ],
                borderColor: colors.background,
                borderWidth: 2
            }]
        },
        options: {
            ...chartConfig,
            plugins: {
                ...chartConfig.plugins,
                legend: {
                    display: false
                }
            }
        }
    });
}

function createFileStatusChart(fileStatus, colors) {
    const ctx = document.getElementById('fileStatusChart');
    if (!ctx) return;
    
    const cleanFiles = fileStatus.filter(f => f.status === 'clean').length;
    const issueFiles = fileStatus.filter(f => f.status === 'issues').length;
    
    // Destroy existing chart
    if (charts.fileStatus) {
        charts.fileStatus.destroy();
    }
    
    charts.fileStatus = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: ['Clean Files', 'Files with Issues'],
            datasets: [{
                data: [cleanFiles, issueFiles],
                backgroundColor: [colors.success, colors.warning],
                borderColor: colors.background,
                borderWidth: 2
            }]
        },
        options: {
            ...chartConfig,
            plugins: {
                ...chartConfig.plugins,
                legend: {
                    ...chartConfig.plugins.legend,
                    labels: {
                        ...chartConfig.plugins.legend.labels,
                        color: colors.text
                    }
                }
            }
        }
    });
}

function displayFiles(files) {
    const filesList = document.getElementById('filesList');
    
    filesList.innerHTML = files.map(file => {
        const languageIcon = getLanguageIcon(file.language);
        const statusClass = file.status === 'clean' ? 'clean' : 'issues';
        const statusText = file.status === 'clean' ? 'Clean' : 'Issues Found';
        
        return `
            <div class="file-item ${statusClass}">
                <div class="file-info">
                    <div class="file-icon">
                        <i class="${languageIcon}"></i>
                    </div>
                    <div class="file-details">
                        <div class="file-name">${escapeHtml(file.name)}</div>
                        <div class="file-meta">
                            <span class="file-language">${file.language}</span>
                            <span class="file-status ${statusClass}">${statusText}</span>
                        </div>
                    </div>
                </div>
                ${file.issues && file.issues.length > 0 ? `
                    <div class="file-issues">
                        <span class="issue-count">${file.issues.length} issue${file.issues.length !== 1 ? 's' : ''}</span>
                    </div>
                ` : ''}
            </div>
        `;
    }).join('');
}

function getLanguageIcon(language) {
    const icons = {
        'python': '<i class="fab fa-python"></i>',
        'javascript': '<i class="fab fa-js-square"></i>',
        'java': '<i class="fab fa-java"></i>',
        'html': '<i class="fab fa-html5"></i>',
        'css': '<i class="fab fa-css3-alt"></i>',
        'php': '<i class="fab fa-php"></i>',
        'go': '<i class="fas fa-code"></i>',
        'rust': '<i class="fas fa-code"></i>',
        'typescript': '<i class="fab fa-js-square"></i>',
        'cpp': '<i class="fas fa-code"></i>',
        'c': '<i class="fas fa-code"></i>',
        'json': '<i class="fas fa-file-code"></i>',
        'xml': '<i class="fas fa-file-code"></i>',
        'markdown': '<i class="fab fa-markdown"></i>',
        'text': '<i class="fas fa-file-alt"></i>',
        'unknown': '<i class="fas fa-file"></i>'
    };
    
    return icons[language] || icons['unknown'];
}

function getLanguageFromFile(filename) {
    if (filename.endsWith('.py')) {
        return 'python';
    } else if (filename.endsWith('.js')) {
        return 'javascript';
    } else if (filename.endsWith('.java')) {
        return 'java';
    } else if (filename.endsWith('.html') || filename.endsWith('.htm')) {
        return 'html';
    } else if (filename.endsWith('.css')) {
        return 'css';
    } else if (filename.endsWith('.php')) {
        return 'php';
    } else if (filename.endsWith('.go')) {
        return 'go';
    } else if (filename.endsWith('.rs')) {
        return 'rust';
    } else if (filename.endsWith('.ts')) {
        return 'typescript';
    } else if (filename.endsWith('.cpp') || filename.endsWith('.cc') || filename.endsWith('.cxx')) {
        return 'cpp';
    } else if (filename.endsWith('.c')) {
        return 'c';
    } else if (filename.endsWith('.json')) {
        return 'json';
    } else if (filename.endsWith('.xml')) {
        return 'xml';
    } else if (filename.endsWith('.md')) {
        return 'markdown';
    } else if (filename.endsWith('.txt')) {
        return 'text';
    } else {
        return 'unknown';
    }
}

function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

function getSeverityFromType(type) {
    const severityMap = {
        'sql_injection': 'high',
        'xss': 'high',
        'command_injection': 'high',
        'path_traversal': 'high',
        'hardcoded_password': 'high',
        'weak_crypto': 'medium',
        'insecure_random': 'medium',
        'unsafe_deserialization': 'high',
        'xxe': 'high',
        'ssrf': 'high',
        'csrf': 'medium',
        'weak_auth': 'medium',
        'insecure_direct_object_reference': 'medium',
        'security_misconfiguration': 'medium',
        'sensitive_data_exposure': 'high',
        'missing_function_level_access_control': 'medium',
        'unvalidated_redirects': 'low',
        'components_with_known_vulnerabilities': 'high',
        'underprotected_apis': 'medium',
        'excessive_data_exposure': 'medium',
        'improper_asset_management': 'low',
        'insufficient_logging': 'low'
    };
    
    return severityMap[type] || 'medium';
}

function showProgress() {
    progressSection.classList.remove('hidden');
    resultsSection.classList.add('hidden');
}

function hideProgress() {
    progressSection.classList.add('hidden');
}

function showResults() {
    resultsSection.classList.remove('hidden');
    progressSection.classList.add('hidden');
}

// Input focus effects
function addInputFocusEffects(event) {
    const input = event.target;
    input.style.transform = 'translateY(-2px)';
    input.style.boxShadow = '0 0 0 3px rgba(102, 126, 234, 0.1)';
}

function removeInputFocusEffects(event) {
    const input = event.target;
    input.style.transform = 'translateY(0)';
    if (input.value.trim().length === 0) {
        input.style.boxShadow = 'none';
    }
}

// Button ripple effect
function addRippleEffect(event) {
    const button = event.currentTarget;
    const rect = button.getBoundingClientRect();
    const size = Math.max(rect.width, rect.height);
    const x = event.clientX - rect.left - size / 2;
    const y = event.clientY - rect.top - size / 2;
    
    const ripple = document.createElement('div');
    ripple.className = 'button-ripple';
    ripple.style.width = ripple.style.height = size + 'px';
    ripple.style.left = x + 'px';
    ripple.style.top = y + 'px';
    
    button.appendChild(ripple);
    
    setTimeout(() => {
        ripple.remove();
    }, 600);
}

// Scroll animations
function initializeScrollAnimations() {
    const observerOptions = {
        threshold: 0.1,
        rootMargin: '0px 0px -50px 0px'
    };
    
    const observer = new IntersectionObserver((entries) => {
        entries.forEach(entry => {
            if (entry.isIntersecting) {
                entry.target.style.opacity = '1';
                entry.target.style.transform = 'translateY(0)';
            }
        });
    }, observerOptions);
    
    // Observe elements with animation classes
    document.querySelectorAll('[data-aos]').forEach(el => {
        el.style.opacity = '0';
        el.style.transform = 'translateY(30px)';
        el.style.transition = 'all 0.8s ease';
        observer.observe(el);
    });
}

// Number counting animations
function initializeNumberAnimations() {
    const numberElements = document.querySelectorAll('[data-count]');
    
    const animateNumber = (element, target) => {
        const start = 0;
        const duration = 2000;
        const startTime = performance.now();
        
        const updateNumber = (currentTime) => {
            const elapsed = currentTime - startTime;
            const progress = Math.min(elapsed / duration, 1);
            
            const easeOutQuart = 1 - Math.pow(1 - progress, 4);
            const current = Math.floor(start + (target - start) * easeOutQuart);
            
            element.textContent = current;
            
            if (progress < 1) {
                animationFrameId = requestAnimationFrame(updateNumber);
            }
        };
        
        requestAnimationFrame(updateNumber);
    };
    
    // Store the animation function for later use
    window.animateNumbers = animateNumber;
}

// Keyboard shortcuts
function addKeyboardShortcuts() {
    document.addEventListener('keydown', (event) => {
        // Ctrl/Cmd + Enter to submit form
        if ((event.ctrlKey || event.metaKey) && event.key === 'Enter') {
            if (!scanButton.disabled) {
                scanForm.dispatchEvent(new Event('submit'));
            }
        }
        
        // Escape to clear form
        if (event.key === 'Escape') {
            if (resultsSection.classList.contains('hidden')) {
                scanForm.reset();
                validateInput();
            }
        }
    });
}

async function handleScanSubmit(e) {
    e.preventDefault();
    
    const formData = new FormData(scanForm);
    const repository = formData.get('repository').trim();
    
    if (!repository) {
        showError('Please enter a repository path or URL');
        return;
    }
    
    // Disable form and show progress
    disableForm();
    showProgress();
    
    try {
        const response = await fetch('/scan', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({
                repository: repository
            })
        });
        
        const data = await response.json();
        
        if (response.ok) {
            currentScanId = data.scan_id;
            scanId.textContent = currentScanId;
            startStatusPolling();
        } else {
            throw new Error(data.error || 'Failed to start scan');
        }
    } catch (error) {
        showError('Failed to start scan: ' + error.message);
        enableForm();
        hideProgress();
    }
}

function startStatusPolling() {
    if (statusInterval) {
        clearInterval(statusInterval);
    }
    
    let retries404 = 0;
    const maxRetries404 = 8; // ~8 seconds grace for backend to register
    statusInterval = setInterval(async () => {
        try {
            const response = await fetch(`/status/${currentScanId}`);
            const status = await response.json();
            
            if (response.ok) {
                updateProgress(status);
                
                if (status.status === 'completed' || status.status === 'error') {
                    clearInterval(statusInterval);
                    
                    if (status.status === 'completed') {
                        await loadResults();
                    } else {
                        showError('Scan failed: ' + status.current_step);
                        if (currentMode === 'repo') {
                            enableForm();
                        } else {
                            enableUploadForm();
                        }
                        hideProgress();
                    }
                }
            } else if (response.status === 404 && retries404 < maxRetries404) {
                // Gracefully retry for a short time if status not ready yet
                retries404++;
                return;
            } else {
                throw new Error('Failed to get status');
            }
        } catch (error) {
            console.error('Status polling error:', error);
            clearInterval(statusInterval);
            showError('Failed to get scan status');
            if (currentMode === 'repo') {
                enableForm();
            } else {
                enableUploadForm();
            }
            hideProgress();
        }
    }, 1000);
}

function updateProgress(status) {
    progressFill.style.width = status.progress + '%';
    progressPercent.textContent = status.progress + '%';
    currentStep.textContent = status.current_step;
    
    // Update button text based on progress
    if (status.progress < 100) {
        if (currentMode === 'repo') {
            scanButton.innerHTML = `<i class="fas fa-spinner fa-spin"></i><span>Scanning... ${status.progress}%</span>`;
        } else {
            uploadButton.innerHTML = `<i class="fas fa-spinner fa-spin"></i><span>Scanning... ${status.progress}%</span>`;
        }
    }
}

async function loadResults() {
    try {
        const response = await fetch(`/results/${currentScanId}`);
        const results = await response.json();
        
        if (response.ok) {
            cachedResults = results;
            displayResults(results);
            showResults();
            if (currentMode === 'repo') {
                enableForm();
            } else {
                enableUploadForm();
            }
        } else {
            throw new Error('Failed to load results');
        }
    } catch (error) {
        showError('Failed to load results: ' + error.message);
        if (currentMode === 'repo') {
            enableForm();
        } else {
            enableUploadForm();
        }
        hideProgress();
    }
}

function displayResults(results) {
    // Update summary stats with animations
    const totalFilesEl = document.getElementById('totalFiles');
    const totalIssuesEl = document.getElementById('totalIssues');
    const cleanFilesEl = document.getElementById('cleanFiles');
    const languagesEl = document.getElementById('languages');
    
    // Calculate counts
    const totalFilesCount = results.file_status.length;
    const cleanFilesCount = results.file_status.filter(f => f.status === 'clean').length;
    const filesWithIssuesCount = totalFilesCount - cleanFilesCount;

    // Animate numbers
    if (window.animateNumbers) {
        window.animateNumbers(totalFilesEl, totalFilesCount);
        window.animateNumbers(totalIssuesEl, filesWithIssuesCount);
        window.animateNumbers(cleanFilesEl, cleanFilesCount);
        window.animateNumbers(languagesEl, results.languages.length);
    } else {
        // Fallback if animation function not available
        totalFilesEl.textContent = totalFilesCount;
        totalIssuesEl.textContent = filesWithIssuesCount;
        cleanFilesEl.textContent = cleanFilesCount;
        languagesEl.textContent = results.languages.length;
    }
    
    // Create charts with enhanced animations
    createCharts(results);
    
    // Display issues with staggered animations
    displayIssues(results.explanations);
    
    // Display files with animations
    displayFiles(results.file_status);
    
    // Display summary
    displaySummary(results);
    
    // Add success animation to stat cards
    setTimeout(() => {
        document.querySelectorAll('.stat-card').forEach((card, index) => {
            setTimeout(() => {
                card.style.transform = 'scale(1.05)';
                setTimeout(() => {
                    card.style.transform = 'scale(1)';
                }, 200);
            }, index * 100);
        });
    }, 500);
}

// Chart creation functions
function createCharts(results) {
    const isLight = document.body.classList.contains('light-mode');
    const colors = isLight ? lightColors : darkColors;
    
    // Issue Type Distribution Chart
    createIssueTypeChart(results.explanations, colors);
    
    // Language Distribution Chart
    createLanguageChart(results.file_status, colors);
    
    // Security Severity Chart
    createSeverityChart(results.explanations, colors);
    
    // File Status Chart
    createFileStatusChart(results.file_status, colors);
}

// ---------- Dashboard Filters ----------
function wireUpFilters() {
    const search = document.getElementById('filterSearch');
    const language = document.getElementById('filterLanguage');
    const severity = document.getElementById('filterSeverity');
    const onlyIssues = document.getElementById('filterOnlyIssues');
    const sortSelect = document.getElementById('sortSelect');
    
    if (!search || !language || !severity || !onlyIssues || !sortSelect) {
        return; // likely on results.html or old template; safely ignore
    }

    // Restore persisted filters
    const saved = JSON.parse(localStorage.getItem('dashboardFilters') || '{}');
    if (saved.search) search.value = saved.search;
    if (saved.language) language.value = saved.language;
    if (saved.severity) severity.value = saved.severity;
    if (saved.onlyIssues != null) onlyIssues.checked = saved.onlyIssues;
    if (saved.sort) sortSelect.value = saved.sort;

    const persist = () => {
        localStorage.setItem('dashboardFilters', JSON.stringify({
            search: search.value.trim(),
            language: language.value,
            severity: severity.value,
            onlyIssues: onlyIssues.checked,
            sort: sortSelect.value
        }));
    };

    const apply = () => {
        if (!cachedResults) return;
        // Filter and render issues
        const filteredIssues = filterIssues(cachedResults.explanations, {
            query: search.value.trim().toLowerCase(),
            language: language.value,
            severity: severity.value
        });
        displayIssues(filteredIssues);

        // Filter and render files
        let files = filterFiles(cachedResults.file_status, {
            query: search.value.trim().toLowerCase(),
            language: language.value,
            onlyIssues: onlyIssues.checked
        });
        files = sortFiles(files, sortSelect.value);
        displayFiles(files);

        // Update charts to reflect filters
        createIssueTypeChart(filteredIssues, document.body.classList.contains('light-mode') ? lightColors : darkColors);
        createLanguageChart(files, document.body.classList.contains('light-mode') ? lightColors : darkColors);
        createSeverityChart(filteredIssues, document.body.classList.contains('light-mode') ? lightColors : darkColors);
        createFileStatusChart(files, document.body.classList.contains('light-mode') ? lightColors : darkColors);
    };

    const populateLanguages = () => {
        if (!cachedResults) return;
        const langs = Array.from(new Set((cachedResults.file_status || []).map(f => (f.language || '').toLowerCase()).filter(l => l && l !== 'unknown' && l !== 'text'))).sort();
        const current = language.value;
        language.innerHTML = '<option value="all">All languages</option>' +
            langs.map(l => `<option value="${l}">${l}</option>`).join('');
        if (current) language.value = current;
    };

    // Event listeners
    [search, language, severity, onlyIssues, sortSelect].forEach(el => {
        el.addEventListener('input', () => { persist(); apply(); });
        el.addEventListener('change', () => { persist(); apply(); });
    });

    // Populate languages when results arrive
    const observer = new MutationObserver(() => {
        if (cachedResults) {
            populateLanguages();
            apply();
            observer.disconnect();
        }
    });
    observer.observe(document.body, { childList: true, subtree: true });
}

function filterIssues(issues, { query, language, severity }) {
    return (issues || []).filter(issue => {
        const lang = getLanguageFromFile(issue.file || '').toLowerCase();
        const sev = (issue.severity || '').toLowerCase();
        const hay = `${issue.file} ${issue.issue} ${issue.description || issue.explanation} ${issue.code} ${issue.suggestion}`.toLowerCase();
        const searchOk = query ? hay.includes(query) : true;
        const langOk = language && language !== 'all' ? lang === language : true;
        const sevOk = severity && severity !== 'all' ? sev.startsWith(severity) : true;
        return searchOk && langOk && sevOk;
    });
}

function filterFiles(files, { query, language, onlyIssues }) {
    return (files || []).filter(f => {
        const lang = (f.language || '').toLowerCase();
        const hay = `${f.file} ${f.language} ${f.status}`.toLowerCase();
        const searchOk = query ? hay.includes(query) : true;
        const langOk = language && language !== 'all' ? lang === language : true;
        const issuesOk = onlyIssues ? f.status !== 'clean' : true;
        return searchOk && langOk && issuesOk;
    });
}

function sortFiles(files, sortKey) {
    const copy = [...files];
    if (sortKey === 'name') {
        copy.sort((a,b) => a.file.localeCompare(b.file));
    } else if (sortKey === 'status') {
        const order = { issue: 0, unknown: 1, clean: 2 };
        copy.sort((a,b) => (order[a.status] ?? 1) - (order[b.status] ?? 1) || a.file.localeCompare(b.file));
    } else if (sortKey === 'severity') {
        // Approximate by mapping presence of any issue in explanations to a severity for that file if available
        if (cachedResults && cachedResults.explanations) {
            const fileMaxSeverity = {};
            const rank = { critical: 0, high: 1, medium: 2, low: 3, '': 4 };
            cachedResults.explanations.forEach(ex => {
                const sev = (ex.severity || '').toLowerCase();
                const key = ex.file;
                const current = fileMaxSeverity[key];
                const r = rank[sev] ?? 4;
                fileMaxSeverity[key] = current == null ? r : Math.min(current, r);
            });
            copy.sort((a,b) => (fileMaxSeverity[a.file] ?? 4) - (fileMaxSeverity[b.file] ?? 4) || a.file.localeCompare(b.file));
        }
    }
    return copy;
}

function createIssueTypeChart(issues, colors) {
    const ctx = document.getElementById('issueTypeChart');
    if (!ctx) return;
    
    // Count issue types
    const issueTypes = {};
    issues.forEach(issue => {
        const type = issue.issue || 'Unknown';
        issueTypes[type] = (issueTypes[type] || 0) + 1;
    });
    
    const labels = Object.keys(issueTypes);
    const data = Object.values(issueTypes);
    
    if (charts.issueType) {
        charts.issueType.destroy();
    }
    
    charts.issueType = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: labels,
            datasets: [{
                data: data,
                backgroundColor: colors.primary.slice(0, labels.length),
                borderWidth: 2,
                borderColor: colors.background
            }]
        },
        options: {
            ...chartConfig,
            plugins: {
                ...chartConfig.plugins,
                legend: {
                    ...chartConfig.plugins.legend,
                    labels: {
                        ...chartConfig.plugins.legend.labels,
                        color: colors.text
                    }
                }
            }
        }
    });
}

function createLanguageChart(fileStatus, colors) {
    const ctx = document.getElementById('languageChart');
    if (!ctx) return;
    
    // Count files by language, excluding unknown/text buckets
    const languageCounts = {};
    fileStatus.forEach(file => {
        const langRaw = file.language || 'Unknown';
        const lang = langRaw.toLowerCase();
        if (lang === 'unknown' || lang === 'text') {
            return;
        }
        languageCounts[langRaw] = (languageCounts[langRaw] || 0) + 1;
    });
    
    const labels = Object.keys(languageCounts);
    const data = Object.values(languageCounts);
    
    if (charts.language) {
        charts.language.destroy();
    }
    
    charts.language = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: labels,
            datasets: [{
                label: 'Files',
                data: data,
                backgroundColor: colors.primary.slice(0, labels.length),
                borderColor: colors.primary.slice(0, labels.length),
                borderWidth: 1
            }]
        },
        options: {
            ...chartConfig,
            scales: {
                y: {
                    beginAtZero: true,
                    ticks: {
                        color: colors.text
                    },
                    grid: {
                        color: colors.text + '20'
                    }
                },
                x: {
                    ticks: {
                        color: colors.text
                    },
                    grid: {
                        color: colors.text + '20'
                    }
                }
            },
            plugins: {
                ...chartConfig.plugins,
                legend: {
                    ...chartConfig.plugins.legend,
                    labels: {
                        ...chartConfig.plugins.legend.labels,
                        color: colors.text
                    }
                }
            }
        }
    });
}

function createSeverityChart(issues, colors) {
    const ctx = document.getElementById('severityChart');
    if (!ctx) return;
    
    // Categorize issues by provided severity (fallback to heuristic)
    const severityCounts = { 'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0 };
    const normalize = (value) => {
        if (!value || typeof value !== 'string') return null;
        const v = value.trim().toLowerCase();
        if (v.startsWith('crit')) return 'Critical';
        if (v.startsWith('hi')) return 'High';
        if (v.startsWith('med')) return 'Medium';
        if (v.startsWith('lo')) return 'Low';
        return null;
    };
    const heuristicBucket = (issueType) => {
        const t = (issueType || '').toLowerCase();
        if (t.includes('sql injection') || t.includes('xss') || t.includes('rce')) return 'Critical';
        if (t.includes('hardcoded') || t.includes('password')) return 'High';
        if (t.includes('deprecated') || t.includes('weak')) return 'Medium';
        return 'Low';
    };
    issues.forEach(issue => {
        const sev = normalize(issue.severity) || heuristicBucket(issue.issue);
        severityCounts[sev]++;
    });
    
    const labels = Object.keys(severityCounts);
    const data = Object.values(severityCounts);
    const severityColors = ['#f5576c', '#f093fb', '#4facfe', '#43e97b'];
    
    if (charts.severity) {
        charts.severity.destroy();
    }
    
    charts.severity = new Chart(ctx, {
        type: 'pie',
        data: {
            labels: labels,
            datasets: [{
                data: data,
                backgroundColor: severityColors,
                borderWidth: 2,
                borderColor: colors.background
            }]
        },
        options: {
            ...chartConfig,
            plugins: {
                ...chartConfig.plugins,
                legend: {
                    ...chartConfig.plugins.legend,
                    labels: {
                        ...chartConfig.plugins.legend.labels,
                        color: colors.text
                    }
                }
            }
        }
    });
}

function createFileStatusChart(fileStatus, colors) {
    const ctx = document.getElementById('fileStatusChart');
    if (!ctx) return;
    
    const cleanFiles = fileStatus.filter(f => f.status === 'clean').length;
    const filesWithIssues = fileStatus.length - cleanFiles;
    
    if (charts.fileStatus) {
        charts.fileStatus.destroy();
    }
    
    charts.fileStatus = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: ['Clean Files', 'Files with Issues'],
            datasets: [{
                data: [cleanFiles, filesWithIssues],
                backgroundColor: ['#43e97b', '#f5576c'],
                borderWidth: 2,
                borderColor: colors.background
            }]
        },
        options: {
            ...chartConfig,
            plugins: {
                ...chartConfig.plugins,
                legend: {
                    ...chartConfig.plugins.legend,
                    labels: {
                        ...chartConfig.plugins.legend.labels,
                        color: colors.text
                    }
                }
            }
        }
    });
}

function displayIssues(issues) {
    const issuesList = document.getElementById('issuesList');
    
    if (issues.length === 0) {
        issuesList.innerHTML = `
            <div class="no-issues" data-aos="fade-up">
                <i class="fas fa-check-circle"></i>
                <h3>No Security Issues Found!</h3>
                <p>Your code appears to be secure. Great job!</p>
            </div>
        `;
        return;
    }
    
    issuesList.innerHTML = issues.map((issue, index) => `
        <div class="issue-card" data-aos="fade-up" data-aos-delay="${index * 100}">
            <div class="issue-header">
                <div class="issue-file">
                    <i class="fas fa-file-code"></i>
                    <span>${escapeHtml(issue.file)}</span>
                    <span class="line-number">Line ${issue.line}</span>
                </div>
                <div class="issue-type">
                    <span class="issue-badge severity-${issue.severity}">${escapeHtml(issue.issue)}</span>
                    <span class="severity-badge">${issue.severity.toUpperCase()}</span>
                </div>
            </div>
            
            <div class="issue-content">
                <div class="issue-description">
                    <h4><i class="fas fa-info-circle"></i> Issue Description</h4>
                    <p>${escapeHtml(issue.description || issue.explanation)}</p>
                    ${issue.cwe ? `<p class="cwe-info"><strong>CWE:</strong> ${issue.cwe}</p>` : ''}
                </div>
                
                <div class="issue-code">
                    <h4><i class="fas fa-code"></i> Problematic Code (Line ${issue.line})</h4>
                    <div class="code-block">
                        <pre><code class="language-${getLanguageFromFile(issue.file)}">${escapeHtml(issue.code)}</code></pre>
                    </div>
                    ${issue.exact_match && issue.exact_match !== issue.code ? `
                        <div class="exact-match">
                            <strong>Exact Match:</strong>
                            <code>${escapeHtml(issue.exact_match)}</code>
                        </div>
                    ` : ''}
                </div>
                
                <div class="issue-solution">
                    <h4><i class="fas fa-lightbulb"></i> Recommended Solution</h4>
                    <p class="solution-text">${escapeHtml(issue.solution)}</p>
                    
                    ${issue.example_bad && issue.example_good ? `
                        <div class="code-examples">
                            <div class="example-bad">
                                <h5><i class="fas fa-times-circle"></i> Bad Example</h5>
                                <pre><code class="language-${getLanguageFromFile(issue.file)}">${escapeHtml(issue.example_bad)}</code></pre>
                            </div>
                            <div class="example-good">
                                <h5><i class="fas fa-check-circle"></i> Good Example</h5>
                                <pre><code class="language-${getLanguageFromFile(issue.file)}">${escapeHtml(issue.example_good)}</code></pre>
                            </div>
                        </div>
                    ` : ''}
                </div>
                
                ${issue.context && issue.context.length > 0 ? `
                    <div class="issue-context">
                        <h4><i class="fas fa-list"></i> Code Context</h4>
                        <div class="context-lines">
                            ${issue.context.map((line, i) => `
                                <div class="context-line ${i === Math.floor(issue.context.length / 2) ? 'highlight' : ''}">
                                    <span class="line-num">${issue.line - Math.floor(issue.context.length / 2) + i}</span>
                                    <code>${escapeHtml(line)}</code>
                                </div>
                            `).join('')}
                        </div>
                    </div>
                ` : ''}
            </div>
        </div>
    `).join('');
    
    // Trigger syntax highlighting after content is loaded
    if (typeof Prism !== 'undefined') {
        Prism.highlightAll();
    }
    
    // Add staggered entrance animations
    setTimeout(() => {
        document.querySelectorAll('.issue-card').forEach((card, index) => {
            setTimeout(() => {
                card.style.opacity = '1';
                card.style.transform = 'translateY(0)';
            }, index * 150);
        });
    }, 100);
}

function displayFiles(files) {
    const filesList = document.getElementById('filesList');
    
    filesList.innerHTML = files.map(file => {
        const languageIcon = getLanguageIcon(file.language);
        
        return `
            <div class="file-card ${file.status}">
                <div class="file-icon">
                    ${languageIcon}
                </div>
                <div class="file-info">
                    <div class="file-name">${escapeHtml(file.file)}</div>
                    <div class="file-language">${escapeHtml(file.language)}</div>
                </div>
                <div class="file-status">
                    ${file.status === 'clean' ? 
                        '<i class="fas fa-check-circle"></i><span>Clean</span>' : 
                        '<i class="fas fa-exclamation-triangle"></i><span>Issues</span>'
                    }
                </div>
            </div>
        `;
    }).join('');
}

function displaySummary(results) {
    const summaryContent = document.getElementById('summaryContent');
    
    const languages = results.languages.join(', ');
    const totalFiles = results.file_status.length;
    const cleanFiles = results.file_status.filter(f => f.status === 'clean').length;
    const issuesFound = totalFiles - cleanFiles; // files with issues
    
    summaryContent.innerHTML = `
        <div class="summary-info">
            <h4><i class="fas fa-info-circle"></i> Scan Summary</h4>
            <div class="summary-details">
                <p><strong>Repository:</strong> ${escapeHtml(results.repo_path)}</p>
                <p><strong>Languages Detected:</strong> ${escapeHtml(languages)}</p>
                <p><strong>Total Files Scanned:</strong> ${totalFiles}</p>
                <p><strong>Security Issues Found:</strong> ${issuesFound}</p>
                <p><strong>Clean Files:</strong> ${cleanFiles}</p>
                <p><strong>Scan Completed:</strong> ${new Date(results.completed_at).toLocaleString()}</p>
            </div>
        </div>
        
        ${issuesFound > 0 ? `
            <div class="summary-recommendations">
                <h4><i class="fas fa-lightbulb"></i> Recommendations</h4>
                <ul>
                    <li>Review all identified security issues</li>
                    <li>Apply the suggested fixes</li>
                    <li>Consider running additional security tests</li>
                    <li>Implement secure coding practices</li>
                </ul>
            </div>
        ` : `
            <div class="summary-success">
                <h4><i class="fas fa-check-circle"></i> Great Job!</h4>
                <p>No security issues were found in your code. Keep up the good work!</p>
            </div>
        `}
    `;
}

function getLanguageIcon(language) {
    const icons = {
        'python': '<i class="fab fa-python"></i>',
        'javascript': '<i class="fab fa-js-square"></i>',
        'java': '<i class="fab fa-java"></i>',
        'html': '<i class="fab fa-html5"></i>',
        'c': '<i class="fas fa-code"></i>',
        'css': '<i class="fab fa-css3-alt"></i>',
        'php': '<i class="fab fa-php"></i>',
        'ruby': '<i class="fas fa-gem"></i>',
        'go': '<i class="fas fa-code"></i>',
        'rust': '<i class="fas fa-code"></i>',
        'typescript': '<i class="fab fa-js-square"></i>',
        'default': '<i class="fas fa-file"></i>'
    };
    
    return icons[language.toLowerCase()] || icons.default;
}

function getLanguageFromFile(filename) {
    if (filename.endsWith('.py')) {
        return 'python';
    } else if (filename.endsWith('.js')) {
        return 'javascript';
    } else if (filename.endsWith('.java')) {
        return 'java';
    } else if (filename.endsWith('.html')) {
        return 'html';
    } else if (filename.endsWith('.css')) {
        return 'css';
    } else if (filename.endsWith('.c')) {
        return 'c';
    } else if (filename.endsWith('.cpp') || filename.endsWith('.cc')) {
        return 'cpp';
    } else if (filename.endsWith('.php')) {
        return 'php';
    } else if (filename.endsWith('.rb')) {
        return 'ruby';
    } else if (filename.endsWith('.go')) {
        return 'go';
    } else if (filename.endsWith('.rs')) {
        return 'rust';
    } else if (filename.endsWith('.ts')) {
        return 'typescript';
    } else {
        return 'text';
    }
}

// Tab functionality
function showTab(event, tabName) {
    // Hide all tab panels
    document.querySelectorAll('.tab-panel').forEach(panel => {
        panel.classList.remove('active');
    });
    
    // Remove active class from all tab buttons
    document.querySelectorAll('.tab-button').forEach(button => {
        button.classList.remove('active');
    });
    
    // Show selected tab panel
    document.getElementById(tabName + 'Tab').classList.add('active');
    
    // Add active class to clicked button
    if (event && event.currentTarget) {
        event.currentTarget.classList.add('active');
    } else if (event && event.target) {
        event.target.classList.add('active');
    }
}

// Utility functions
function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

function showError(message) {
    // Create a simple error notification
    const errorDiv = document.createElement('div');
    errorDiv.className = 'error-notification';
    errorDiv.innerHTML = `
        <div style="background: #f5576c; color: white; padding: 15px; border-radius: 8px; margin: 20px 0; display: flex; align-items: center; gap: 10px;">
            <i class="fas fa-exclamation-triangle"></i>
            <span>${escapeHtml(message)}</span>
        </div>
    `;
    
    // Insert at the top of the main content
    const mainContent = document.querySelector('.main-content');
    mainContent.insertBefore(errorDiv, mainContent.firstChild);
    
    // Remove after 5 seconds
    setTimeout(() => {
        errorDiv.remove();
    }, 5000);
}

function startNewScan() {
    // Reset the forms and hide results
    scanForm.reset();
    uploadForm.reset();
    resultsSection.classList.add('hidden');
    progressSection.classList.add('hidden');
    
    // Reset file upload display
    if (fileUploadWrapper) {
        fileUploadWrapper.classList.remove('has-file');
        const fileNameDisplay = document.querySelector('.file-name-display');
        if (fileNameDisplay) {
            fileNameDisplay.remove();
        }
        const fileUploadLabel = document.querySelector('.file-upload-label');
        const fileUploadInfo = document.querySelector('.file-upload-info');
        if (fileUploadLabel && fileUploadInfo) {
            fileUploadLabel.textContent = 'Choose file or drag & drop';
            fileUploadInfo.textContent = 'Supports single files and zip archives (max 50MB)';
        }
    }
    
    // Clear any existing scan data
    currentScanId = null;
    if (statusInterval) {
        clearInterval(statusInterval);
    }
    
    // Scroll to top
    window.scrollTo({ top: 0, behavior: 'smooth' });
}

function downloadReport() {
    if (currentScanId) {
        window.open(`/results/${currentScanId}/download.xlsx`, '_blank');
    }
}

async function loadExistingScan(scanId) {
    try {
        const response = await fetch(`/results/${scanId}`);
        const results = await response.json();
        
        if (response.ok) {
            currentScanId = scanId;
            displayResults(results);
            showResults();
        } else {
            console.error('Failed to load existing scan');
        }
    } catch (error) {
        console.error('Error loading existing scan:', error);
    }
}
