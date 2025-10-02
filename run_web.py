#!/usr/bin/env python3
"""
Code Security Auto-Fixer Web Interface
Startup script for the Flask web application
"""

import os
import sys
from app import app

def main():
    """Main entry point for the web application"""
    print("🔒 Code Security Auto-Fixer Web Interface")
    print("=" * 50)
    print("Starting web server...")
    print("Access the application at: http://localhost:5000")
    print("Press Ctrl+C to stop the server")
    print("=" * 50)
    
    # Create reports directory if it doesn't exist
    os.makedirs("reports", exist_ok=True)
    
    # Run the Flask application (disable reloader to preserve in-memory state)
    app.run(debug=True, use_reloader=False, host='0.0.0.0', port=5000)

if __name__ == '__main__':
    main()

