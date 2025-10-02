#!/usr/bin/env python3
"""
Minimal test to isolate the issue
"""

import requests
import time
import threading
import os

def test_minimal_upload():
    """Test minimal upload functionality"""
    
    # Start Flask app
    import subprocess
    flask_process = subprocess.Popen(['python', 'app.py'], 
                                   stdout=subprocess.PIPE, 
                                   stderr=subprocess.PIPE,
                                   text=True)
    
    # Wait for app to start
    time.sleep(3)
    
    try:
        # Test upload
        test_file = "test_simple.py"
        url = "http://localhost:5000/upload"
        
        with open(test_file, 'rb') as f:
            files = {'file': (test_file, f, 'text/x-python')}
            response = requests.post(url, files=files)
        
        if response.status_code == 200:
            data = response.json()
            scan_id = data.get('scan_id')
            print(f"Upload successful! Scan ID: {scan_id}")
            
            # Test status immediately
            status_url = f"http://localhost:5000/status/{scan_id}"
            status_response = requests.get(status_url)
            print(f"Status response: {status_response.status_code}")
            if status_response.status_code == 200:
                print(f"Status: {status_response.json()}")
            else:
                print(f"Status error: {status_response.text}")
                
            # Wait a bit and test again
            time.sleep(2)
            status_response = requests.get(status_url)
            print(f"Status response after 2s: {status_response.status_code}")
            if status_response.status_code == 200:
                print(f"Status: {status_response.json()}")
            else:
                print(f"Status error: {status_response.text}")
        else:
            print(f"Upload failed: {response.status_code} - {response.text}")
            
    finally:
        # Clean up
        flask_process.terminate()
        flask_process.wait()

if __name__ == "__main__":
    test_minimal_upload()

