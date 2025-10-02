#!/usr/bin/env python3
"""
Direct test of the status endpoint
"""

import requests
import time

def test_direct_status():
    """Test status endpoint directly"""
    
    # Start Flask app
    import subprocess
    flask_process = subprocess.Popen(['python', 'app.py'], 
                                   stdout=subprocess.PIPE, 
                                   stderr=subprocess.PIPE,
                                   text=True)
    
    # Wait for app to start
    time.sleep(3)
    
    try:
        # Test status endpoint with a fake scan_id
        fake_scan_id = "scan_1234567890"
        status_url = f"http://localhost:5000/status/{fake_scan_id}"
        status_response = requests.get(status_url)
        print(f"Status response for fake ID: {status_response.status_code}")
        print(f"Response: {status_response.text}")
        
        # Now test upload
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
            print(f"Response: {status_response.text}")
            
        else:
            print(f"Upload failed: {response.status_code} - {response.text}")
            
    finally:
        # Clean up
        flask_process.terminate()
        flask_process.wait()

if __name__ == "__main__":
    test_direct_status()

