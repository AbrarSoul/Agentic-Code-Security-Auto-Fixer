#!/usr/bin/env python3
"""
Debug upload test
"""

import requests
import time

def test_upload_with_debug():
    """Test upload and monitor debug output"""
    
    test_file = "test_simple.py"
    url = "http://localhost:5000/upload"
    
    try:
        with open(test_file, 'rb') as f:
            files = {'file': (test_file, f, 'text/x-python')}
            response = requests.post(url, files=files)
        
        if response.status_code == 200:
            data = response.json()
            scan_id = data.get('scan_id')
            print(f"✅ Upload successful! Scan ID: {scan_id}")
            
            # Monitor status for a few seconds
            for i in range(10):
                status_url = f"http://localhost:5000/status/{scan_id}"
                try:
                    status_response = requests.get(status_url)
                    if status_response.status_code == 200:
                        status = status_response.json()
                        print(f"Status: {status.get('status')} - {status.get('current_step')} ({status.get('progress')}%)")
                        
                        if status.get('status') in ['completed', 'error']:
                            break
                    else:
                        print(f"Status request failed: {status_response.status_code}")
                except Exception as e:
                    print(f"Status request error: {e}")
                
                time.sleep(1)
            
            return True
        else:
            print(f"❌ Upload failed: {response.status_code} - {response.text}")
            return False
            
    except Exception as e:
        print(f"❌ Error: {e}")
        return False

if __name__ == "__main__":
    print("🔍 Testing upload with debug...")
    test_upload_with_debug()

