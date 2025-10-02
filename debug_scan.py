#!/usr/bin/env python3
"""
Debug script to test the scan process
"""

import os
import tempfile
import shutil
from code_security_auto_fixer import language_detector, pattern_detector

def test_scan_process():
    """Test the scan process with a simple file"""
    
    # Create a temporary test file
    test_content = '''
# Test file with security issues
password = "admin123"  # Hardcoded password
query = f"SELECT * FROM users WHERE id = {user_id}"  # SQL injection
'''
    
    # Create temporary directory and file
    temp_dir = tempfile.mkdtemp()
    test_file = os.path.join(temp_dir, "test.py")
    
    try:
        with open(test_file, 'w') as f:
            f.write(test_content)
        
        print(f"Created test file: {test_file}")
        
        # Test language detection
        print("Testing language detection...")
        file_languages = language_detector.detect_per_file(temp_dir)
        print(f"Detected languages: {file_languages}")
        
        # Get unique languages
        languages = [
            lang for lang in sorted(set(file_languages.values()))
            if lang and lang.lower() not in {'unknown', 'text'}
        ]
        print(f"Unique languages: {languages}")
        
        # Test pattern detection
        print("Testing pattern detection...")
        findings = pattern_detector.scan(temp_dir, languages)
        print(f"Found {len(findings)} findings")
        
        # Test normalization
        print("Testing normalization...")
        prioritized = pattern_detector.normalize_and_prioritize(findings)
        print(f"Prioritized findings: {len(prioritized)}")
        
        # Test explanations
        print("Testing explanations...")
        explanations = pattern_detector.explain_and_suggest(prioritized, detailed=True)
        print(f"Explanations: {len(explanations)}")
        
        print("✅ Scan process test completed successfully!")
        return True
        
    except Exception as e:
        print(f"❌ Scan process test failed: {e}")
        import traceback
        traceback.print_exc()
        return False
        
    finally:
        # Clean up
        if os.path.exists(temp_dir):
            shutil.rmtree(temp_dir)
            print(f"Cleaned up: {temp_dir}")

if __name__ == "__main__":
    print("🔍 Testing scan process...")
    print("=" * 40)
    
    success = test_scan_process()
    
    print("=" * 40)
    if success:
        print("🎉 Scan process test passed!")
    else:
        print("💥 Scan process test failed!")

