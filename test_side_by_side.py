#!/usr/bin/env python3
"""
Test file to demonstrate side-by-side report format
"""

import os
import subprocess
import hashlib

# Command injection vulnerability
def run_command(user_input):
    # VULNERABLE: Using os.system with user input
    os.system(f"ls {user_input}")
    
    # VULNERABLE: subprocess with shell=True
    subprocess.run(f"echo {user_input}", shell=True)

# Hardcoded secret
api_key = "sk-1234567890abcdef"  # VULNERABLE: Hardcoded secret

# Weak crypto
def hash_password(password):
    # VULNERABLE: Using MD5
    return hashlib.md5(password.encode()).hexdigest()

# Code injection
def process_user_input(user_input):
    # VULNERABLE: Using eval
    result = eval(user_input)
    return result

if __name__ == "__main__":
    # Test the vulnerable functions
    username = input("Enter username: ")
    run_command(username)
    
    password = input("Enter password: ")
    hashed = hash_password(password)
    print(f"Hashed: {hashed}")
    
    user_code = input("Enter code to execute: ")
    result = process_user_input(user_code)
    print(f"Result: {result}")

