#!/usr/bin/env python3
# Malware Analysis Scan Script - Isaac, PGD Computer Science
import yara
import os
import sys
from datetime import datetime

RULES_FILE = "yara_rules.yar"
SAMPLE_FOLDER = "."  # Change to your sample folder

def load_yara_rules():
    with open(RULES_FILE, 'r') as f:
        rules = yara.compile(source=f.read())
    return rules

def scan_file(file_path, rules):
    try:
        matches = rules.match(file_path)
        if matches:
            print(f"MALWARE DETECTED: {file_path}")
            for match in matches:
                print(f"   Rule: {match.rule}")
                print(f"   Meta: {match.meta}")
        else:
            print(f"Clean: {file_path}")
    except Exception as e:
        print(f"Error scanning {file_path}: {e}")

def main():
    print(f"🔍 YARA Malware Scanner - Started at {datetime.now()}")
    rules = load_yara_rules()
    
    for filename in os.listdir(SAMPLE_FOLDER):
        if filename.endswith(('.exe', '.dll', '.scr')):
            file_path = os.path.join(SAMPLE_FOLDER, filename)
            scan_file(file_path, rules)
    
    print("Scan completed!")

if __name__ == "__main__":
    main()