# MalTriage Sandbox

Static file and Portable Executable (PE) binary analysis and malware triage suite.

## Features
- Pure Python PE header parser (MZ, PE signature, COFF Machine, section headers).
- Section-level Shannon entropy calculation to flag packed, obfuscated, or encrypted payloads.
- Heuristic detection of malicious Win32 API symbol references (Remote process injection, keylogging, anti-debugging evasion).
- Threat score computation with automated benign / suspicious / malicious verdict classification.

## Usage
```bash
pip install -e .
mal-triage sample.exe
mal-triage sample.exe --json
```
