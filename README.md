# MalTriage — Static File & Portable Executable (PE) Binary Malware Inspector

[![Malware: Static Analysis](https://img.shields.io/badge/Security-Static%20Binary%20Analysis-red.svg)](#)
[![Python: 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](#)

MalTriage is a static binary analysis and malware triage suite designed for security analysts, incident responders, and threat hunters. It inspects Windows Portable Executable (PE) binaries without execution to identify packing, process injection primitives, and evasion techniques.

---

## Core Capabilities

- **Pure Python PE Parser**: Parses DOS headers (`MZ`), PE signatures (`PE\0\0`), COFF headers, Machine architectures (x86, AMD64, ARM64), and Section headers without requiring external C libraries.
- **Section Entropy Analysis**: Computes Shannon byte entropy ($H$) across individual sections (`.text`, `.rdata`, `.data`, `.rsrc`). Flags packed or encrypted payloads when entropy exceeds $7.0$.
- **Heuristic Win32 API Symbol Scanner**:
  - **Process Injection & Hollowing**: `VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`, `NtUnmapViewOfSection`.
  - **Keylogging & Input Sniffing**: `SetWindowsHookExA`, `SetWindowsHookExW`, `GetAsyncKeyState`.
  - **Anti-Debugging Defense Evasion**: `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`.
  - **Persistence**: Registry auto-start modifications (`RegSetValueEx`).
- **Composite Threat Scoring**: Computes a 0–100 risk score and classifies binaries into `BENIGN`, `SUSPICIOUS`, or `MALICIOUS` verdicts.

---

## Installation & Setup

```bash
# Clone the repository
git clone https://github.com/thenudasahas2008/mal-triage-sandbox.git
cd mal-triage-sandbox

# Install dependencies and local CLI
pip install -e .
```

---

## CLI Usage

### 1. Perform Static Binary Triage
```bash
# Triage a binary executable
mal-triage suspicious_file.exe
```

### 2. Export Structured JSON Dossier
```bash
mal-triage suspicious_file.exe --json > malware_report.json
```

---

## Automated Verification & Testing

```bash
# Run pytest verification suite (3 test cases including synthetic PE binary generation)
pytest -v tests
```

---

## Repository Structure

```
mal-triage-sandbox/
├── maltriage/
│   ├── pe_parser.py     # Binary header parser and section extractor
│   ├── entropy.py       # Shannon byte entropy calculator
│   ├── heuristics.py    # Win32 suspicious API signature detector
│   ├── models.py        # Pydantic models for triage dossiers and indicators
│   └── cli.py           # Command-line interface
└── tests/               # Pytest test cases
```
