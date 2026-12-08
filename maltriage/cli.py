import argparse
import sys
import json
from maltriage.pe_parser import StaticPEInspector

def main():
    parser = argparse.ArgumentParser(
        description="MalTriage - Static File & Portable Executable (PE) Malware Inspector"
    )
    parser.add_argument("file", help="Path to binary executable or file to triage")
    parser.add_argument("--json", action="store_true", help="Output triage report in JSON format")
    args = parser.parse_args()

    report = StaticPEInspector.inspect_file(args.file)

    if args.json:
        print(report.model_dump_json(indent=2))
        return

    print("=" * 65)
    print("MALTRIAGE // STATIC BINARY ANALYSIS & TRIAGE DOSSIER")
    print("=" * 65)
    print(f"File:         {report.filename}")
    print(f"SHA-256:      {report.sha256}")
    print(f"Size:         {report.filesize_bytes} bytes")
    print(f"Valid PE:     {report.is_valid_pe}")
    print(f"Architecture: {report.machine_type}")
    print(f"Verdict:      [{report.verdict}] (Threat Score: {report.threat_score}/100)")
    print("-" * 65)

    if report.sections:
        print("\n[+] Portable Executable Sections:")
        for s in report.sections:
            packed_flag = " [PACKED/ENCRYPTED]" if s.is_packed else ""
            print(f"  - {s.name:<8} Size: {s.raw_size:<8} Entropy: {s.entropy:<5}{packed_flag}")

    if report.indicators:
        print("\n[!] Threat Indicators Identified:")
        for ind in report.indicators:
            print(f"  [{ind.severity}] ({ind.category}) {ind.description}")
            print(f"      Evidence: {ind.evidence}")
    else:
        print("\n[+] No suspicious indicators found.")

    print("=" * 65)

if __name__ == "__main__":
    main()
