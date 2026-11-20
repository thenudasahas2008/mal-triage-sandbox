import struct
import hashlib
import os
from typing import Optional
from maltriage.models import TriageReport, PESection, MalwareIndicator
from maltriage.entropy import calculate_byte_entropy
from maltriage.heuristics import HeuristicEngine

MACHINE_MAP = {
    0x014c: "Intel 386 (x86)",
    0x8664: "AMD64 (x64)",
    0x0200: "Intel Itanium",
    0xaa64: "ARM64"
}

class StaticPEInspector:
    @staticmethod
    def inspect_file(filepath: str) -> TriageReport:
        if not os.path.exists(filepath):
            raise FileNotFoundError(f"File not found: {filepath}")

        with open(filepath, "rb") as f:
            data = f.read()

        sha256 = hashlib.sha256(data).hexdigest()
        filesize = len(data)
        filename = os.path.basename(filepath)

        # Check DOS header
        if len(data) < 64 or data[:2] != b"MZ":
            return TriageReport(
                filename=filename,
                sha256=sha256,
                filesize_bytes=filesize,
                is_valid_pe=False,
                threat_score=0,
                verdict="BENIGN"
            )

        # Get e_lfanew (PE header offset) at 0x3C
        pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
        if pe_offset + 24 > len(data) or data[pe_offset:pe_offset+4] != b"PE\x00\x00":
            return TriageReport(
                filename=filename,
                sha256=sha256,
                filesize_bytes=filesize,
                is_valid_pe=False,
                threat_score=0,
                verdict="BENIGN"
            )

        # COFF File Header
        coff_offset = pe_offset + 4
        machine_raw, num_sections = struct.unpack_from("<HH", data, coff_offset)
        machine = MACHINE_MAP.get(machine_raw, f"Unknown (0x{machine_raw:04x})")
        opt_hdr_size = struct.unpack_from("<H", data, coff_offset + 16)[0]

        # Section Headers
        sections_offset = coff_offset + 20 + opt_hdr_size
        sections = []
        indicators: list[MalwareIndicator] = []

        for i in range(num_sections):
            sec_header = sections_offset + (i * 40)
            if sec_header + 40 > len(data):
                break
            sec_name = data[sec_header:sec_header+8].split(b"\x00")[0].decode(errors="ignore")
            v_size, v_addr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, sec_header + 8)

            sec_data = data[raw_ptr:raw_ptr+raw_size] if raw_ptr + raw_size <= len(data) else b""
            sec_entropy = calculate_byte_entropy(sec_data)
            is_packed = sec_entropy >= 7.0

            if is_packed:
                indicators.append(MalwareIndicator(
                    category="PACKED",
                    severity="HIGH",
                    description=f"High entropy section ({sec_entropy}) indicates packing or encryption",
                    evidence=f"Section {sec_name}"
                ))

            sections.append(PESection(
                name=sec_name,
                virtual_size=v_size,
                raw_size=raw_size,
                entropy=sec_entropy,
                is_packed=is_packed
            ))

        # Check heuristics for injection/evasion strings
        heuristic_indicators = HeuristicEngine.inspect_strings(data)
        indicators.extend(heuristic_indicators)

        # Compute composite threat score
        score = 0
        for ind in indicators:
            if ind.severity == "CRITICAL":
                score += 35
            elif ind.severity == "HIGH":
                score += 20
            elif ind.severity == "MEDIUM":
                score += 10
        score = min(score, 100)

        if score >= 60:
            verdict = "MALICIOUS"
        elif score >= 25:
            verdict = "SUSPICIOUS"
        else:
            verdict = "BENIGN"

        return TriageReport(
            filename=filename,
            sha256=sha256,
            filesize_bytes=filesize,
            is_valid_pe=True,
            machine_type=machine,
            sections=sections,
            indicators=indicators,
            threat_score=score,
            verdict=verdict
        )
