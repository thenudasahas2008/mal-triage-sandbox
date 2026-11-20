import pytest
import struct
import tempfile
import os
from maltriage.entropy import calculate_byte_entropy
from maltriage.heuristics import HeuristicEngine
from maltriage.pe_parser import StaticPEInspector

def test_entropy_pure():
    # Pure zero bytes should have 0.0 entropy
    zero_bytes = b"\x00" * 1000
    assert calculate_byte_entropy(zero_bytes) == 0.0

    # High randomness data
    random_bytes = bytes(range(256)) * 4
    ent = calculate_byte_entropy(random_bytes)
    assert ent >= 7.9

def test_heuristic_api_detection():
    payload = b"Some random string with VirtualAllocEx and WriteProcessMemory calls."
    indicators = HeuristicEngine.inspect_strings(payload)
    assert len(indicators) == 2
    cats = [i.category for i in indicators]
    assert "INJECTION" in cats

def test_pe_inspector_on_synthetic_pe():
    # Build minimal synthetic PE binary
    with tempfile.NamedTemporaryFile(delete=False, suffix=".exe") as f:
        # DOS header: MZ followed by padding, e_lfanew at 0x3C pointing to 0x80
        dos_hdr = bytearray(b"MZ" + b"\x00" * 58)
        dos_hdr.extend(struct.pack("<I", 0x80))
        # pad to 0x80
        dos_hdr.extend(b"\x00" * (0x80 - len(dos_hdr)))
        # PE Signature
        pe_sig = b"PE\x00\x00"
        # COFF File Header: machine=AMD64 (0x8664), num_sections=1, opt_hdr_size=0
        coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0, 0x0102)
        # Section Header: name=".text\0\0\0", v_size=0x100, v_addr=0x1000, raw_size=64, raw_ptr=0xC0, flags=0x60000020
        sec = struct.pack("<8sIIIIIIHHI", b".text\x00\x00\x00", 0x100, 0x1000, 64, 0xC0, 0, 0, 0, 0, 0x60000020)
        # Section Data with VirtualAllocEx string
        sec_data = b"Code containing VirtualAllocEx injected string"
        sec_data = sec_data.ljust(64, b"\x90")

        f.write(dos_hdr + pe_sig + coff + sec + sec_data)
        temp_path = f.name

    try:
        report = StaticPEInspector.inspect_file(temp_path)
        assert report.is_valid_pe is True
        assert "AMD64" in report.machine_type
        assert len(report.sections) == 1
        assert report.sections[0].name == ".text"
        assert report.threat_score >= 35
        assert any("VirtualAllocEx" in ind.evidence for ind in report.indicators)
    finally:
        if os.path.exists(temp_path):
            os.remove(temp_path)
