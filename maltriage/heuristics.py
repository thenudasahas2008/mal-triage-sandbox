from typing import List, Tuple
from maltriage.models import MalwareIndicator

SUSPICIOUS_API_PATTERNS: List[Tuple[str, str, str, str]] = [
    ("VirtualAllocEx", "INJECTION", "CRITICAL", "Allocates memory inside remote address space"),
    ("WriteProcessMemory", "INJECTION", "CRITICAL", "Writes executable code into remote process"),
    ("CreateRemoteThread", "INJECTION", "CRITICAL", "Spawns execution thread inside remote process"),
    ("NtUnmapViewOfSection", "INJECTION", "CRITICAL", "Process hollowing / unmapping primitive"),
    ("QueueUserAPC", "INJECTION", "HIGH", "Early bird / asynchronous procedure call injection"),
    ("SetWindowsHookExA", "KEYLOGGING", "HIGH", "Global Windows hook for keystroke logging"),
    ("SetWindowsHookExW", "KEYLOGGING", "HIGH", "Global Windows hook for keystroke logging"),
    ("GetAsyncKeyState", "KEYLOGGING", "MEDIUM", "Polling keystroke states"),
    ("IsDebuggerPresent", "EVASION", "MEDIUM", "Anti-debugging defense evasion"),
    ("CheckRemoteDebuggerPresent", "EVASION", "MEDIUM", "Anti-debugging check via remote debugger port"),
    ("RegSetValueExA", "PERSISTENCE", "MEDIUM", "Modifies Windows Registry for auto-start persistence"),
    ("RegSetValueExW", "PERSISTENCE", "MEDIUM", "Modifies Windows Registry for auto-start persistence"),
]

class HeuristicEngine:
    @staticmethod
    def inspect_strings(raw_bytes: bytes) -> List[MalwareIndicator]:
        indicators: List[MalwareIndicator] = []
        text = raw_bytes.decode(errors="ignore")

        for api_name, category, severity, desc in SUSPICIOUS_API_PATTERNS:
            if api_name in text:
                indicators.append(MalwareIndicator(
                    category=category,
                    severity=severity,
                    description=desc,
                    evidence=f"API Symbol Reference: {api_name}"
                ))

        return indicators
