from typing import List, Optional, Dict
from pydantic import BaseModel, Field
from datetime import datetime, timezone

class PESection(BaseModel):
    name: str
    virtual_size: int
    raw_size: int
    entropy: float
    is_packed: bool = False

class MalwareIndicator(BaseModel):
    category: str  # "INJECTION", "EVASION", "PACKED", "PERSISTENCE"
    severity: str  # "CRITICAL", "HIGH", "MEDIUM"
    description: str
    evidence: str

class TriageReport(BaseModel):
    filename: str
    sha256: str
    filesize_bytes: int
    is_valid_pe: bool
    machine_type: str = "Unknown"
    sections: List[PESection] = Field(default_factory=list)
    suspicious_imports: List[MalwareIndicator] = Field(default_factory=list)
    indicators: List[MalwareIndicator] = Field(default_factory=list)
    threat_score: int = 0  # 0 to 100
    verdict: str = "BENIGN"  # "BENIGN", "SUSPICIOUS", "MALICIOUS"
    triaged_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
