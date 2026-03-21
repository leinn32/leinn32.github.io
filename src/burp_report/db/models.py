"""SQLAlchemy models for Burp report data."""

from datetime import date, datetime

from sqlalchemy import (
    Boolean,
    Column,
    Date,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import DeclarativeBase, relationship


class Base(DeclarativeBase):
    pass


class Project(Base):
    __tablename__ = "projects"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(255), nullable=False, unique=True)
    client_name = Column(String(255), nullable=False, default="")
    scope = Column(Text, default="")
    methodology = Column(Text, default="")
    start_date = Column(Date, nullable=True)
    end_date = Column(Date, nullable=True)
    access_token = Column(String(255), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    findings = relationship("Finding", back_populates="project", cascade="all, delete-orphan")

    @property
    def severity_counts(self) -> dict[str, int]:
        counts = {"High": 0, "Medium": 0, "Low": 0, "Information": 0}
        for f in self.findings:
            if f.severity in counts:
                counts[f.severity] += 1
        return counts

    @property
    def total_findings(self) -> int:
        return len(self.findings)


class Finding(Base):
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, autoincrement=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=False)
    serial_number = Column(String(50), default="")
    burp_type = Column(String(50), default="")
    name = Column(String(500), nullable=False)
    host = Column(String(500), default="")
    host_ip = Column(String(50), default="")
    path = Column(String(2000), default="")
    location = Column(String(2000), default="")
    severity = Column(String(20), nullable=False, default="Information")
    confidence = Column(String(20), default="")
    issue_background = Column(Text, default="")
    remediation_background = Column(Text, default="")
    issue_detail = Column(Text, default="")
    remediation_detail = Column(Text, default="")
    references = Column(Text, default="")
    vulnerability_classifications = Column(Text, default="")
    cwe = Column(String(20), default="")
    created_at = Column(DateTime, default=datetime.utcnow)

    project = relationship("Project", back_populates="findings")
    request_responses = relationship(
        "RequestResponse", back_populates="finding", cascade="all, delete-orphan"
    )

    SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2, "Information": 3}

    @property
    def severity_color(self) -> str:
        return {
            "High": "danger",
            "Medium": "warning",
            "Low": "info",
            "Information": "secondary",
        }.get(self.severity, "secondary")

    @property
    def severity_rank(self) -> int:
        return self.SEVERITY_ORDER.get(self.severity, 99)


class RequestResponse(Base):
    __tablename__ = "request_responses"

    id = Column(Integer, primary_key=True, autoincrement=True)
    finding_id = Column(Integer, ForeignKey("findings.id"), nullable=False)
    request_method = Column(String(10), default="")
    request = Column(Text, default="")
    response = Column(Text, default="")
    response_redirected = Column(Boolean, default=False)

    finding = relationship("Finding", back_populates="request_responses")
