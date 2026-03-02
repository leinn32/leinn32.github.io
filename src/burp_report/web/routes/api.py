"""JSON API routes for Chart.js data and programmatic access."""

from collections import Counter

from fastapi import APIRouter, Depends, HTTPException

from burp_report.db.models import Finding, Project
from burp_report.db.session import get_session_factory

router = APIRouter()


def get_db():
    Session = get_session_factory()
    session = Session()
    try:
        yield session
    finally:
        session.close()


@router.get("/projects/{project_id}/stats")
def project_stats(project_id: int, db=Depends(get_db)):
    """Return project statistics as JSON for Chart.js."""
    project = db.get(Project, project_id)
    if project is None:
        raise HTTPException(status_code=404, detail="Project not found")

    findings = project.findings
    severity_counts = Counter(f.severity for f in findings)
    confidence_counts = Counter(f.confidence for f in findings)
    host_counts = Counter(f.host for f in findings)

    # Host breakdown by severity
    host_breakdown = []
    for host, count in host_counts.most_common(10):
        host_findings = [f for f in findings if f.host == host]
        host_breakdown.append({
            "host": host,
            "count": count,
            "high": sum(1 for f in host_findings if f.severity == "High"),
            "medium": sum(1 for f in host_findings if f.severity == "Medium"),
            "low": sum(1 for f in host_findings if f.severity == "Low"),
            "information": sum(1 for f in host_findings if f.severity == "Information"),
        })

    return {
        "total_findings": len(findings),
        "unique_hosts": len(host_counts),
        "severity_counts": {
            "High": severity_counts.get("High", 0),
            "Medium": severity_counts.get("Medium", 0),
            "Low": severity_counts.get("Low", 0),
            "Information": severity_counts.get("Information", 0),
        },
        "confidence_counts": {
            "Certain": confidence_counts.get("Certain", 0),
            "Firm": confidence_counts.get("Firm", 0),
            "Tentative": confidence_counts.get("Tentative", 0),
        },
        "host_breakdown": host_breakdown,
    }


@router.get("/projects")
def list_projects(db=Depends(get_db)):
    """List all projects as JSON."""
    projects = db.query(Project).all()
    return [
        {
            "id": p.id,
            "name": p.name,
            "client_name": p.client_name,
            "total_findings": p.total_findings,
            "severity_counts": p.severity_counts,
            "created_at": p.created_at.isoformat() if p.created_at else None,
        }
        for p in projects
    ]
