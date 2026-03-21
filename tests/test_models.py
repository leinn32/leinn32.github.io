"""Tests for SQLAlchemy models."""

from burp_report.db.models import Finding, Project, RequestResponse


def test_create_project(db_session):
    """Test creating a project."""
    project = Project(name="Test Project", client_name="Test Client")
    db_session.add(project)
    db_session.commit()

    result = db_session.query(Project).first()
    assert result.name == "Test Project"
    assert result.client_name == "Test Client"
    assert result.total_findings == 0
    assert result.severity_counts == {"High": 0, "Medium": 0, "Low": 0, "Information": 0}


def test_create_finding(db_session):
    """Test creating a finding linked to a project."""
    project = Project(name="Test", client_name="Client")
    db_session.add(project)
    db_session.flush()

    finding = Finding(
        project_id=project.id,
        name="SQL Injection",
        severity="High",
        confidence="Certain",
        host="https://example.com",
        path="/login",
    )
    db_session.add(finding)
    db_session.commit()

    result = db_session.query(Finding).first()
    assert result.name == "SQL Injection"
    assert result.severity == "High"
    assert result.severity_color == "danger"
    assert result.severity_rank == 0
    assert result.project.name == "Test"


def test_severity_counts(db_session):
    """Test project severity count property."""
    project = Project(name="Test", client_name="Client")
    db_session.add(project)
    db_session.flush()

    for severity in ["High", "High", "Medium", "Low", "Information"]:
        db_session.add(
            Finding(
                project_id=project.id,
                name=f"{severity} finding",
                severity=severity,
                host="https://example.com",
            )
        )
    db_session.commit()

    assert project.total_findings == 5
    counts = project.severity_counts
    assert counts["High"] == 2
    assert counts["Medium"] == 1
    assert counts["Low"] == 1
    assert counts["Information"] == 1


def test_request_response(db_session):
    """Test request/response linked to a finding."""
    project = Project(name="Test", client_name="Client")
    db_session.add(project)
    db_session.flush()

    finding = Finding(
        project_id=project.id,
        name="XSS",
        severity="High",
        host="https://example.com",
    )
    db_session.add(finding)
    db_session.flush()

    rr = RequestResponse(
        finding_id=finding.id,
        request_method="GET",
        request="GET /search?q=<script> HTTP/1.1",
        response="HTTP/1.1 200 OK",
    )
    db_session.add(rr)
    db_session.commit()

    assert len(finding.request_responses) == 1
    assert finding.request_responses[0].request_method == "GET"


def test_cascade_delete(db_session):
    """Test that deleting a project cascades to findings and request/responses."""
    project = Project(name="Test", client_name="Client")
    db_session.add(project)
    db_session.flush()

    finding = Finding(
        project_id=project.id,
        name="Test",
        severity="Low",
        host="https://example.com",
    )
    db_session.add(finding)
    db_session.flush()

    rr = RequestResponse(finding_id=finding.id, request="test", response="test")
    db_session.add(rr)
    db_session.commit()

    db_session.delete(project)
    db_session.commit()

    assert db_session.query(Project).count() == 0
    assert db_session.query(Finding).count() == 0
    assert db_session.query(RequestResponse).count() == 0


def test_finding_severity_ordering(db_session):
    """Test that findings can be sorted by severity rank."""
    project = Project(name="Test", client_name="Client")
    db_session.add(project)
    db_session.flush()

    for sev in ["Information", "High", "Low", "Medium"]:
        db_session.add(
            Finding(
                project_id=project.id,
                name=f"{sev} finding",
                severity=sev,
                host="https://example.com",
            )
        )
    db_session.commit()

    findings = sorted(project.findings, key=lambda f: f.severity_rank)
    assert [f.severity for f in findings] == ["High", "Medium", "Low", "Information"]
