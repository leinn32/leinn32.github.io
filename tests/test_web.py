"""Tests for the FastAPI web dashboard."""

import pytest
from fastapi.testclient import TestClient

from burp_report.db.models import Base, Finding, Project
from burp_report.db.session import get_session_factory, init_db
from burp_report.web.app import create_app


@pytest.fixture
def app(tmp_db_path, monkeypatch):
    """Create a test app with a temporary database."""
    monkeypatch.setattr("burp_report.config.DATABASE_URL", f"sqlite:///{tmp_db_path}")
    monkeypatch.setattr("burp_report.config.DB_PATH", tmp_db_path)
    application = create_app()
    return application


@pytest.fixture
def client(app):
    return TestClient(app)


@pytest.fixture
def seeded_client(app, tmp_db_path):
    """Client with a pre-seeded project and findings."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    engine = create_engine(f"sqlite:///{tmp_db_path}")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    session = Session()

    project = Project(name="Test Project", client_name="Test Client", access_token="test-token")
    session.add(project)
    session.flush()

    for i, (name, sev) in enumerate([
        ("SQL Injection", "High"),
        ("XSS", "High"),
        ("CSRF", "Medium"),
        ("Missing Header", "Low"),
        ("Info Disclosure", "Information"),
    ]):
        session.add(Finding(
            project_id=project.id,
            serial_number=str(2000 + i),
            name=name,
            severity=sev,
            confidence="Certain",
            host="https://test.example.com",
            path=f"/path/{i}",
        ))
    session.commit()
    session.close()

    return TestClient(app)


def test_home_page(client):
    """Test that the home page loads."""
    response = client.get("/")
    assert response.status_code == 200
    assert "Projects" in response.text


def test_home_page_with_projects(seeded_client):
    """Test home page shows projects."""
    response = seeded_client.get("/")
    assert response.status_code == 200
    assert "Test Project" in response.text


def test_project_overview(seeded_client):
    """Test project overview page."""
    response = seeded_client.get("/project/1")
    assert response.status_code == 200
    assert "Test Project" in response.text
    assert "Test Client" in response.text


def test_findings_list(seeded_client):
    """Test findings list page."""
    response = seeded_client.get("/project/1/findings")
    assert response.status_code == 200
    assert "SQL Injection" in response.text
    assert "XSS" in response.text


def test_findings_filter_by_severity(seeded_client):
    """Test filtering findings by severity."""
    response = seeded_client.get("/project/1/findings?severity=High")
    assert response.status_code == 200
    assert "SQL Injection" in response.text
    assert "CSRF" not in response.text


def test_finding_detail(seeded_client):
    """Test individual finding detail page."""
    response = seeded_client.get("/project/1/finding/1")
    assert response.status_code == 200
    assert "SQL Injection" in response.text


def test_project_not_found(client):
    """Test 404 for non-existent project."""
    response = client.get("/project/999")
    assert response.status_code == 404


def test_finding_not_found(seeded_client):
    """Test 404 for non-existent finding."""
    response = seeded_client.get("/project/1/finding/999")
    assert response.status_code == 404


def test_api_project_stats(seeded_client):
    """Test the JSON API stats endpoint."""
    response = seeded_client.get("/api/projects/1/stats")
    assert response.status_code == 200
    data = response.json()
    assert data["total_findings"] == 5
    assert data["severity_counts"]["High"] == 2
    assert data["severity_counts"]["Medium"] == 1


def test_api_list_projects(seeded_client):
    """Test the JSON API projects list."""
    response = seeded_client.get("/api/projects")
    assert response.status_code == 200
    data = response.json()
    assert len(data) == 1
    assert data[0]["name"] == "Test Project"
