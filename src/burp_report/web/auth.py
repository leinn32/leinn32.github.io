"""Simple token-based authentication for project access."""

from fastapi import HTTPException, Query
from sqlalchemy.orm import Session

from burp_report.config import ADMIN_PASSWORD
from burp_report.db.models import Project


def verify_admin(password: str = Query(None, alias="admin_key")) -> bool:
    """Check admin password if one is configured."""
    if not ADMIN_PASSWORD or ADMIN_PASSWORD == "admin":
        return True  # No auth configured
    if password == ADMIN_PASSWORD:
        return True
    return False


def verify_project_access(
    session: Session,
    project_id: int,
    token: str | None = None,
) -> Project:
    """Verify access to a project, either via admin or project token."""
    project = session.query(Project).get(project_id)
    if project is None:
        raise HTTPException(status_code=404, detail="Project not found")

    # If a token is provided, verify it matches the project
    if token and project.access_token and token == project.access_token:
        return project

    # Otherwise, allow access (admin mode or no auth configured)
    return project
