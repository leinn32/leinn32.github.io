"""Database engine and session factory."""

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import burp_report.config as config
from burp_report.db.models import Base


def get_engine(db_url: str | None = None):
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    url = db_url or config.DATABASE_URL
    return create_engine(url, echo=False)


def init_db(engine=None):
    engine = engine or get_engine()
    Base.metadata.create_all(engine)
    return engine


def get_session_factory(engine=None):
    engine = engine or init_db()
    return sessionmaker(bind=engine)
