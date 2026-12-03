"""SQLAlchemy 2.0 engine, session factory, and FastAPI DB dependency."""

from __future__ import annotations

from typing import Generator

from fastapi import Request
from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker


class Base(DeclarativeBase):
    """Declarative base for all ORM models."""


def create_db_engine(database_uri: str) -> Engine:
    """Create SQLAlchemy engine configured for PostgreSQL or SQLite fallback."""
    connect_args = {}
    if database_uri.startswith("sqlite"):
        connect_args["check_same_thread"] = False
    return create_engine(
        database_uri,
        pool_pre_ping=True,
        connect_args=connect_args,
        future=True,
    )


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Build session factory bound to the given engine."""
    return sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)


def get_db(request: Request) -> Generator[Session, None, None]:
    """FastAPI dependency yielding a scoped SQLAlchemy Session per request."""
    session_factory: sessionmaker[Session] = request.app.state.session_factory
    db = session_factory()
    try:
        yield db
    finally:
        db.close()
