"""
Module: src.database.session
SQLAlchemy engine, session factory, and database initialization for APKDefender.
"""

import os
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, Session
from src.database.models import Base

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///data/apkdefender.db")

# Ensure SQLite parent directory exists
if DATABASE_URL.startswith("sqlite:///"):
    db_relative = DATABASE_URL.replace("sqlite:///", "")
    db_dir = os.path.dirname(db_relative)
    if db_dir and not os.path.exists(db_dir):
        os.makedirs(db_dir, exist_ok=True)

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {},
    pool_pre_ping=True
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def init_db():
    """Creates database tables if they do not already exist."""
    Base.metadata.create_all(bind=engine)


def get_db():
    """Generator dependency for FastAPI endpoints."""
    db: Session = SessionLocal()
    try:
        yield db
    finally:
        db.close()
