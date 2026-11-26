from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from backend.app.core.config import settings


pool_options = {}
if settings.profile == "cloud":
    pool_options = {
        "pool_size": 2,
        "max_overflow": 0,
        "pool_timeout": 5,
        "hide_parameters": True,
        "connect_args": {
            "connect_timeout": 5,
            "prepare_threshold": None,
        },
    }

engine = create_engine(settings.database_url, pool_pre_ping=True, **pool_options)

SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
)


class Base(DeclarativeBase):
    pass


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()