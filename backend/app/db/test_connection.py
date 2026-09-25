from sqlalchemy import text

from backend.app.db.session import engine


def main():
    with engine.connect() as connection:
        result = connection.execute(text("SELECT 1"))
        print("Database connection successful!")
        print("Result:", result.scalar())


if __name__ == "__main__":
    main()