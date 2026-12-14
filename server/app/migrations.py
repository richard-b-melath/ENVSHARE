from typing import Iterable

from sqlalchemy import inspect, text
from sqlalchemy.engine import Engine


LATEST_SCHEMA_VERSION = 1


def get_dialect_name(engine: Engine) -> str:
    return engine.dialect.name


def ensure_migration_table(engine: Engine) -> None:
    if get_dialect_name(engine) == "postgresql":
        statement = """
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
                description VARCHAR(255) NOT NULL
            )
        """
    else:
        statement = """
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                description VARCHAR(255) NOT NULL
            )
        """

    with engine.begin() as connection:
        connection.exec_driver_sql(statement)


def get_applied_versions(engine: Engine) -> set[int]:
    with engine.connect() as connection:
        rows = connection.execute(
            text("SELECT version FROM schema_migrations")
        ).fetchall()
    return {row[0] for row in rows}


def mark_applied(
    engine: Engine,
    version: int,
    description: str,
) -> None:
    with engine.begin() as connection:
        connection.execute(
            text(
                """
                INSERT INTO schema_migrations (version, description)
                VALUES (:version, :description)
                """
            ),
            {"version": version, "description": description},
        )


def migration_001(engine: Engine) -> None:
    dialect = get_dialect_name(engine)
    if dialect not in ("sqlite", "postgresql"):
        raise RuntimeError(
            f"Unsupported database dialect for migration 001: {dialect}"
        )

    with engine.begin() as connection:
        inspector = inspect(engine)

        if "email_otps" in inspector.get_table_names():
            otp_columns = {
                column["name"]
                for column in inspector.get_columns("email_otps")
            }
            if "locked_until" not in otp_columns:
                if dialect == "postgresql":
                    connection.exec_driver_sql(
                        "ALTER TABLE email_otps "
                        "ADD COLUMN locked_until TIMESTAMP WITH TIME ZONE"
                    )
                elif dialect == "sqlite":
                    connection.exec_driver_sql(
                        "ALTER TABLE email_otps ADD COLUMN locked_until DATETIME"
                    )

        if "revoked_tokens" not in inspector.get_table_names():
            if dialect == "postgresql":
                connection.exec_driver_sql(
                    """
                    CREATE TABLE revoked_tokens (
                        jti VARCHAR(64) PRIMARY KEY,
                        user_id VARCHAR(64) NOT NULL,
                        revoked_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
                        expires_at TIMESTAMP WITH TIME ZONE NOT NULL
                    )
                    """
                )
                connection.exec_driver_sql(
                    "CREATE INDEX IF NOT EXISTS ix_revoked_tokens_user_id "
                    "ON revoked_tokens (user_id)"
                )
            elif dialect == "sqlite":
                connection.exec_driver_sql(
                    """
                    CREATE TABLE revoked_tokens (
                        jti VARCHAR(64) PRIMARY KEY,
                        user_id VARCHAR(64) NOT NULL,
                        revoked_at DATETIME NOT NULL,
                        expires_at DATETIME NOT NULL
                    )
                    """
                )
                connection.exec_driver_sql(
                    "CREATE INDEX IF NOT EXISTS ix_revoked_tokens_user_id "
                    "ON revoked_tokens (user_id)"
                )


def run_migrations(engine: Engine) -> list[int]:
    ensure_migration_table(engine)
    applied = get_applied_versions(engine)
    newly_applied: list[int] = []

    migrations = [
        (1, "add OTP lockout and JWT revocation tables", migration_001),
    ]

    for version, description, migration in migrations:
        if version in applied:
            continue
        migration(engine)
        mark_applied(engine, version, description)
        newly_applied.append(version)

    return newly_applied
