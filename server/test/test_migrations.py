from datetime import datetime, timezone, timedelta

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker

from app.database import Base
import app.models
from app.migrations import migration_001, run_migrations


def create_old_sqlite_database():
    engine = create_engine("sqlite:///:memory:")
    with engine.begin() as connection:
        connection.exec_driver_sql(
            """
            CREATE TABLE users (
                user_id VARCHAR(64) PRIMARY KEY,
                email VARCHAR(256) NOT NULL,
                normalized_email VARCHAR(256) NOT NULL,
                name VARCHAR(256) NOT NULL,
                email_verified BOOLEAN NOT NULL,
                encryption_public_key TEXT,
                encryption_key_fingerprint VARCHAR(128),
                created_at DATETIME NOT NULL,
                updated_at DATETIME NOT NULL
            )
            """
        )
        connection.exec_driver_sql(
            """
            CREATE TABLE email_otps (
                id VARCHAR(64) PRIMARY KEY,
                normalized_email VARCHAR(256) NOT NULL,
                otp_hash VARCHAR(128) NOT NULL,
                created_at DATETIME NOT NULL,
                expires_at DATETIME NOT NULL,
                attempts_count INTEGER NOT NULL,
                is_consumed BOOLEAN NOT NULL
            )
            """
        )
        connection.exec_driver_sql(
            """
            CREATE TABLE transfers (
                id VARCHAR(64) PRIMARY KEY,
                sender_id VARCHAR(256) NOT NULL,
                recipient_id VARCHAR(256) NOT NULL,
                status VARCHAR(32) NOT NULL,
                ciphertext TEXT NOT NULL,
                iv VARCHAR(64) NOT NULL,
                auth_tag VARCHAR(64) NOT NULL,
                salt VARCHAR(64) NOT NULL,
                ephemeral_public_key TEXT,
                key_derivation_mode VARCHAR(64) NOT NULL,
                transfer_type VARCHAR(32) NOT NULL,
                variable_count INTEGER NOT NULL,
                variable_names_json TEXT NOT NULL,
                file_count INTEGER NOT NULL,
                file_names_json TEXT NOT NULL,
                project_name VARCHAR(256),
                is_one_time BOOLEAN NOT NULL,
                created_at DATETIME NOT NULL,
                expires_at DATETIME NOT NULL,
                resolved_at DATETIME,
                rejection_reason VARCHAR(512)
            )
            """
        )
        connection.exec_driver_sql(
            "INSERT INTO users VALUES "
            "('usr_old','old@example.com','old@example.com','Old',1,NULL,NULL,"
            "'2026-01-01','2026-01-01')"
        )
        connection.exec_driver_sql(
            "INSERT INTO email_otps VALUES "
            "('otp_old','old@example.com','hash','2026-01-01','2026-01-01',2,0)"
        )
        connection.exec_driver_sql(
            "INSERT INTO transfers VALUES "
            "('tx_old','usr_old','usr_old','pending','aa','aa','aa','aa',NULL,"
            "'ecdh-hkdf-p256','variables',1,'[]',0,'[]','old',1,"
            "'2026-01-01','2027-01-01',NULL,NULL)"
        )
    return engine


def test_empty_database_migration():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    newly_applied = run_migrations(engine)

    inspector = inspect(engine)
    otp_columns = {column["name"] for column in inspector.get_columns("email_otps")}
    assert "locked_until" in otp_columns
    assert "revoked_tokens" in inspector.get_table_names()
    assert newly_applied == [1]


def test_existing_database_migration_preserves_records():
    engine = create_old_sqlite_database()
    newly_applied = run_migrations(engine)

    inspector = inspect(engine)
    otp_columns = {column["name"] for column in inspector.get_columns("email_otps")}
    assert "locked_until" in otp_columns
    assert "revoked_tokens" in inspector.get_table_names()
    assert newly_applied == [1]

    with engine.connect() as connection:
        user = connection.execute(text("SELECT user_id,email FROM users")).fetchone()
        otp = connection.execute(
            text("SELECT id,normalized_email,otp_hash,attempts_count FROM email_otps")
        ).fetchone()
        transfer = connection.execute(
            text("SELECT id,status FROM transfers")
        ).fetchone()

    assert user == ("usr_old", "old@example.com")
    assert otp == ("otp_old", "old@example.com", "hash", 2)
    assert transfer == ("tx_old", "pending")


def test_already_migrated_database_is_repeatable():
    engine = create_old_sqlite_database()
    assert run_migrations(engine) == [1]
    assert run_migrations(engine) == []


def test_revocation_record_survives_repeat_migration():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    run_migrations(engine)

    with engine.begin() as connection:
        connection.execute(
            text(
                """
                INSERT INTO revoked_tokens
                (jti,user_id,revoked_at,expires_at)
                VALUES ('jti_old','usr_old','2026-01-01','2027-01-01')
                """
            )
        )

    assert run_migrations(engine) == []
    with engine.connect() as connection:
        record = connection.execute(
            text("SELECT jti,user_id FROM revoked_tokens")
        ).fetchone()
    assert record == ("jti_old", "usr_old")


def test_interrupted_before_version_marker_can_be_repeated():
    engine = create_old_sqlite_database()

    # Simulate DDL completing while process interruption prevents version recording.
    migration_001(engine)

    assert run_migrations(engine) == [1]
    assert run_migrations(engine) == []

    with engine.connect() as connection:
        otp = connection.execute(
            text("SELECT id,normalized_email,attempts_count FROM email_otps")
        ).fetchone()
        transfer = connection.execute(
            text("SELECT id,status FROM transfers")
        ).fetchone()
        revoked_table = inspect(engine).get_table_names()

    assert otp == ("otp_old", "old@example.com", 2)
    assert transfer == ("tx_old", "pending")
    assert "revoked_tokens" in revoked_table
