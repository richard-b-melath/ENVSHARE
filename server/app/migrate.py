from .database import init_db


def main() -> None:
    init_db()
    print("Database migrations applied successfully.")


if __name__ == "__main__":
    main()
