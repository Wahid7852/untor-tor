"""
Run database migrations
Usage: python run_migrations.py
"""
import asyncio
from database.migrations import run_all_migrations


if __name__ == "__main__":
    print("Running database migrations...")
    asyncio.run(run_all_migrations())

