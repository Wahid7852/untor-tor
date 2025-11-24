"""
Database migration utilities
Handles schema updates and migrations
"""
import asyncio
from sqlalchemy import text
from database.connection import engine, AsyncSessionLocal
from config.settings import settings


async def check_column_exists(table_name: str, column_name: str) -> bool:
    """Check if a column exists in a table"""
    try:
        async with engine.connect() as conn:
            # Use PostgreSQL information_schema to check column existence
            result = await conn.execute(text(
                f"""
                SELECT column_name 
                FROM information_schema.columns 
                WHERE table_name = '{table_name}' AND column_name = '{column_name}'
                """
            ))
            row = result.fetchone()
            return row is not None
    except Exception as e:
        # If table doesn't exist, column doesn't exist
        print(f"  Warning checking column {column_name} in {table_name}: {e}")
        return False


async def add_column_if_not_exists(table_name: str, column_name: str, column_type: str, default_value=None, nullable=True):
    """Add a column to a table if it doesn't exist"""
    exists = await check_column_exists(table_name, column_name)
    
    if not exists:
        try:
            async with engine.begin() as conn:
                if default_value is not None:
                    # For columns with default values
                    if isinstance(default_value, bool):
                        default_str = "true" if default_value else "false"
                    elif isinstance(default_value, (int, float)):
                        default_str = str(default_value)
                    else:
                        default_str = f"'{default_value}'"
                    
                    null_clause = "" if not nullable else ""
                    sql = f"ALTER TABLE {table_name} ADD COLUMN {column_name} {column_type} DEFAULT {default_str} {null_clause}"
                else:
                    # For columns without default
                    null_clause = "" if nullable else "NOT NULL"
                    sql = f"ALTER TABLE {table_name} ADD COLUMN {column_name} {column_type} {null_clause}"
                
                await conn.execute(text(sql))
            print(f"✓ Added column {column_name} to {table_name}")
            return True
        except Exception as e:
            print(f"✗ Error adding column {column_name} to {table_name}: {e}")
            return False
    else:
        print(f"  Column {column_name} already exists in {table_name}")
        return False


async def migrate_side_channel_fields():
    """Migrate database to add side-channel analysis fields"""
    print("Starting side-channel analysis migration...")
    
    # Migrate Flow table
    print("\nMigrating 'flows' table...")
    await add_column_if_not_exists("flows", "probable_same_device", "BOOLEAN", default_value="false", nullable=True)
    await add_column_if_not_exists("flows", "device_correlation_score", "FLOAT", nullable=True)
    await add_column_if_not_exists("flows", "os_fingerprint", "JSONB", nullable=True)
    await add_column_if_not_exists("flows", "side_channel_metadata", "JSONB", nullable=True)
    
    # Migrate AnalysisResult table
    print("\nMigrating 'analysis_results' table...")
    await add_column_if_not_exists("analysis_results", "device_attribution_confidence", "FLOAT", nullable=True)
    await add_column_if_not_exists("analysis_results", "side_channel_correlation", "JSONB", nullable=True)
    
    print("\n✓ Side-channel analysis migration complete!")


async def run_all_migrations():
    """Run all pending migrations"""
    print("=" * 60)
    print("Database Migration Tool")
    print("=" * 60)
    
    try:
        await migrate_side_channel_fields()
        print("\n" + "=" * 60)
        print("All migrations completed successfully!")
        print("=" * 60)
    except Exception as e:
        print(f"\n✗ Migration failed: {e}")
        raise


if __name__ == "__main__":
    asyncio.run(run_all_migrations())

