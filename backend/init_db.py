"""
Database initialization script
Creates default users and initializes database
"""
import asyncio
from database.connection import init_db, AsyncSessionLocal
from database.models import User
from sqlalchemy import select
from app.core.security import get_password_hash


async def initialize_database():
    """Initialize database with default data"""
    await init_db()
    
    # Run migrations
    print("Running database migrations...")
    from database.migrations import migrate_side_channel_fields
    try:
        await migrate_side_channel_fields()
    except Exception as e:
        print(f"Warning: Migration error (may be normal if columns already exist): {e}")
    
    async with AsyncSessionLocal() as db:
        # Create default users if they don't exist
        default_users = [
            {
                "username": "admin",
                "email": "admin@example.com",
                "password": "admin123",
                "full_name": "Administrator",
                "role": "administrator"
            },
            {
                "username": "analyst",
                "email": "analyst@example.com",
                "password": "analyst123",
                "full_name": "Analyst User",
                "role": "analyst"
            },
            {
                "username": "viewer",
                "email": "viewer@example.com",
                "password": "viewer123",
                "full_name": "Viewer User",
                "role": "viewer"
            }
        ]
        
        for user_data in default_users:
            result = await db.execute(
                select(User).where(User.username == user_data["username"])
            )
            existing = result.scalar_one_or_none()
            
            if not existing:
                user = User(
                    username=user_data["username"],
                    email=user_data["email"],
                    hashed_password=get_password_hash(user_data["password"]),
                    full_name=user_data["full_name"],
                    role=user_data["role"]
                )
                db.add(user)
                print(f"Created user: {user_data['username']} (password: {user_data['password']})")
        
        await db.commit()
        print("Database initialization complete!")


if __name__ == "__main__":
    asyncio.run(initialize_database())

