# Supabase Setup Guide

## Step 1: Get Your Supabase Connection String

1. Go to your Supabase project dashboard: https://app.supabase.com
2. Navigate to **Settings** → **Database**
3. Scroll down to **Connection string** section
4. Select **URI** format
5. Copy the connection string (it will look like):
   ```
   postgresql://postgres.[PROJECT_REF]:[YOUR_PASSWORD]@aws-0-[REGION].pooler.supabase.com:6543/postgres
   ```
   
   Or for direct connection:
   ```
   postgresql://postgres:[YOUR_PASSWORD]@db.[PROJECT_REF].supabase.co:5432/postgres
   ```

## Step 2: Create .env File

Create a `.env` file in the `backend/` directory:

```bash
cd backend
touch .env
```

Add the following content (replace with your actual values):

```env
# Database - Supabase PostgreSQL
DATABASE_URL=postgresql://postgres:[YOUR_PASSWORD]@db.[YOUR_PROJECT_REF].supabase.co:5432/postgres

# Or use pooled connection (recommended for production):
# DATABASE_URL=postgresql://postgres.[PROJECT_REF]:[YOUR_PASSWORD]@aws-0-[REGION].pooler.supabase.com:6543/postgres

# Redis (optional - for caching)
# If you don't have Redis, the system will work without it
REDIS_URL=redis://localhost:6379/0

# Security - CHANGE THIS!
SECRET_KEY=your-super-secret-key-change-this-in-production

# Server Configuration
HOST=0.0.0.0
PORT=8000
DEBUG=True

# CORS Origins
CORS_ORIGINS=http://localhost:3000,http://localhost:5173

# Supabase Configuration (optional - for storage)
SUPABASE_URL=https://[YOUR_PROJECT_REF].supabase.co
SUPABASE_KEY=[YOUR_SUPABASE_ANON_KEY]
```

## Step 3: Initialize the Database

Run the initialization script to create tables and default users:

```bash
cd backend
source venv/bin/activate  # or `venv\Scripts\activate` on Windows
python init_db.py
```

This will:
- Create all necessary database tables
- Create default users (admin, analyst, viewer)
- Set up the database schema

## Step 4: Test the Connection

Start the backend server:

```bash
python main.py
```

You should see:
- "Database and Redis initialized" (or a warning if Redis is not available)
- "Created default admin user..." (if admin doesn't exist)
- Server running on http://localhost:8000

## Step 5: Verify Database Tables

You can verify the tables were created in Supabase:
1. Go to **Table Editor** in your Supabase dashboard
2. You should see tables like: `users`, `flows`, `relays`, `analysis_results`, etc.

## Troubleshooting

### Connection Errors

If you get connection errors:
1. **Check your password**: Make sure you're using the correct database password (not your Supabase account password)
2. **Check connection string format**: Ensure it matches the format shown in Supabase dashboard
3. **Check network**: Make sure your IP is allowed in Supabase (Settings → Database → Connection Pooling)

### SSL Connection Issues

If you encounter SSL errors, you can add SSL parameters to the connection string:
```
DATABASE_URL=postgresql://postgres:[PASSWORD]@db.[PROJECT_REF].supabase.co:5432/postgres?sslmode=require
```

### Pooled vs Direct Connection

- **Pooled connection** (port 6543): Better for serverless/server applications, handles connection pooling automatically
- **Direct connection** (port 5432): Direct connection, use for migrations or one-off scripts

For this application, either will work, but pooled is recommended for production.

## Default Users

After initialization, you'll have these default users:

- **admin** / admin123 (Administrator role)
- **analyst** / analyst123 (Analyst role)  
- **viewer** / viewer123 (Viewer role)

**Important**: Change these passwords in production!

## Next Steps

1. ✅ Database is configured
2. ✅ Tables are created
3. ✅ Default users are set up
4. 🚀 Start building your application!

