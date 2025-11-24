# Complete Setup Guide

## Quick Setup

### 1. Install Dependencies

```bash
cd backend
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
pip install -r requirements.txt
```

### 2. Configure Environment

Create `.env` file in `backend/` directory:

```env
DATABASE_URL=postgresql://user:password@localhost:5432/tor_analysis
REDIS_URL=redis://localhost:6379/0
SECRET_KEY=your-secret-key-here
DEBUG=True
```

### 3. Run Complete Setup

```bash
python setup_system.py
```

This will:
- ✓ Check system health
- ✓ Initialize database
- ✓ Run migrations
- ✓ Collect initial Tor data

### 4. Start the Server

```bash
python main.py
```

## Manual Setup Steps

If you prefer step-by-step:

### Step 1: Health Check

```bash
python utils/setup_check.py
```

### Step 2: Initialize Database

```bash
python init_db.py
```

### Step 3: Run Migrations

```bash
python run_migrations.py
```

### Step 4: Start Server

```bash
python main.py
```

## Utility Scripts

### Health Check
```bash
python utils/setup_check.py
```

### Database Migration
```bash
python run_migrations.py
```

### Cleanup Old PCAPs
```bash
python scripts/cleanup_old_pcaps.py [days]
# Default: removes files older than 7 days
```

## Troubleshooting

### Database Connection Issues
- Check `.env` file has correct `DATABASE_URL`
- Ensure PostgreSQL is running
- Verify database exists

### Migration Errors
- Ensure database user has ALTER TABLE permissions
- Check if tables exist (run `init_db.py` first)
- See `MIGRATION_GUIDE.md` for details

### Missing Dependencies
```bash
pip install -r requirements.txt
```

### Redis Not Available
- Redis is optional
- System works without it (caching disabled)

## Production Deployment

1. Set `DEBUG=False` in `.env`
2. Use strong `SECRET_KEY`
3. Configure proper `CORS_ORIGINS`
4. Set up proper database backups
5. Configure Redis for caching
6. Set up monitoring and logging

## Next Steps

- See `MIGRATION_GUIDE.md` for database migration details
- See `SIDE_CHANNEL_ANALYSIS.md` for feature documentation
- See main `README.md` for full system overview

