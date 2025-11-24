"""
Cleanup script for old PCAP files
Removes PCAP files older than specified days from uploads directory
"""
import asyncio
import os
from pathlib import Path
from datetime import datetime, timedelta
from config.settings import settings


async def cleanup_old_pcaps(days_old: int = 7):
    """
    Remove PCAP files older than specified days
    
    Args:
        days_old: Number of days after which files should be deleted
    """
    upload_dir = Path(settings.UPLOAD_DIR)
    if not upload_dir.exists():
        print(f"Upload directory {upload_dir} does not exist")
        return
    
    cutoff_time = datetime.now() - timedelta(days=days_old)
    deleted_count = 0
    total_size = 0
    
    print(f"Cleaning up PCAP files older than {days_old} days...")
    print(f"Cutoff time: {cutoff_time}")
    
    for file_path in upload_dir.glob("*.pcap*"):
        try:
            file_time = datetime.fromtimestamp(file_path.stat().st_mtime)
            if file_time < cutoff_time:
                file_size = file_path.stat().st_size
                file_path.unlink()
                deleted_count += 1
                total_size += file_size
                print(f"  Deleted: {file_path.name} ({file_size / 1024 / 1024:.2f} MB)")
        except Exception as e:
            print(f"  Error deleting {file_path.name}: {e}")
    
    print(f"\n✓ Cleanup complete: {deleted_count} files deleted ({total_size / 1024 / 1024:.2f} MB freed)")


if __name__ == "__main__":
    import sys
    days = int(sys.argv[1]) if len(sys.argv) > 1 else 7
    asyncio.run(cleanup_old_pcaps(days))

