"""
Cleanup script for log files
Removes .log files from project root and organizes them
"""
import os
from pathlib import Path


def cleanup_logs():
    """Remove .log files from project root"""
    project_root = Path(__file__).parent.parent.parent
    log_files = list(project_root.glob("*.log"))
    
    removed = []
    for log_file in log_files:
        try:
            log_file.unlink()
            removed.append(log_file.name)
            print(f"  Removed: {log_file.name}")
        except Exception as e:
            print(f"  Error removing {log_file.name}: {e}")
    
    if removed:
        print(f"\n✓ Cleanup complete: {len(removed)} log files removed")
    else:
        print("\n✓ No log files found to remove")


if __name__ == "__main__":
    print("Cleaning up log files...")
    cleanup_logs()

