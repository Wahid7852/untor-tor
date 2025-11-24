"""
Complete cleanup script - removes logs, organizes files, cleans old PCAPs
"""
import asyncio
from cleanup_logs import cleanup_logs
from organize_project import organize_project
from cleanup_old_pcaps import cleanup_old_pcaps


def cleanup_all():
    """Run all cleanup operations"""
    print("=" * 60)
    print("Complete Project Cleanup")
    print("=" * 60)
    
    print("\n1. Cleaning log files...")
    cleanup_logs()
    
    print("\n2. Organizing project files...")
    organize_project()
    
    print("\n3. Cleaning old PCAP files (7+ days)...")
    asyncio.run(cleanup_old_pcaps(7))
    
    print("\n" + "=" * 60)
    print("✓ All cleanup operations complete!")
    print("=" * 60)


if __name__ == "__main__":
    cleanup_all()

