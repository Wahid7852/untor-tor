import shutil
from pathlib import Path

def organize_project():
    project_root = Path(__file__).parent.parent.parent
    logs_dir = project_root / 'logs'
    captures_dir = project_root / 'captures'
    logs_dir.mkdir(exist_ok=True)
    captures_dir.mkdir(exist_ok=True)
    moved = []
    log_files = list(project_root.glob('*.log'))
    for log_file in log_files:
        try:
            dest = logs_dir / log_file.name
            shutil.move(str(log_file), str(dest))
            moved.append(('log', log_file.name))
            print(f'  Moved log: {log_file.name} -> logs/')
        except Exception as e:
            print(f'  Error moving {log_file.name}: {e}')
    pcap_files = list(project_root.glob('*.pcap'))
    for pcap_file in pcap_files:
        if 'uploads' in str(pcap_file):
            continue
        try:
            dest = captures_dir / pcap_file.name
            shutil.move(str(pcap_file), str(dest))
            moved.append(('pcap', pcap_file.name))
            print(f'  Moved pcap: {pcap_file.name} -> captures/')
        except Exception as e:
            print(f'  Error moving {pcap_file.name}: {e}')
    sh_files = list(project_root.glob('*.sh'))
    scripts_dir = project_root / 'scripts'
    scripts_dir.mkdir(exist_ok=True)
    for sh_file in sh_files:
        try:
            dest = scripts_dir / sh_file.name
            shutil.move(str(sh_file), str(dest))
            moved.append(('script', sh_file.name))
            print(f'  Moved script: {sh_file.name} -> scripts/')
        except Exception as e:
            print(f'  Error moving {sh_file.name}: {e}')
    key_files = list(project_root.glob('keyfile*'))
    if key_files:
        secure_dir = project_root / '.secure'
        secure_dir.mkdir(exist_ok=True)
        for key_file in key_files:
            try:
                dest = secure_dir / key_file.name
                shutil.move(str(key_file), str(dest))
                moved.append(('key', key_file.name))
                print(f'  Moved key file: {key_file.name} -> .secure/')
            except Exception as e:
                print(f'  Error moving {key_file.name}: {e}')
    if moved:
        print(f'\n✓ Organization complete: {len(moved)} files moved')
        print(f"  - Logs: {sum((1 for t, _ in moved if t == 'log'))}")
        print(f"  - PCAPs: {sum((1 for t, _ in moved if t == 'pcap'))}")
        print(f"  - Scripts: {sum((1 for t, _ in moved if t == 'script'))}")
        print(f"  - Keys: {sum((1 for t, _ in moved if t == 'key'))}")
    else:
        print('\n✓ No files to organize')
if __name__ == '__main__':
    print('Organizing project files...')
    organize_project()
