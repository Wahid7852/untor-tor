import subprocess
import socket
import os
from typing import Optional, Tuple
try:
    import psutil
    PSUTIL_AVAILABLE = True
except ImportError:
    PSUTIL_AVAILABLE = False

def check_tor_installed() -> Tuple[bool, str]:
    import platform
    import os
    system = platform.system()
    if system == 'Windows':
        tor_paths = [os.path.expanduser('~\\AppData\\Local\\Tor Browser'), os.path.expanduser('~\\Desktop\\Tor Browser'), 'C:\\Program Files\\Tor', 'C:\\Program Files (x86)\\Tor Browser']
        try:
            result = subprocess.run(['where', 'tor'], capture_output=True, text=True, timeout=2)
            if result.returncode == 0 and result.stdout.strip():
                return (True, f'Tor found in PATH: {result.stdout.strip()}')
        except:
            pass
    elif system == 'Linux':
        tor_paths = ['/usr/bin/tor', '/usr/local/bin/tor', os.path.expanduser('~/tor-browser'), os.path.expanduser('~/Tor Browser')]
        try:
            result = subprocess.run(['which', 'tor'], capture_output=True, text=True, timeout=2)
            if result.returncode == 0 and result.stdout.strip():
                return (True, f'Tor found in PATH: {result.stdout.strip()}')
        except:
            pass
    elif system == 'Darwin':
        tor_paths = ['/Applications/Tor Browser.app', os.path.expanduser('~/Applications/Tor Browser.app'), '/usr/local/bin/tor']
    for path in tor_paths:
        if os.path.exists(path):
            return (True, f'Tor installation found at: {path}')
    return (False, 'Tor not found in common installation locations')

def check_tor_running() -> Tuple[bool, str]:
    tor_ports = [9050, 9051, 9150, 9151]
    listening_ports = []
    for port in tor_ports:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.1)
            result = sock.connect_ex(('127.0.0.1', port))
            sock.close()
            if result == 0:
                listening_ports.append(port)
        except:
            pass
    if listening_ports:
        if 9051 in listening_ports:
            return (True, f'Tor is running (control port 9051 is listening)')
        elif 9050 in listening_ports:
            return (True, f'Tor is running (SOCKS port 9050 is listening)')
        elif 9150 in listening_ports or 9151 in listening_ports:
            return (True, f'Tor Browser is running (port {listening_ports[0]} is listening)')
    if PSUTIL_AVAILABLE:
        try:
            for proc in psutil.process_iter(['pid', 'name', 'exe']):
                try:
                    name = proc.info['name'].lower() if proc.info['name'] else ''
                    exe = proc.info['exe'].lower() if proc.info['exe'] else ''
                    exact_tor_names = ['tor.exe', 'tor', 'tor.real']
                    is_exact_tor = name in exact_tor_names
                    is_tor_browser_exe = name == 'tor-browser.exe' or name == 'torbrowser.exe'
                    if is_exact_tor or is_tor_browser_exe:
                        if exe:
                            if 'tor' in exe:
                                if not any((excluded in exe for excluded in ['epic', 'epicgames', 'epicweb', 'victor', 'tortoise', 'tortilla'])):
                                    pass
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue
        except Exception:
            pass
    is_installed, install_msg = check_tor_installed()
    if not is_installed:
        return (False, 'Tor is not installed. Please install Tor Browser or Tor service to use this feature.')
    else:
        return (False, 'Tor is installed but not running. Please start Tor Browser or Tor service.')

def get_tor_socks_port() -> Optional[int]:
    tor_ports = [9050, 9150]
    for port in tor_ports:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.1)
            result = sock.connect_ex(('127.0.0.1', port))
            sock.close()
            if result == 0:
                return port
        except:
            pass
    return None

def check_tor_browser_running() -> bool:
    if not PSUTIL_AVAILABLE:
        return False
    try:
        for proc in psutil.process_iter(['name', 'cmdline']):
            try:
                name = proc.info['name'].lower()
                cmdline = ' '.join(proc.info['cmdline'] or [])
                if 'firefox' in name and 'tor' in cmdline.lower():
                    return True
                if 'tor-browser' in name.lower():
                    return True
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
    except Exception:
        pass
    return False

def generate_test_tor_traffic() -> Tuple[bool, str]:
    try:
        import requests
        import socks
        import socket as socket_module
    except ImportError:
        return (False, 'Required packages (requests, pysocks) not installed. Install with: pip install requests pysocks')
    tor_port = get_tor_socks_port()
    if not tor_port:
        return (False, 'Tor SOCKS proxy not found. Start Tor first (port 9050 or 9150).')
    try:
        socks.set_default_proxy(socks.SOCKS5, '127.0.0.1', tor_port)
        setattr(socket_module, 'socket', socks.socksocket)
        response = requests.get('https://check.torproject.org/api/ip', timeout=10)
        if response.status_code == 200:
            data = response.json()
            if data.get('IsTor', False):
                return (True, f"Successfully generated Tor traffic. Your IP: {data.get('IP', 'unknown')}")
            else:
                return (False, 'Request made but not through Tor')
        else:
            return (False, f'Request failed with status {response.status_code}')
    except Exception as e:
        return (False, f'Error generating Tor traffic: {str(e)}')
