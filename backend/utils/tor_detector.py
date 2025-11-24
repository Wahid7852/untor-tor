"""
Utility to detect if Tor is running on the system
"""
import subprocess
import socket
import os
from typing import Optional, Tuple

try:
    import psutil
    PSUTIL_AVAILABLE = True
except ImportError:
    PSUTIL_AVAILABLE = False


def check_tor_running() -> Tuple[bool, str]:

    
    """
    Check if Tor is running on the system
    
    Returns:
        (is_running, message)
    """
    # Check for Tor process
    if PSUTIL_AVAILABLE:
        try:
            for proc in psutil.process_iter(['pid', 'name', 'cmdline']):
                try:
                    name = proc.info['name'].lower()
                    cmdline = ' '.join(proc.info['cmdline'] or [])
                    
                    if 'tor' in name or 'tor' in cmdline.lower():
                        return True, f"Tor process found: {proc.info['name']} (PID: {proc.info['pid']})"
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
        except Exception:
            pass
    
    # Check if Tor ports are listening
    tor_ports = [9050, 9051, 9150, 9151]
    for port in tor_ports:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.1)
            result = sock.connect_ex(('127.0.0.1', port))
            sock.close()
            if result == 0:
                return True, f"Tor port {port} is listening on localhost"
        except:
            pass
    
    return False, "No Tor process or listening ports found"


def get_tor_socks_port() -> Optional[int]:
    """Get the Tor SOCKS port if Tor is running"""
    tor_ports = [9050, 9150]  # Default Tor and Tor Browser ports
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
    """Check if Tor Browser is running"""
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
    """
    Generate test Tor traffic by making a request through Tor
    This helps test the capture system
    """
    try:
        import requests
        import socks
        import socket as socket_module
    except ImportError:
        return False, "Required packages (requests, pysocks) not installed. Install with: pip install requests pysocks"
    
    # Get Tor SOCKS port
    tor_port = get_tor_socks_port()
    if not tor_port:
        return False, "Tor SOCKS proxy not found. Start Tor first (port 9050 or 9150)."
    
    try:
        # Configure requests to use Tor
        socks.set_default_proxy(socks.SOCKS5, "127.0.0.1", tor_port)
        socket_module.socket = socks.socksocket
        
        # Make a request through Tor
        response = requests.get("https://check.torproject.org/api/ip", timeout=10)
        
        if response.status_code == 200:
            data = response.json()
            if data.get('IsTor', False):
                return True, f"Successfully generated Tor traffic. Your IP: {data.get('IP', 'unknown')}"
            else:
                return False, "Request made but not through Tor"
        else:
            return False, f"Request failed with status {response.status_code}"
    except Exception as e:
        return False, f"Error generating Tor traffic: {str(e)}"

