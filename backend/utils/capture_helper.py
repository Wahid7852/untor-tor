import os
import subprocess
import sys
from typing import Tuple


def _npcap_installed() -> bool:
    try:
        dll_paths = [
            r"C:\Windows\System32\wpcap.dll",
            r"C:\Windows\SysWOW64\wpcap.dll"
        ]
        if any(os.path.exists(p) for p in dll_paths):
            return True
        npcaps = [
            r"C:\Program Files\Npcap",
            r"C:\Program Files (x86)\Npcap"
        ]
        return any(os.path.exists(p) for p in npcaps)
    except Exception:
        return False


def check_capture_permissions() -> Tuple[bool, str]:
    """
    Check if user has permissions for packet capture
    
    Returns:
        (has_permission, message)
    """
    try:
        import platform
        system = platform.system()
        if system == "Windows":
            has_npcap = _npcap_installed()
            if has_npcap:
                return True, "Windows capture: Npcap detected. Run as Administrator for best results"
            else:
                return True, "Windows capture: Npcap not detected. Install Npcap from https://npcap.com and run as Administrator"
    except:
        pass
    
    try:
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            return True, "Running as root - capture enabled"
    except:
        pass
    
    # Check for CAP_NET_RAW capability
    try:
        import ctypes
        import ctypes.util
        
        libcap = ctypes.util.find_library('cap')
        if libcap:
            # Try to check capabilities
            # This is a simplified check
            pass
    except:
        pass
    
    # Check if user is in required groups
    try:
        import platform
        if platform.system() != "Windows":
            try:
                import importlib
                grp_module = importlib.import_module("grp")
                getgrall = getattr(grp_module, "getgrall", None)
                try:
                    user = os.getlogin()
                except Exception:
                    user = ""
                if callable(getgrall):
                    groups = [g.gr_name for g in getgrall() if user in g.gr_mem]
                    if 'wireshark' in groups or 'netdev' in groups:
                        return True, "User in wireshark/netdev group - capture enabled"
            except Exception:
                pass
    except Exception:
        pass
    
    return False, "Requires root privileges or CAP_NET_RAW capability. Run with sudo or add user to wireshark group."


def get_recommended_interface() -> str:
    """Get recommended network interface for capture"""
    try:
        import scapy.all as scapy
        interfaces = scapy.get_if_list()
        
        # Prefer active interfaces
        preferred = [
            'eth0', 'wlan0', 'enp0s3', 'ens33', 'eth1', 'en0',
            'Ethernet', 'Ethernet 2', 'Ethernet 3',
            'Wi-Fi', 'WiFi', 'WLAN', 'Local Area Connection'
        ]
        for pref in preferred:
            if pref in interfaces:
                return pref
        
        return interfaces[0] if interfaces else 'any'
    except:
        return 'any'
