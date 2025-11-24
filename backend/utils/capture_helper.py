"""
Helper utilities for packet capture
"""
import os
import subprocess
import sys


def check_capture_permissions() -> tuple[bool, str]:
    """
    Check if user has permissions for packet capture
    
    Returns:
        (has_permission, message)
    """
    # Check if running as root
    if os.geteuid() == 0:
        return True, "Running as root - capture enabled"
    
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
        import grp
        groups = [g.gr_name for g in grp.getgrall() if os.getlogin() in g.gr_mem]
        if 'wireshark' in groups or 'netdev' in groups:
            return True, "User in wireshark/netdev group - capture enabled"
    except:
        pass
    
    return False, "Requires root privileges or CAP_NET_RAW capability. Run with sudo or add user to wireshark group."


def get_recommended_interface() -> str:
    """Get recommended network interface for capture"""
    try:
        import scapy.all as scapy
        interfaces = scapy.get_if_list()
        
        # Prefer active interfaces
        preferred = ['eth0', 'wlan0', 'enp0s3', 'ens33', 'eth1', 'en0']
        for pref in preferred:
            if pref in interfaces:
                return pref
        
        return interfaces[0] if interfaces else 'any'
    except:
        return 'any'

