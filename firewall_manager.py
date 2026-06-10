# firewall_manager.py
import os
import subprocess
import platform

class FirewallManager:
    @staticmethod
    def block_ip(ip_address):
        """Active mitigation: blocks malicious IP at the OS level."""
        os_type = platform.system()
        try:
            if os_type == "Windows":
                cmd = f'netsh advfirewall firewall add rule name="SENTINEL_BLOCK_{ip_address}" dir=in action=block remoteip={ip_address}'
                subprocess.run(cmd, shell=True, check=True, stdout=subprocess.DEVNULL)
            elif os_type == "Linux":
                cmd = f'iptables -A INPUT -s {ip_address} -j DROP'
                subprocess.run(cmd, shell=True, check=True)
            else:
                return False, f"OS {os_type} firewall management not supported."
                
            return True, f"Successfully blocked {ip_address} via {os_type} Firewall."
            
        except Exception as e:
            return False, f"Failed to block {ip_address}: {str(e)}"