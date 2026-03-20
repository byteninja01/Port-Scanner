import nmap
import time

class PortScanner:
    def __init__(self):
        self.nm = nmap.PortScanner()

    def scan(self, target, scan_type='quick'):
        """
        Scans a target IP based on predefined scan types.
        Returns host list, raw nmap scan data, and a timeline of phases.
        """
        timeline = []
        
        args = '-sV -Pn'
        ports = '1-1024'
        
        if scan_type == 'full':
            ports = '1-65535'
            args = '-sV -O -Pn' # Add OS detection for full
        elif scan_type == 'stealth':
            args = '-sS -Pn' # SYN stealth scan (requires root/admin usually, but we'll set the flag)
        elif scan_type == 'vuln':
            args = '-sV --script vuln -Pn'
            
        try:
            start_phase = time.time()
            timeline.append({"phase": "Initialization", "duration": 0.0})
            
            # Perform scan
            self.nm.scan(target, ports, arguments=args)
            
            scan_duration = round(time.time() - start_phase, 2)
            timeline.append({"phase": "Port Scan & Service Detection", "duration": scan_duration})
            
            return self.nm.all_hosts(), self.nm, timeline
        except Exception as e:
            print(f"Error during scan: {e}")
            return [], None, timeline
