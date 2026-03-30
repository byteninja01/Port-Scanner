import nmap
import shutil
import time


class PortScanner:
    def __init__(self):
        # FIX: Check that nmap is actually installed before attempting to use it.
        if not shutil.which('nmap'):
            raise EnvironmentError(
                "Nmap is not installed or not found in PATH. "
                "Please install Nmap from https://nmap.org/download.html and ensure it is accessible."
            )
        self.nm = nmap.PortScanner()

    def scan(self, target: str, scan_type: str = 'quick', timeout: int = 300) -> tuple:
        """
        Scans a target IP based on predefined scan types.
        Returns (host_list, raw_nmap_data, timeline).

        Args:
            target:    IP address or hostname to scan.
            scan_type: One of 'quick', 'full', 'stealth', 'vuln'.
            timeout:   Max seconds to wait for the scan (default: 5 minutes).
                       FIX: Prevents indefinitely hanging scans.
        """
        timeline = []

        args = '-sV -Pn'
        ports = '1-1024'

        if scan_type == 'full':
            ports = '1-65535'
            args = f'-sV -O -Pn --host-timeout {timeout}s'
        elif scan_type == 'stealth':
            args = f'-sS -Pn --host-timeout {timeout}s'
        elif scan_type == 'vuln':
            args = f'-sV --script vuln -Pn --host-timeout {timeout}s'
        else:
            # quick
            args = f'-sV -Pn --host-timeout {timeout}s'

        try:
            timeline.append({"phase": "Initialization", "duration": 0.0})
            start_phase = time.time()

            self.nm.scan(target, ports, arguments=args)

            scan_duration = round(time.time() - start_phase, 2)
            timeline.append({"phase": "Port Scan & Service Detection", "duration": scan_duration})

            return self.nm.all_hosts(), self.nm, timeline

        except nmap.PortScannerError as e:
            # nmap-specific errors (e.g., permission denied for SYN scan)
            print(f"Nmap error during scan: {e}")
            return [], None, timeline
        except Exception as e:
            print(f"Unexpected error during scan: {e}")
            return [], None, timeline
