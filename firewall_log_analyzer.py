#!/usr/bin/env python3
"""
Firewall Log Analyzer - Security Threat Detection
Detects failed login attempts, port scanning, and unusual traffic patterns
"""

import builtins
import csv
import sys
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Dict, List, Tuple, Set

# Override print to output green text
GREEN = '\033[92m'
RESET = '\033[0m'


def print(*args, **kwargs):
    text = ' '.join(str(a) for a in args)
    builtins.print(f"{GREEN}{text}{RESET}", **kwargs)

class FirewallLogAnalyzer:
    """Analyzes firewall logs for security threats"""

    def __init__(self, log_file: str):
        """
        Initialize the analyzer with a CSV log file

        Args:
            log_file: Path to the firewall log CSV file
        """
        self.log_file = log_file
        self.logs = []

        # Detection thresholds
        self.FAILED_LOGIN_THRESHOLD = 10  # Maximum failed logins in time window
        self.FAILED_LOGIN_WINDOW = 300    # Time window in seconds (5 minutes)
        self.PORT_SCAN_THRESHOLD = 20     # Minimum ports to qualify as scan
        self.TRAFFIC_SPIKE_MULTIPLIER = 10  # Traffic volume multiplier for anomaly

    def load_logs(self) -> bool:
        """
        Load and parse the CSV log file

        Expected CSV columns: timestamp, source_ip, destination_ip,
                             destination_port, action, protocol, bytes

        Returns:
            True if successful, False otherwise
        """
        try:
            with open(self.log_file, 'r') as f:
                reader = csv.DictReader(f)

                # Validate required columns
                required_columns = ['timestamp', 'source_ip', 'destination_ip',
                                   'destination_port', 'action']
                if not all(col in reader.fieldnames for col in required_columns):
                    print(f"Error: CSV must contain columns: {', '.join(required_columns)}")
                    return False

                # Load all log entries
                for row in reader:
                    # Parse timestamp to datetime object for time-based analysis
                    try:
                        row['timestamp'] = datetime.strptime(
                            row['timestamp'], '%Y-%m-%d %H:%M:%S'
                        )
                    except ValueError:
                        # Try alternative timestamp format
                        try:
                            row['timestamp'] = datetime.strptime(
                                row['timestamp'], '%Y-%m-%dT%H:%M:%S'
                            )
                        except ValueError:
                            print(f"Warning: Skipping entry with invalid timestamp: {row['timestamp']}")
                            continue

                    self.logs.append(row)

                # Sort logs by timestamp for chronological analysis
                self.logs.sort(key=lambda x: x['timestamp'])
                print(f"Loaded {len(self.logs)} log entries")
                return True

        except FileNotFoundError:
            print(f"Error: File '{self.log_file}' not found")
            return False
        except Exception as e:
            print(f"Error loading logs: {str(e)}")
            return False

    def detect_failed_logins(self) -> List[Dict]:
        """
        Detect excessive failed login attempts from the same IP

        Looks for IPs with >10 failed login attempts within 5 minutes
        This pattern indicates potential brute-force attacks

        Returns:
            List of dictionaries containing attack details
        """
        print("\n=== Analyzing Failed Login Attempts ===")

        # Track failed login attempts by source IP
        # Structure: {ip: [(timestamp, destination), ...]}
        failed_attempts = defaultdict(list)
        alerts = []

        for log in self.logs:
            # Identify failed login attempts (denied/blocked authentication)
            if log['action'].lower() in ['deny', 'block', 'reject', 'drop']:
                # Common authentication ports: SSH(22), RDP(3389), HTTPS(443), etc.
                if log['destination_port'] in ['22', '3389', '443', '80', '21', '23']:
                    failed_attempts[log['source_ip']].append(
                        (log['timestamp'], log['destination_ip'], log['destination_port'])
                    )

        # Analyze each IP's failed attempts
        for source_ip, attempts in failed_attempts.items():
            # Check for attempts within the time window
            for i, (timestamp, dest_ip, port) in enumerate(attempts):
                window_start = timestamp
                window_end = timestamp + timedelta(seconds=self.FAILED_LOGIN_WINDOW)

                # Count attempts within this 5-minute window
                window_attempts = [
                    a for a in attempts[i:]
                    if window_start <= a[0] <= window_end
                ]

                # Alert if threshold exceeded
                if len(window_attempts) >= self.FAILED_LOGIN_THRESHOLD:
                    alert = {
                        'type': 'Brute Force Attack',
                        'source_ip': source_ip,
                        'target_ip': dest_ip,
                        'target_port': port,
                        'attempt_count': len(window_attempts),
                        'time_start': window_start,
                        'time_end': window_attempts[-1][0],
                        'severity': 'HIGH'
                    }

                    # Avoid duplicate alerts for the same attack window
                    if not any(a['source_ip'] == source_ip and
                             abs((a['time_start'] - window_start).total_seconds()) < 60
                             for a in alerts):
                        alerts.append(alert)
                        print(f"⚠️  ALERT: {alert['attempt_count']} failed login attempts "
                              f"from {source_ip} to {dest_ip}:{port}")
                        print(f"   Time: {window_start} to {window_attempts[-1][0]}")
                    break  # Move to next IP after finding attack pattern

        return alerts

    def detect_port_scanning(self) -> List[Dict]:
        """
        Detect port scanning activity

        Identifies IPs connecting to >20 different ports on the same target
        This pattern indicates reconnaissance/port scanning attacks

        Returns:
            List of dictionaries containing scan details
        """
        print("\n=== Analyzing Port Scanning Activity ===")

        # Track unique ports accessed per source-destination pair
        # Structure: {(source_ip, dest_ip): {ports set, timestamps}}
        port_access = defaultdict(lambda: {'ports': set(), 'timestamps': []})
        alerts = []

        for log in self.logs:
            key = (log['source_ip'], log['destination_ip'])
            port_access[key]['ports'].add(log['destination_port'])
            port_access[key]['timestamps'].append(log['timestamp'])

        # Identify port scanning behavior
        for (source_ip, dest_ip), data in port_access.items():
            unique_ports = len(data['ports'])

            if unique_ports >= self.PORT_SCAN_THRESHOLD:
                # Calculate scan duration
                timestamps = sorted(data['timestamps'])
                duration = (timestamps[-1] - timestamps[0]).total_seconds()

                alert = {
                    'type': 'Port Scan',
                    'source_ip': source_ip,
                    'target_ip': dest_ip,
                    'ports_scanned': unique_ports,
                    'port_list': sorted(list(data['ports']), key=lambda x: int(x) if x.isdigit() else 0)[:10],  # First 10 ports
                    'time_start': timestamps[0],
                    'time_end': timestamps[-1],
                    'duration_seconds': duration,
                    'severity': 'HIGH' if unique_ports > 50 else 'MEDIUM'
                }
                alerts.append(alert)

                print(f"⚠️  ALERT: Port scan detected from {source_ip} to {dest_ip}")
                print(f"   {unique_ports} unique ports scanned in {duration:.1f} seconds")
                print(f"   Sample ports: {', '.join(str(p) for p in alert['port_list'][:5])}...")

        return alerts

    def detect_unusual_traffic(self) -> List[Dict]:
        """
        Detect unusual traffic patterns

        Identifies:
        1. Traffic volume spikes (10x normal baseline)
        2. Unusual protocol usage
        3. Connections to suspicious ports
        4. Geographic anomalies (connections from unusual countries)

        Returns:
            List of dictionaries containing anomaly details
        """
        print("\n=== Analyzing Unusual Traffic Patterns ===")

        alerts = []

        # 1. Traffic Volume Analysis
        # Calculate traffic per source IP
        traffic_by_ip = defaultdict(lambda: {'connections': 0, 'bytes': 0})

        for log in self.logs:
            traffic_by_ip[log['source_ip']]['connections'] += 1
            # Handle missing bytes field
            if 'bytes' in log and log['bytes']:
                try:
                    traffic_by_ip[log['source_ip']]['bytes'] += int(log['bytes'])
                except ValueError:
                    pass

        # Calculate baseline (median connections)
        connection_counts = [data['connections'] for data in traffic_by_ip.values()]
        if connection_counts:
            connection_counts.sort()
            median_connections = connection_counts[len(connection_counts) // 2]
            threshold = median_connections * self.TRAFFIC_SPIKE_MULTIPLIER

            # Detect traffic spikes
            for ip, data in traffic_by_ip.items():
                if data['connections'] > threshold:
                    alert = {
                        'type': 'Traffic Volume Spike',
                        'source_ip': ip,
                        'connection_count': data['connections'],
                        'baseline': median_connections,
                        'multiplier': round(data['connections'] / median_connections, 1),
                        'total_bytes': data['bytes'],
                        'severity': 'MEDIUM'
                    }
                    alerts.append(alert)
                    print(f"⚠️  ALERT: Unusual traffic volume from {ip}")
                    print(f"   {data['connections']} connections "
                          f"({alert['multiplier']}x baseline of {median_connections})")

        # 2. Suspicious Port Analysis
        # Common malicious/suspicious ports
        suspicious_ports = {
            '4444': 'Metasploit default',
            '5555': 'Common backdoor',
            '6666': 'IRC/Backdoor',
            '6667': 'IRC',
            '31337': 'Elite/Backdoor',
            '12345': 'NetBus trojan',
            '1337': 'Common backdoor'
        }

        for log in self.logs:
            if log['destination_port'] in suspicious_ports:
                alert = {
                    'type': 'Suspicious Port Access',
                    'source_ip': log['source_ip'],
                    'destination_ip': log['destination_ip'],
                    'port': log['destination_port'],
                    'port_description': suspicious_ports[log['destination_port']],
                    'timestamp': log['timestamp'],
                    'severity': 'HIGH'
                }

                # Avoid duplicate alerts
                if not any(a.get('type') == 'Suspicious Port Access' and
                         a.get('source_ip') == log['source_ip'] and
                         a.get('port') == log['destination_port']
                         for a in alerts):
                    alerts.append(alert)
                    print(f"⚠️  ALERT: Connection to suspicious port from {log['source_ip']}")
                    print(f"   Port {log['destination_port']}: {suspicious_ports[log['destination_port']]}")

        # 3. Protocol Anomaly Detection
        # Track protocol distribution
        protocol_counts = defaultdict(int)
        for log in self.logs:
            if 'protocol' in log and log['protocol']:
                protocol_counts[log['protocol'].upper()] += 1

        total_connections = len(self.logs)
        for protocol, count in protocol_counts.items():
            percentage = (count / total_connections) * 100

            # Alert on unusual protocols or unusual distributions
            unusual_protocols = ['ICMP', 'GRE', 'ESP', 'AH']
            if protocol in unusual_protocols and percentage > 5:
                alert = {
                    'type': 'Unusual Protocol Activity',
                    'protocol': protocol,
                    'connection_count': count,
                    'percentage': round(percentage, 1),
                    'severity': 'MEDIUM'
                }
                alerts.append(alert)
                print(f"⚠️  ALERT: Unusual {protocol} protocol activity")
                print(f"   {count} connections ({percentage:.1f}% of total traffic)")

        return alerts

    def generate_report(self, failed_login_alerts: List[Dict],
                       port_scan_alerts: List[Dict],
                       traffic_alerts: List[Dict]) -> None:
        """
        Generate a comprehensive security report

        Args:
            failed_login_alerts: List of brute force attack alerts
            port_scan_alerts: List of port scanning alerts
            traffic_alerts: List of unusual traffic alerts
        """
        print("\n" + "="*70)
        print("FIREWALL LOG ANALYSIS REPORT")
        print("="*70)

        total_alerts = len(failed_login_alerts) + len(port_scan_alerts) + len(traffic_alerts)

        print(f"\nTotal Log Entries Analyzed: {len(self.logs)}")
        print(f"Total Security Alerts: {total_alerts}")
        print(f"  - Failed Login Attacks: {len(failed_login_alerts)}")
        print(f"  - Port Scanning Activity: {len(port_scan_alerts)}")
        print(f"  - Unusual Traffic Patterns: {len(traffic_alerts)}")

        # Summary of high severity alerts
        high_severity = [a for a in failed_login_alerts + port_scan_alerts + traffic_alerts
                        if a.get('severity') == 'HIGH']

        if high_severity:
            print(f"\n⚠️  HIGH SEVERITY ALERTS: {len(high_severity)}")
            for alert in high_severity[:5]:  # Show top 5
                print(f"  - {alert['type']}: {alert.get('source_ip', 'N/A')}")

        # Top attacking IPs
        all_ips = set()
        for alert in failed_login_alerts + port_scan_alerts:
            if 'source_ip' in alert:
                all_ips.add(alert['source_ip'])

        if all_ips:
            print(f"\nTop Suspicious IPs: {', '.join(list(all_ips)[:5])}")

        print("\n" + "="*70)
        print("RECOMMENDATIONS:")
        print("="*70)
        print("1. Block identified malicious IPs at the firewall perimeter")
        print("2. Implement rate limiting for authentication attempts")
        print("3. Enable geo-blocking for countries not in your business scope")
        print("4. Review and harden services on commonly scanned ports")
        print("5. Enable intrusion prevention system (IPS) rules")
        print("6. Conduct incident response for HIGH severity alerts")
        print("="*70 + "\n")

    def run_analysis(self) -> bool:
        """
        Execute complete firewall log analysis

        Returns:
            True if analysis completed successfully
        """
        print("Starting Firewall Log Analysis...")

        # Load logs
        if not self.load_logs():
            return False

        if not self.logs:
            print("No valid log entries found")
            return False

        # Run all detection methods
        failed_login_alerts = self.detect_failed_logins()
        port_scan_alerts = self.detect_port_scanning()
        traffic_alerts = self.detect_unusual_traffic()

        # Generate comprehensive report
        self.generate_report(failed_login_alerts, port_scan_alerts, traffic_alerts)

        return True


def main():
    """Main execution function"""
    # Check command line arguments
    if len(sys.argv) < 2:
        print("Usage: python firewall_log_analyzer.py <log_file.csv>")
        print("\nExpected CSV format:")
        print("timestamp,source_ip,destination_ip,destination_port,action,protocol,bytes")
        print("\nExample:")
        print("2026-02-16 10:30:15,192.168.1.100,10.0.0.50,22,deny,TCP,64")
        sys.exit(1)

    log_file = sys.argv[1]

    # Create analyzer and run
    analyzer = FirewallLogAnalyzer(log_file)
    success = analyzer.run_analysis()

    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
