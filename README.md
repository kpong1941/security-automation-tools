# Firewall Log Analyzer

A Python-based security tool for analyzing firewall logs to detect potential security threats including brute-force attacks, port scanning, and unusual traffic patterns.

## Features

### 1. **Failed Login Detection**
- Identifies brute-force authentication attempts
- Detects >10 failed login attempts from the same IP within 5 minutes
- Monitors common authentication ports (SSH:22, RDP:3389, HTTPS:443, etc.)

### 2. **Port Scanning Detection**
- Identifies reconnaissance activity
- Flags IPs connecting to >20 different ports on the same target
- Calculates scan duration and speed

### 3. **Unusual Traffic Pattern Detection**
- **Volume Spikes**: Detects traffic 10x above baseline
- **Suspicious Ports**: Alerts on connections to known malicious ports (4444, 31337, etc.)
- **Protocol Anomalies**: Identifies unusual protocol distributions

## Requirements

- Python 3.6 or higher
- No external dependencies (uses standard library only)

## Installation

Simply download the `firewall_log_analyzer.py` script. No installation needed!

```bash
chmod +x firewall_log_analyzer.py
```

## Usage

### Basic Usage

```bash
python firewall_log_analyzer.py <log_file.csv>
```

### Example

```bash
python firewall_log_analyzer.py sample_firewall_log.csv
```

## CSV File Format

The script expects a CSV file with the following columns:

| Column           | Required | Description                          |
|------------------|----------|--------------------------------------|
| timestamp        | Yes      | Format: YYYY-MM-DD HH:MM:SS          |
| source_ip        | Yes      | Source IP address                    |
| destination_ip   | Yes      | Destination IP address               |
| destination_port | Yes      | Destination port number              |
| action           | Yes      | allow, deny, block, reject, drop     |
| protocol         | No       | TCP, UDP, ICMP, etc.                 |
| bytes            | No       | Number of bytes transferred          |

### Example CSV

```csv
timestamp,source_ip,destination_ip,destination_port,action,protocol,bytes
2026-02-16 10:00:00,203.0.113.45,192.168.1.10,22,deny,TCP,64
2026-02-16 10:00:15,203.0.113.45,192.168.1.10,22,deny,TCP,64
2026-02-16 10:05:00,198.51.100.89,192.168.1.50,80,allow,TCP,1024
```

## Configuration

You can modify detection thresholds by editing these class variables in the script:

```python
self.FAILED_LOGIN_THRESHOLD = 10  # Max failed logins in time window
self.FAILED_LOGIN_WINDOW = 300    # Time window in seconds (5 min)
self.PORT_SCAN_THRESHOLD = 20     # Min ports to qualify as scan
self.TRAFFIC_SPIKE_MULTIPLIER = 10  # Traffic volume multiplier
```

## Output Example

```
=== Analyzing Failed Login Attempts ===
⚠️  ALERT: 12 failed login attempts from 203.0.113.45 to 192.168.1.10:22
   Time: 2026-02-16 10:00:00 to 2026-02-16 10:02:45

=== Analyzing Port Scanning Activity ===
⚠️  ALERT: Port scan detected from 198.51.100.89 to 192.168.1.50
   25 unique ports scanned in 24.0 seconds
   Sample ports: 21, 22, 23, 25, 53...

======================================================================
FIREWALL LOG ANALYSIS REPORT
======================================================================

Total Log Entries Analyzed: 54
Total Security Alerts: 5
  - Failed Login Attacks: 2
  - Port Scanning Activity: 1
  - Unusual Traffic Patterns: 2

⚠️  HIGH SEVERITY ALERTS: 3
  - Brute Force Attack: 203.0.113.45
  - Port Scan: 198.51.100.89
  - Suspicious Port Access: 192.0.2.123
```

## Detection Details

### Failed Login Detection
- Monitors authentication-related ports
- Uses sliding time window analysis
- Configurable thresholds for sensitivity

### Port Scan Detection
- Tracks unique ports per IP pair
- Identifies horizontal scanning (many ports, one target)
- Reports scan speed and duration

### Traffic Anomaly Detection
- Baseline calculation using median values
- Suspicious port database includes:
  - 4444 (Metasploit)
  - 31337 (Elite/Backdoor)
  - 6667 (IRC)
  - And more...
- Protocol distribution analysis

## Use Cases

1. **Security Operations Center (SOC)**: Daily log analysis
2. **Incident Response**: Post-breach forensics
3. **Compliance Auditing**: Security monitoring evidence
4. **Threat Hunting**: Proactive threat detection
5. **Network Monitoring**: Baseline establishment

## Recommendations

The script provides actionable recommendations:
1. Block identified malicious IPs
2. Implement rate limiting
3. Enable geo-blocking
4. Harden commonly scanned services
5. Enable IPS rules
6. Conduct incident response for high-severity alerts

## Limitations

- Analyzes historical logs only (not real-time)
- Requires properly formatted CSV input
- Memory usage scales with log file size
- No built-in alerting system (manual review required)

## Future Enhancements

Potential improvements:
- Real-time log streaming support
- Machine learning-based anomaly detection
- GeoIP integration for geographic analysis
- SIEM integration (Splunk, ELK, etc.)
- Email/Slack alerting
- JSON/Syslog format support

## Security Considerations

- Review alerts manually before taking action
- Tune thresholds for your environment
- Correlate with other security tools
- Consider false positive scenarios
- Maintain proper log retention policies

## License

This script is provided as-is for educational and security analysis purposes.

## Contributing

To improve this tool:
1. Adjust detection thresholds based on testing
2. Add support for additional log formats
3. Implement additional detection patterns
4. Enhance reporting capabilities

## Author

Created for security operations and incident response teams.
