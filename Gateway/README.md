# MANTIS Gateway v2.0

**Advanced Network Traffic Controller for Sandbox Environments**

A comprehensive network traffic management solution designed for malware analysis sandboxes. Provides hierarchical bandwidth control, DDoS protection, dynamic IP blacklisting, and real-time monitoring capabilities with automatic system restore functionality.

---

## 🎯 Overview

MANTIS Gateway v2.0 is a Python-based network traffic control system specifically designed for malware analysis sandbox environments. It provides granular control over network bandwidth, implements robust DDoS protection mechanisms, manages dynamic IP/CIDR blacklisting with hot-reload capabilities, and offers real-time traffic monitoring while ensuring complete system restoration upon shutdown.

The tool is built for cybersecurity researchers and malware analysts who need to:
- Control and limit network traffic from potentially malicious samples
- Protect analysis infrastructure from network-based attacks
- Dynamically blacklist IP addresses or CIDR ranges from a monitored file
- Monitor network activity in real-time
- Ensure clean system state after analysis sessions

---

## ✨ Key Features

### 🔐 Traffic Control
- **Hierarchical Token Bucket (HTB)** bandwidth management
- **Per-interface bandwidth limits** with configurable thresholds
- **Port blocking** for specific protocols
- **Traffic shaping** with ingress/egress control

### 🛡️ DDoS Protection
- **SYN flood protection** with rate limiting
- **UDP flood mitigation**
- **ICMP rate limiting**
- **Connection limits** per IP address
- **SSH-specific connection throttling**

### 🚫 Dynamic IP Blacklisting
- **File-based blacklist configuration** (`/blacklist.txt`)
- **IP/CIDR format support** (single IPs and CIDR ranges)
- **Hot-reload capability** - new entries detected every 30 seconds
- **Automatic iptables rule application/removal** without restarting
- **IP validation** with comprehensive format checking
- **Persistent blacklist enforcement** across service restarts

### 📊 Monitoring
- **Real-time traffic statistics** (packets, bytes transferred)
- **Connection tracking** (TCP established, listening sockets)
- **Interface monitoring** with live updates
- **Uptime tracking**
- **Periodic status reports**

### 💾 System Safety
- **Automatic backup** of iptables rules
- **Automatic backup** of Traffic Control configurations
- **Complete restoration** on exit (graceful or forced)
- **Signal handling** for clean shutdown (SIGINT, SIGTERM)

### 🎨 User Interface
- **Interactive setup wizard** for easy configuration
- **Network interface auto-detection**
- **Color-coded terminal output** for better readability
- **JSON configuration file support** for automation
- **Comprehensive logging system**

---

## 💻 System Requirements

### Operating System
- **Linux** (Ubuntu, Debian, CentOS, or similar)
- **Root privileges** required

### Dependencies
- Python 3.6 or higher
- `iptables` (firewall management)
- `tc` (traffic control - part of iproute2 package)
- `ss` (socket statistics - part of iproute2 package)
- `ip` (network interface management)

### Python Modules
All required modules are part of Python standard library:
- `os`, `sys`, `re`, `json`, `time`, `signal`
- `subprocess`, `threading`, `logging`, `datetime`
- `typing`, `argparse`

---

## 🚀 Installation

### 1. Install System Dependencies

**Ubuntu/Debian:**
```bash
sudo apt update
sudo apt install -y iptables iproute2 python3
```

**CentOS/RHEL:**
```bash
sudo yum install -y iptables iproute python3
```

### 2. Download MANTIS Gateway

```bash
# Clone or download the script
chmod +x mantis_gateway_v2.py
```

### 3. Create Blacklist Configuration Directory

```bash
sudo mkdir -p /etc/mantis
sudo touch /etc/mantis/blacklist.txt
sudo chmod 644 /etc/mantis/blacklist.txt
```

---

## 📖 Usage

### Interactive Mode (Recommended for First-Time Users)

Simply run the script with sudo:

```bash
sudo python3 mantis_gateway_v2.py
```

The interactive wizard will guide you through:
1. Network interface selection
2. Bandwidth limit configuration
3. Port blocking setup
4. DDoS protection threshold configuration

### Configuration File Mode (Automation)

Create a JSON configuration file:

```json
{
  "interface": "eth0",
  "bandwidth_limit": 20,
  "blocked_ports": [22, 23, 1433, 3389],
  "syn_rate_limit": 10,
  "udp_rate_limit": 50,
  "icmp_rate_limit": 5,
  "conn_limit": 20,
  "ssh_conn_limit": 3
}
```

Run with configuration file:

```bash
sudo python3 mantis_gateway_v2.py --config config.json
```

### Managing the Blacklist

#### Add IP/CIDR to blacklist

```bash
# Add single IP
echo "192.168.1.100" >> /etc/mantis/blacklist.txt

# Add CIDR range
echo "34.160.111.0/24" >> /etc/mantis/blacklist.txt

# Add multiple entries
cat >> /etc/mantis/blacklist.txt << EOF
8.8.8.8
203.0.113.0/24
10.0.0.0/8
EOF
```

The daemon detects new entries within 30 seconds and automatically applies iptables rules.

#### View active blacklist rules

```bash
# Show all DROP rules in FORWARD chain
sudo iptables -L FORWARD -n | grep DROP

# Or with verbose output
sudo iptables -L FORWARD -v -n
```

#### Remove IP/CIDR from blacklist

```bash
# Remove single entry
sed -i '/192.168.1.100/d' /etc/mantis/blacklist.txt

# The daemon will detect the removal and cleanup iptables rules
```

#### View current blacklist file

```bash
cat /etc/mantis/blacklist.txt
```

---

## 📋 Blacklist File Format

File: `/blacklist.txt`

```
# MANTIS Blacklist Configuration
# Format: One IP or CIDR per line
# Lines starting with # are comments
# Empty lines are ignored

# Single IP addresses
192.168.1.100
8.8.8.8
1.1.1.1

# CIDR ranges
34.160.111.0/24
10.0.0.0/8
172.16.0.0/12
203.0.113.0/24

# Comment out entries to temporarily disable them
# 192.168.2.50
```

---

## 🔍 Monitoring and Verification

### Check Blacklist Status

```bash
# Count active blacklist rules
sudo iptables -L FORWARD -n | grep -c DROP

# Show blacklist rules with packet counts
sudo iptables -L FORWARD -v -n | grep DROP

# Monitor in real-time
watch -n 5 'sudo iptables -L FORWARD -v -n | grep DROP'
```

### View Traffic Statistics

MANTIS displays real-time statistics during execution including:
- Packets transmitted/received
- Bytes transferred
- Connection counts
- DDoS protection events

### Verify Blacklist Enforcement

```bash
# From a VM or test system, attempt connection to blacklisted IP
ping <blacklisted_ip>
# Expected: timeout or "Destination unreachable"

# Check if packets are being dropped
sudo iptables -L FORWARD -v -n | grep DROP
# The packet counter should increase
```

---

## 🛑 Stopping MANTIS Gateway

Press `Ctrl+C` to trigger graceful shutdown. The system will:
1. Stop traffic monitoring
2. Stop blacklist monitoring
3. Remove all blacklist rules from iptables
4. Display final statistics
5. Restore original iptables rules
6. Remove all Traffic Control configurations
7. Exit cleanly

---

## 🐛 Troubleshooting

### Blacklist rules not applying

1. Verify file permissions:
```bash
ls -la /etc/mantis/blacklist.txt
# Should be readable by the process running mantis
```

2. Check for syntax errors:
```bash
grep -v '^#' /etc/mantis/blacklist.txt | grep -v '^$'
# Should show only valid IP/CIDR entries
```

3. Verify iptables chain exists:
```bash
sudo iptables -L FORWARD
# Should show FORWARD chain with rules
```

### Hot-reload not working

The blacklist is checked every 30 seconds. To force a check:
1. Add/remove an entry to the blacklist file
2. Wait up to 30 seconds for automatic detection
3. Check with: `sudo iptables -L FORWARD -v -n`

### Traffic not being limited

1. Verify the gateway is active:
```bash
ps aux | grep mantis_gateway_v2.py
```

2. Check traffic control configuration:
```bash
tc qdisc show
tc class show
```

3. Review logs for errors

---

## 📊 System Architecture

### Components

- **SystemCommandExecutor**: Safe execution of system commands
- **SystemBackup**: Backup and restore of firewall/traffic control configs
- **NetworkDetector**: Auto-detection of network interfaces
- **BlacklistManager**: Dynamic IP/CIDR blacklist with hot-reload
- **TrafficController**: HTB bandwidth management and iptables rules
- **TrafficMonitor**: Real-time traffic statistics collection
- **MANTISGateway**: Main orchestrator and lifecycle manager

### Traffic Flow

```
┌─────────────────────────────────────────────────────┐
│ Incoming Traffic (hazint interface)                 │
│ ↓                                                   │
│ tc ingress qdisc (ifb0 redirect for shaping)       │
│ ↓                                                   │
│ iptables FORWARD chain rules                        │
│ ├─ Blacklist enforcement (DROP)                    │
│ ├─ DDoS protection (rate limits)                   │
│ ├─ Connection limits                               │
│ └─ Port blocking                                    │
│ ↓                                                   │
│ tc egress qdisc (HTB bandwidth control)            │
│ ↓                                                   │
│ Outgoing Traffic (haznet interface)                │
└─────────────────────────────────────────────────────┘
```

---

## 📝 Logging

MANTIS logs all operations to:
- **Console**: Real-time colored output
- **File**: `/var/log/mantis_gateway.log` (when run as daemon)

Enable verbose logging for debugging:
```bash
# Modify log level in code or via environment variable
MANTIS_LOG_LEVEL=DEBUG sudo python3 mantis_gateway_v2.py
```

---

## 🔒 Security Considerations

1. **Root Access**: MANTIS requires root to modify network configurations
2. **Blacklist Validation**: All entries are validated before application
3. **Atomic Operations**: Rules are applied atomically to prevent inconsistent state
4. **Backup/Restore**: Original configurations are always backed up and restored
5. **Hot-Reload Safety**: New rules are validated before old ones are removed

---

## 📜 License

MIT License - See LICENSE file for details

---

## 👥 Contributing

For bug reports, feature requests, or contributions, please contact the MANTIS Team.

---

## 📚 References

- HTB (Hierarchical Token Bucket): https://www.lartc.org/howto/lartc.qdisc.html
- iptables Documentation: https://linux.die.net/man/8/iptables
- Linux Traffic Control: https://linux.die.net/man/8/tc
