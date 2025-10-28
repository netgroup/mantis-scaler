# MANTIS Gateway v2.0

**Advanced Network Traffic Controller for Sandbox Environments**

A comprehensive network traffic management solution designed for malware analysis sandboxes. Provides hierarchical bandwidth control, DDoS protection, and real-time monitoring capabilities with automatic system restore functionality.


## 🎯 Overview

MANTIS Gateway v2.0 is a Python-based network traffic control system specifically designed for malware analysis sandbox environments. It provides granular control over network bandwidth, implements robust DDoS protection mechanisms, and offers real-time traffic monitoring while ensuring complete system restoration upon shutdown.

The tool is built for cybersecurity researchers and malware analysts who need to:
- Control and limit network traffic from potentially malicious samples
- Protect analysis infrastructure from network-based attacks
- Monitor network activity in real-time
- Ensure clean system state after analysis sessions

---

## ✨ Key Features

### 🔐 Traffic Control
- **Hierarchical Token Bucket (HTB)** bandwidth management
- **Per-interface bandwidth limits** with configurable thresholds
- **Port blocking** for specific protocols

### 🛡️ DDoS Protection
- **SYN flood protection** with rate limiting
- **UDP flood mitigation**
- **ICMP rate limiting**
- **Connection limits** per IP address
- **SSH-specific connection throttling**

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

# Make it executable
chmod +x mantis_gateway_v2.py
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

### Stopping MANTIS Gateway

Press `Ctrl+C` to trigger graceful shutdown. The system will:
1. Stop traffic monitoring
2. Display final statistics
3. Restore original iptables rules
4. Remove all Traffic Control configurations
5. Exit cleanly