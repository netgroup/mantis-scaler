# MANTIS Scaler AI Coding Guidelines

## Architecture Overview
MANTIS Scaler is a distributed malware analysis framework with two-tier architecture:

**Gateway (Linux Master)**: Orchestrates experiments, manages Proxmox VMs, controls network traffic, captures and parses PCAPs
**Guest VMs (Windows Victims)**: Sandboxed malware execution environments with system call tracing

## Key Components & Data Flow

### Core Workflow
1. **VM Revert**: `revert_to_current_snapshot()` restores clean VM state via Proxmox API
2. **Malware Upload**: `RobustClient.upload_program()` sends executable to Windows VM via Flask API
3. **Execution**: `RobustClient.start()` launches malware using Launcher.exe with Mantis driver
4. **Capture**: `tcpdump` filters traffic by VM MAC address during execution
5. **Log Retrieval**: Download CSV system call logs from VM
6. **PCAP Parsing**: `parse_pcap()` cross-references logs with capture to filter relevant traffic
7. **Metadata**: Write infection context (IPs, MACs) to `meta.json`

### Critical Files
- `Gateway/client/client.py`: Main orchestration with `RobustClient` class and `run_campaign()` for batch processing
- `Guest_VM/server.py`: Flask server (`/upload-program`, `/start`, `/stop`, `/get-logs`) running on Windows VMs
- `Gateway/client/pcap_parser_v2.py`: Filters PCAP packets against Mantis CSV logs using timestamp/port matching
- `Gateway/traffic_controller/mantis_gateway_v2.py`: Network controls with HTB bandwidth limits, DDoS protection, dynamic blacklisting
- `Gateway/utility_tool/build_trace.py`: Validates complete trace datasets (logs.txt, clean.pcap, meta.json, source exe)

## Development Workflows

### Environment Setup
- Create `.env` with Proxmox credentials (`PROXMOX_HOST`, `USERNAME`, `TOKEN_NAME`, `TOKEN_VALUE`)
- VMs must route all traffic through Gateway Linux machine
- Windows VMs: Disable Defender, install Mantis driver binaries, manually create `C:\malwareTraces\uploads\` folder
- Run Gateway scripts as root for iptables/tc access

### Testing & Validation
- Use `run_campaign()` for batch malware processing with distributed output to `/mnt/data/Distributed/`
- `CampaignMonitor` provides real-time status via Rich console tables
- Validate traces with `build_trace.py` - requires non-empty logs.txt, valid PCAPs, and source executable
- Test single samples with `main()` function for step-by-step execution

### VM Pool Configuration
VM configurations defined in `VM_POOL` list with Proxmox names, IPs, MACs:
```python
VM_POOL = [
    {"proxmox_name": "Win11-11", "name": "Win11-11", "ip": "10.55.73.111", "port": 5000, "mac": "00:14:22:8F:7D:A1"},
    # ...
]
```

### Network Capture Patterns
- PCAPs captured with `tcpdump -i <interface> -w <file> ether host <mac>`
- Filtered by VM MAC to isolate traffic per sample
- Parsed against Mantis logs using 3-second margin for timestamp correlation
- Clean PCAP contains only packets matching logged system calls

### Error Handling
- `RobustClient.safe_req()` with retry logic for VM communication
- Revert semaphore limits concurrent VM restores to 5
- Crash recovery: Check for `analysis.lock` on VM boot, zip crash logs
- Timeout handling: 600s for revert, 300s for malware execution

### Logging Conventions
- CSV format from Mantis driver: `tstamp,sock_op,pid,tid,ip.proto,srcport`
- Timestamps in Windows LDAP format (100ns intervals from 1601-01-01)
- Convert to Unix: `(tstamp - 116444736000000000) / 1e7`
- Traffic detection: Non-empty logs.txt indicates network activity

## Code Patterns

### Client Communication
Always use `RobustClient` methods for VM interaction:
```python
client = RobustClient(vm_config, trace_name, output_dir)
client.safe_req('POST', '/start', json={'program': path, 'args': ''})
```

### File Organization
- Traces stored in `{output_dir}/{trace_name}/` with `logs.txt`, `{trace_name}.pcap`, `meta.json`
- Distributed campaigns use `/mnt/data/Distributed/5min_v4` base directory
- Source malware preserved in separate directory for validation

### Exception Handling
- Wrap VM operations in try/finally for cleanup (stop capture, write metadata)
- Use `ignore_timeout=True` for long-running malware execution
- Log errors but continue processing in batch campaigns

## Dependencies & Requirements
- `scapy` for PCAP manipulation, `pandas` for log processing
- `python-dotenv` for Proxmox credentials
- `rich` for console monitoring interface
- System: `iptables`, `tc`, `tcpdump`, `iproute2`