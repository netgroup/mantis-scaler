#!/usr/bin/env python3
"""
MANTIS Gateway v2.0 - Advanced Network Traffic Controller for Sandbox Environments

A comprehensive network traffic management solution designed for malware analysis
sandboxes. Provides hierarchical bandwidth control, DDoS protection, and real-time
monitoring capabilities with automatic system restore functionality.

Author: MANTIS Team
License: MIT
Version: 2.0.0
"""
import os
import re
import sys
import json
import time
import signal
import subprocess
import threading
import logging
from datetime import datetime
from typing import Dict, List, Optional, Tuple
import argparse

TIMES_TEMP = 30

class Colors:
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    PURPLE = '\033[95m'
    CYAN = '\033[96m'
    WHITE = '\033[97m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'
    END = '\033[0m'


class SystemCommandExecutor:
    """Centralized command execution handler with logging and error management."""

    def __init__(self, logger: Optional[logging.Logger] = None):
        self.logger = logger or logging.getLogger(__name__)

    def execute_command(self, cmd: List[str], check: bool = False,
                       capture_output: bool = True) -> subprocess.CompletedProcess:
        """
        Execute system command with proper error handling and logging.

        Args:
            cmd: Command as list of arguments
            check: Whether to raise exception on non-zero return code
            capture_output: Whether to capture stdout/stderr

        Returns:
            CompletedProcess object with execution results
        """
        try:
            self.logger.debug(f"Executing command: {' '.join(cmd)}")
            result = subprocess.run(cmd, capture_output=capture_output,
                                  text=True, check=check)
            return result
        except subprocess.CalledProcessError as e:
            self.logger.error(f"Command failed: {' '.join(cmd)} - Error: {e}")
            if check:
                raise
            return e
        except Exception as e:
            self.logger.error(f"Unexpected error executing command: {e}")
            raise

    def execute_command_list(self, commands: List[List[str]],
                           ignore_errors: bool = True) -> List[subprocess.CompletedProcess]:
        """
        Execute multiple commands with batch error handling.

        Args:
            commands: List of command lists
            ignore_errors: Whether to continue on command failures

        Returns:
            List of execution results
        """
        results = []
        for cmd in commands:
            try:
                result = self.execute_command(cmd, check=not ignore_errors)
                results.append(result)
            except subprocess.CalledProcessError as e:
                if not ignore_errors:
                    raise
                results.append(e)
                self.logger.warning(f"Command failed but continuing: {' '.join(cmd)}")
        return results


class SystemBackup:
    """Handles backup and restoration of system network configurations."""

    def __init__(self, executor: SystemCommandExecutor):
        self.backup_data = {}
        self.timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.executor = executor
        self.logger = logging.getLogger(f"{__name__}.{self.__class__.__name__}")

    def backup_iptables(self) -> bool:
        """
        Create backup of current iptables rules.

        Returns:
            True if backup successful, False otherwise
        """
        try:
            result = self.executor.execute_command(['sudo', 'iptables-save'], check=True)
            self.backup_data['iptables'] = result.stdout
            print(f"{Colors.GREEN}✓ Iptables backup completed{Colors.END}")
            self.logger.info("Iptables rules backed up successfully")
            return True
        except subprocess.CalledProcessError as e:
            print(f"{Colors.RED}✗ Iptables backup error: {e}{Colors.END}")
            self.logger.error(f"Failed to backup iptables: {e}")
            return False

    def backup_tc(self, interfaces: List[str]) -> bool:
        """
        Create backup of Traffic Control configurations for specified interfaces.

        Args:
            interfaces: List of network interface names to backup

        Returns:
            True if backup successful, False otherwise
        """
        self.backup_data['tc'] = {}

        for iface in interfaces:
            try:
                # Backup qdisc configuration
                qdisc_result = self.executor.execute_command(
                    ['tc', 'qdisc', 'show', 'dev', iface], check=True)

                # Backup class configuration
                class_result = self.executor.execute_command(
                    ['tc', 'class', 'show', 'dev', iface], check=True)

                self.backup_data['tc'][iface] = {
                    'qdisc': qdisc_result.stdout,
                    'class': class_result.stdout
                }

            except subprocess.CalledProcessError:
                # Interface might not have TC configuration
                self.backup_data['tc'][iface] = {'qdisc': '', 'class': ''}
                self.logger.warning(f"No TC configuration found for interface {iface}")

        print(f"{Colors.GREEN}✓ Traffic Control backup completed{Colors.END}")
        self.logger.info(f"TC configurations backed up for {len(interfaces)} interfaces")
        return True

    def restore_all(self) -> bool:
        """
        Restore all backed up system configurations.

        Returns:
            True if restore successful, False otherwise
        """
        print(f"\n{Colors.YELLOW} Restoring original configurations...{Colors.END}")
        success = True

        # Restore iptables rules
        if 'iptables' in self.backup_data:
            success &= self._restore_iptables()

        # Remove TC configurations
        if 'tc' in self.backup_data:
            success &= self._restore_tc()

        return success

    def _restore_iptables(self) -> bool:
        """Restore iptables from backup."""
        try:
            process = subprocess.Popen(['sudo', 'iptables', '--flush'],
                                     stdin=subprocess.PIPE, text=True)
            process = subprocess.Popen(['sudo', 'iptables', '--delete-chain'],
                                     stdin=subprocess.PIPE, text=True)
            process = subprocess.Popen(['sudo', 'iptables-restore'],
                                     stdin=subprocess.PIPE, text=True)
            process.communicate(input=self.backup_data['iptables'])

            if process.returncode == 0:
                print(f"{Colors.GREEN}✓ Iptables restored{Colors.END}")
                self.logger.info("Iptables rules restored successfully")
                return True
            else:
                print(f"{Colors.RED}✗ Iptables restore failed{Colors.END}")
                return False

        except Exception as e:
            print(f"{Colors.RED}✗ Iptables restore error: {e}{Colors.END}")
            self.logger.error(f"Failed to restore iptables: {e}")
            return False

    def _restore_tc(self) -> bool:
        """Remove TC configurations from interfaces."""
        success = True

        for iface in self.backup_data['tc'].keys():
            try:
                # Remove root qdisc (this removes all classes and filters)
                self.executor.execute_command(
                    ['tc', 'filter', 'del', 'dev', iface, 'parent', 'ffff:'], check=False)
                self.executor.execute_command(
                    ['tc', 'qdisc', 'del', 'dev', iface, 'ingress'], check=False)
                self.executor.execute_command(
                    ['tc', 'qdisc', 'del', 'dev', iface, 'root'], check=False)
                self.executor.execute_command(
                    ['tc', 'qdisc', 'del', 'dev', 'ifb0', 'root'], check=False)
                self.executor.execute_command(
                    ['sudo', 'ip', 'link', 'set', 'dev', 'ifb0', 'down'], check=False)
                self.executor.execute_command(
                    ['sudo', 'ip', 'link', 'del', 'ifb0'], check=False)
            except Exception as e:
                self.logger.warning(f"Error removing TC from {iface}: {e}")
                success = False

        print(f"{Colors.GREEN}✓ Traffic Control restored{Colors.END}")
        return success


class NetworkDetector:
    """Network interface detection and information gathering utilities."""

    def __init__(self, executor: SystemCommandExecutor):
        self.executor = executor
        self.logger = logging.getLogger(f"{__name__}.{self.__class__.__name__}")

    def get_local_ipv4_addresses(self) -> List[str]:
        """
        Retrieve IPv4 addresses assigned to active network interfaces.

        Excludes loopback (127.x.x.x) and link-local (169.254.x.x) addresses.

        Returns:
            List of IPv4 addresses as strings
        """
        try:
            result = self.executor.execute_command(['ip', '-4', 'addr', 'show'], check=True)
            ip_pattern = re.compile(r'inet (\d+\.\d+\.\d+\.\d+)/\d+')

            ips = []
            for line in result.stdout.split('\n'):
                match = ip_pattern.search(line)
                if match:
                    ip = match.group(1)
                    # Filter out loopback and link-local addresses
                    if not ip.startswith('127.') and not ip.startswith('169.254.'):
                        ips.append(ip)

            self.logger.info(f"Found {len(ips)} IPv4 addresses: {ips}")
            return ips

        except subprocess.CalledProcessError as e:
            self.logger.error(f"Failed to get IPv4 addresses: {e}")
            return []

    def get_interfaces(self) -> Dict[str, Dict]:
        """
        Get detailed information about network interfaces.

        Returns:
            Dictionary with interface names as keys and interface info as values
        """
        interfaces = {}

        try:
            result = self.executor.execute_command(['ip', 'addr', 'show'], check=True)
            current_iface = None

            for line in result.stdout.split('\n'):
                # Parse interface lines
                if ': ' in line and not line.startswith(' '):
                    parts = line.split(': ')
                    if len(parts) >= 2:
                        # Extract interface name (remove @parent if present)
                        iface_name = parts[1].split('@')[0]

                        # Skip loopback interface
                        if iface_name != 'lo':
                            interfaces[iface_name] = {
                                'name': iface_name,
                                'ip': self.get_local_ipv4_addresses(),
                                'state': 'DOWN'
                            }
                            current_iface = iface_name

                            # Check interface state
                            if 'state UP' in line:
                                interfaces[iface_name]['state'] = 'UP'

                # Parse IP address lines
                elif line.strip().startswith('inet ') and current_iface:
                    ip_part = line.strip().split()[1]
                    interfaces[current_iface]['ip'] = ip_part

            self.logger.info(f"Detected {len(interfaces)} network interfaces")
            return interfaces

        except subprocess.CalledProcessError as e:
            self.logger.error(f"Failed to get network interfaces: {e}")
            return {}


class TrafficController:
    """Advanced traffic control manager using Linux tc (traffic control) and iptables."""

    def __init__(self, interface: str, config: Dict, dos_config: Dict,
                 executor: SystemCommandExecutor, ip_limit: Dict):
        self.interface = interface
        self.config = config
        self.dos_config = dos_config
        self.executor = executor
        self.ip_limit = ip_limit
        self.active_rules = []
        self.logger = logging.getLogger(f"{__name__}.{self.__class__.__name__}")

    def setup_traffic_control(self) -> bool:
        """
        Configure complete traffic control system including bandwidth limits and DDoS protection.

        Returns:
            True if setup successful, False otherwise
        """
        print(f"\n{Colors.BLUE}⚙ Configuring traffic control on {self.interface}...{Colors.END}")

        try:
            # Setup hierarchical bandwidth control
            self._setup_bandwidth_control()

            # Setup DDoS protection rules
            self._setup_dos_protection()

            # Setup ip limit rules
            self._setup_ip_family_blocking()

            print(f"{Colors.GREEN}✓ Traffic control configured{Colors.END}")
            self.logger.info("Traffic control setup completed successfully")
            return True

        except Exception as e:
            print(f"{Colors.RED}✗ Traffic control setup failed: {e}{Colors.END}")
            self.logger.error(f"Traffic control setup failed: {e}")
            return False

    def _setup_bandwidth_control(self):
        """Configure hierarchical Traffic Control using HTB for traffic separation."""

        # Extract configuration parameters
        bandwidth = self.config.get('bandwidth_limit', 20)  # Mbps for restricted traffic
        blocked_ports = self.config.get('blocked_ports', [])

        self.logger.info(f"Setting up bandwidth control: {bandwidth} Mbps limit, "
                        f"{len(blocked_ports)} blocked ports")

        # Clear existing configurations and new iface
        self._clear_existing_qdisc()

        self.setup_egress_tbf(bandwidth, self.interface)
        self.setup_ingress_redirect_to_ifb()
        self.setup_egress_tbf(bandwidth, 'ifb0')

        # Apply port blocking rules
        self._setup_blocked_ports(blocked_ports)

    def _clear_existing_qdisc(self):
        """Remove existing qdisc configurations to start clean."""
        self.executor.execute_command(
            ['sudo', 'modprobe', 'ifb', 'numifbs=1'], check=False)
        self.executor.execute_command(
            ['sudo', 'ip', 'link', 'add', 'ifb0', 'type', 'ifb'], check=False)
        self.executor.execute_command(
            ['sudo', 'ip', 'link', 'set', 'dev', 'ifb0', 'up'], check=False)
        self.executor.execute_command(
            ['sudo', 'tc', 'qdisc', 'del', 'dev', self.interface, 'root'], check=False)
        self.executor.execute_command(
            ['sudo', 'tc', 'qdisc', 'del', 'dev', self.interface, 'ingress'], check=False)
        self.executor.execute_command(
            ['sudo', 'tc', 'qdisc', 'del', 'dev', 'ifb0', 'root'], check=False)

    def setup_egress_tbf(self, bandwidth: int, interface):
        # Egress TBF su IF
        cmd = [
            'sudo', 'tc', 'qdisc', 'add', 'dev', interface, 'root',
            'handle', '1:', 'tbf',
            'rate', f'{bandwidth}mbit',
            'burst', '32k',
            'latency', '400ms'
        ]
        self.executor.execute_command(cmd, check=False)
        self.logger.info(
            f"Egress TBF configurato su {interface}: rate={bandwidth}")

    def setup_ingress_redirect_to_ifb(self):
        # Redirect ingress verso ifb0
        self.executor.execute_command(['sudo', 'tc', 'qdisc', 'add', 'dev', self.interface, 'ingress', 'handle', 'ffff:'], check=True)
        self.executor.execute_command([
            'sudo', 'tc', 'filter', 'add', 'dev', self.interface, 'parent', 'ffff:',
            'protocol', 'ip', 'u32',
            'match', 'u32', '0', '0',
            'action', 'mirred', 'egress', 'redirect', 'dev', 'ifb0'
        ], check=False)
        self.logger.info(f"Ingress redirect configurato: {self.interface} → ifb0")

    def _setup_blocked_ports(self, blocked_ports: List[int]):
        """
        Configure iptables rules to block specified ports.

        Args:
            blocked_ports: List of port numbers to block
        """
        if not blocked_ports:
            return

        block_commands = []

        for port in blocked_ports:
            block_commands.append([
                'sudo','iptables', '-A', 'FORWARD', '-o', self.interface,
                '-p', 'tcp', '--dport', str(port), '-j', 'DROP'
            ])

        self.executor.execute_command_list(block_commands, ignore_errors=True)
        self.logger.info(f"Port blocking configured for {len(blocked_ports)} ports")

    def _setup_dos_protection(self):
        """
        Configure comprehensive DDoS protection using iptables rate limiting.

        Implements multiple layers of protection including SYN flood protection,
        UDP flood protection, ICMP rate limiting, and connection limits.
        """
        dos = self.dos_config

        if dos["enable"] == False:
            return

        protection_commands = [
            # ===== CHAIN FORWARD - Base Rules =====

            # SYN flood protection - per-source IP rate limiting
            ['sudo', 'iptables', '-A', 'FORWARD', '-i', self.interface, '-p', 'tcp', '--syn',
             '-m', 'hashlimit', '--hashlimit-name', 'syn_flood_in',
             '--hashlimit-above', f'{dos["syn_rate_limit"]}/sec',
             '--hashlimit-burst', '5', '--hashlimit-mode', 'srcip',
             '--hashlimit-srcmask', '32', '-j', 'DROP'],

            # ICMP rate limiting - per-source IP (ping flood protection)
            ['sudo', 'iptables', '-A', 'FORWARD', '-i', self.interface, '-p', 'icmp',
             '-m', 'hashlimit', '--hashlimit-name', 'icmp_flood_in',
             '--hashlimit-above', f'{dos["icmp_rate_limit"]}/sec',
             '--hashlimit-burst', '3', '--hashlimit-mode', 'srcip',
             '--hashlimit-srcmask', '32', '-j', 'DROP'],

            # TCP connection limit
            ['sudo', 'iptables', '-A', 'FORWARD', '-i', self.interface, '-p', 'tcp', '--syn',
             '-m', 'connlimit', '--connlimit-above', str(dos["conn_limit"]),
             '--connlimit-mask', '32', '-j', 'DROP'],

            # SSH specific: limit new connections per IP (da attacchi brute force)
            ['sudo', 'iptables', '-A', 'FORWARD', '-i', self.interface, '-p', 'tcp',
             '--dport', '22', '-m', 'connlimit', '--connlimit-above',
             str(dos["ssh_conn_limit"]), '--connlimit-mask', '32', '-j', 'DROP'],

            # ===== OUTBOUND RATE LIMITING (from LAN to Internet) =====

            # SYN rate limit
            ['sudo', 'iptables', '-A', 'FORWARD', '-o', self.interface, '-p', 'tcp', '--syn',
             '-m', 'hashlimit', '--hashlimit-name', 'syn_flood_out',
             '--hashlimit-above', f'{dos["syn_rate_limit"]}/sec', '--hashlimit-burst', '100',
             '--hashlimit-mode', 'srcip', '--hashlimit-srcmask', '32',
             '-j', 'DROP'],

            # UDP rate limit (DDoS botnet protection)
            ['sudo', 'iptables', '-A', 'FORWARD', '-o', self.interface, '-p', 'udp',
             '-m', 'hashlimit', '--hashlimit-name', 'udp_flood_out',
             '--hashlimit-above', f'{dos["udp_rate_limit"]}/sec',
             '--hashlimit-burst', '100', '--hashlimit-mode', 'srcip',
             '--hashlimit-srcmask', '32', '-j', 'DROP'],

            # ICMP rate limit
            ['sudo', 'iptables', '-A', 'FORWARD', '-o', self.interface, '-p', 'icmp',
             '-m', 'hashlimit', '--hashlimit-name', 'icmp_flood_out',
             '--hashlimit-above', f'{dos["icmp_rate_limit"]}/sec',
             '--hashlimit-burst', '50', '--hashlimit-mode', 'srcip',
             '--hashlimit-srcmask', '32', '-j', 'DROP'],

            # Connection limit (prevent resource exhaustion)
            ['sudo', 'iptables', '-A', 'FORWARD', '-o', self.interface,
             '-m', 'connlimit', '--connlimit-above', str(dos["conn_limit"]),
             '--connlimit-mask', '32', '--connlimit-saddr', '-j', 'DROP'],
        ]

        self.executor.execute_command_list(protection_commands, ignore_errors=True)
        self.logger.info("DDoS protection rules configured")

    def _setup_ip_family_blocking(self):
        """
        Configure IP family blocking for private network ranges.

        Blocks outbound and inbound traffic from specified private IP families
        to prevent malware communication with local/private networks.
        """
        selected_families = self.ip_limit
        if not selected_families:
            return

        blocking_commands = []

        self.logger.info(f"Setting up IP family blocking for: {', '.join(selected_families)}")

        blocking_commands.extend([
             ['sudo', 'iptables', '-I', 'INPUT', '1', '-m', 'conntrack', '--ctstate', 'ESTABLISHED,RELATED', '-j', 'ACCEPT']
        ])

        for ip_family in selected_families:
            blocking_commands.extend([
                ['sudo', 'iptables', '-A', 'INPUT', '-s', ip_family, '-j', 'DROP'],
                ['sudo', 'iptables', '-A', 'FORWARD', '-s', ip_family, '-d', '192.168.0.0/16', '-j', 'DROP'],
                ['sudo', 'iptables', '-A', 'FORWARD', '-s', ip_family, '-d', '10.0.0.0/8', '-j', 'DROP'],
                ['sudo', 'iptables', '-A', 'FORWARD', '-s', ip_family, '-d', '172.16.0.0/12', '-j', 'DROP']
            ])

        # Execute all blocking commands
        self.executor.execute_command_list(blocking_commands, ignore_errors=True)

        self.logger.info(f"IP family blocking configured for {len(selected_families)} ranges")

        # Print summary
        print(f"{Colors.GREEN}✓ IP Family Blocking Setup Complete{Colors.END}")
        print(f"  Blocked ranges: {', '.join(selected_families)}")
        print(f"  Total rules added: {len(blocking_commands)}")


class InteractiveSetup:
    """Interactive configuration setup for gateway parameters."""

    @staticmethod
    def print_banner():
        """Display application banner with version information."""
        banner = f"""
{Colors.CYAN}{Colors.BOLD}
╔══════════════════════════════════════════════════════════════╗
║                        MANTIS Gateway 2.0                    ║
║                Portable Sandbox Traffic Controller           ║
║                                                              ║
║              Plug-and-Play Zero-Config Auto-Restore          ║
╚══════════════════════════════════════════════════════════════╝{Colors.END}"""
        print(banner)

    @staticmethod
    def select_interface(current_interface: Optional[str] = None,
                        executor: SystemCommandExecutor = None) -> str:
        """
        Interactive network interface selection with auto-detection.

        Args:
            current_interface: Pre-selected interface name (optional)
            executor: Command executor for interface detection

        Returns:
            Selected network interface name
        """
        if not executor:
            executor = SystemCommandExecutor()

        network_detector = NetworkDetector(executor)
        interfaces = network_detector.get_interfaces()

        if not interfaces:
            print(f"{Colors.RED}✗ No network interfaces found{Colors.END}")
            sys.exit(1)

        # Return pre-selected interface if valid
        if current_interface and current_interface in interfaces:
            print(f"{Colors.GREEN}✓ Interface set from parameter: {current_interface}{Colors.END}")
            return current_interface
        elif current_interface:
            print(f"{Colors.YELLOW}✗ Interface '{current_interface}' not found, "
                  f"proceeding with manual selection{Colors.END}")

        # Interactive interface selection
        print(f"\n{Colors.BOLD}  Network Interface Selection{Colors.END}")
        print("─" * 50)

        interface_list = list(interfaces.keys())
        for i, (name, info) in enumerate(interfaces.items(), 1):
            status_color = Colors.GREEN if info['state'] == 'UP' else Colors.RED
            ip_info = info['ip'] if info['ip'] else 'N/A'
            print(f"{Colors.CYAN}{i}.{Colors.END} {name} "
                  f"({status_color}{info['state']}{Colors.END}) - IP: {ip_info}")

        # User selection loop
        while True:
            try:
                choice = input(f"{Colors.YELLOW}Select interface [1-{len(interface_list)}]: {Colors.END}")
                idx = int(choice) - 1

                if 0 <= idx < len(interface_list):
                    selected = interface_list[idx]
                    print(f"{Colors.GREEN}✓ Selected interface: {selected}{Colors.END}")
                    return selected
                else:
                    print(f"{Colors.RED}✗ Invalid choice{Colors.END}")

            except (ValueError, KeyboardInterrupt):
                print(f"\n{Colors.RED}✗ Operation cancelled{Colors.END}")
                sys.exit(0)

    @staticmethod
    def select_traffic_limits(current_config: Optional[Dict] = None,
                            args_passed: bool = False) -> Dict:
        """
        Configure traffic control limits with validation.

        Args:
            current_config: Pre-configured limits (optional)
            args_passed: Whether configuration was passed as arguments

        Returns:
            Dictionary containing traffic control configuration
        """
        # Validate pre-configured settings
        if current_config is not None:
            valid = True
            try:
                bandwidth = int(current_config.get('bandwidth_limit', 20))
                if bandwidth <= 0:
                    valid = False

                ports = current_config.get('blocked_ports', [])
                if not all(isinstance(p, int) and 0 < p < 65536 for p in ports):
                    valid = False

            except (ValueError, TypeError):
                valid = False

            if valid and args_passed:
                print(f"\n{Colors.GREEN}✓ Traffic limits loaded from configuration:{Colors.END}")
                print(f"{Colors.GREEN}  Bandwidth limit: {bandwidth} Mbps{Colors.END}")
                print(f"{Colors.GREEN}  Blocked ports: {ports}{Colors.END}")
                return current_config
            elif args_passed:
                print(f"{Colors.YELLOW}✗ Invalid traffic configuration, "
                      f"switching to interactive mode{Colors.END}")

        # Interactive configuration
        print(f"\n{Colors.BOLD}⚙️ Traffic Limits Configuration{Colors.END}")
        print("─" * 50)

        config = {}

        # Bandwidth limit configuration
        while True:
            try:
                bandwidth_input = input(
                    f"{Colors.YELLOW}Total bandwidth limit in Mbps [20]: {Colors.END}") or "20"
                bandwidth = int(bandwidth_input)

                if bandwidth <= 0:
                    print(f"{Colors.RED}✗ Bandwidth must be positive{Colors.END}")
                    continue

                config['bandwidth_limit'] = bandwidth
                print(f"{Colors.GREEN}✓ Bandwidth limit: {bandwidth} Mbps{Colors.END}")
                break

            except ValueError:
                print(f"{Colors.RED}✗ Enter a valid number{Colors.END}")

        # Port blocking configuration
        print(f"\n{Colors.CYAN} Port Blocking Configuration{Colors.END}")
        print("Common malware ports: 22 (SSH), 23 (Telnet), 1433 (SQL), 3389 (RDP)")

        blocked_input = input(
            f"{Colors.YELLOW}Ports to block [22,23,1433,3389] (comma-separated): {Colors.END}")

        if blocked_input.strip():
            try:
                ports = [int(p.strip()) for p in blocked_input.split(',')]
                # Validate port numbers
                valid_ports = [p for p in ports if 0 < p < 65536]

                if len(valid_ports) != len(ports):
                    print(f"{Colors.YELLOW}⚠ Some invalid ports were filtered out{Colors.END}")

                config['blocked_ports'] = valid_ports
                print(f"{Colors.GREEN}✓ Blocked ports: {valid_ports}{Colors.END}")

            except ValueError:
                print(f"{Colors.GREEN}✓ No ports blocked (invalid input){Colors.END}")
                config['blocked_ports'] = []
        else:
            print(f"{Colors.GREEN}✓ No ports blocked{Colors.END}")
            config['blocked_ports'] = []

        return config

    @staticmethod
    def select_dos_protection(current_config: Optional[Dict] = None,
                            args_passed: bool = False) -> Dict:
        """
        Configure DDoS protection thresholds with validation.

        Args:
            current_config: Pre-configured DDoS settings (optional)
            args_passed: Whether configuration was passed as arguments

        Returns:
            Dictionary containing DDoS protection configuration
        """
        # Default protection thresholds
        defaults = {
            'syn_rate_limit': 0,      # SYN packets per second
            'udp_rate_limit': 0,      # UDP packets per second
            'icmp_rate_limit': 0,      # ICMP packets per second
            'conn_limit': 0,          # Concurrent TCP connections
            'ssh_conn_limit': 0        # Concurrent SSH connections
        }

        # Validate pre-configured settings
        if current_config:
            valid = True
            try:
                for key in defaults:
                    value = int(current_config.get(key, defaults[key]))
                    if value < 0:
                        valid = False
                        break

                if valid and args_passed:
                    config = {}
                    print(f"\n{Colors.GREEN}✓ DDoS protection loaded from configuration{Colors.END}")
                    for key in defaults:
                        config[key] = int(current_config.get(key, defaults[key]))
                        print(f"{Colors.GREEN}  {key.replace('_', ' ').title()}: {config[key]}{Colors.END}")
                    return config
                elif args_passed:
                    print(f"{Colors.YELLOW}✗ Invalid DDoS configuration, "
                          f"switching to interactive mode{Colors.END}")

            except (ValueError, TypeError):
                if args_passed:
                    print(f"{Colors.YELLOW}✗ Invalid DDoS configuration format{Colors.END}")

        # Interactive configuration
        print(f"\n{Colors.BOLD}🛡 DDoS Protection Configuration{Colors.END}")
        print("─" * 50)

        config = {}
        config["enable"] = True

        for key, default in defaults.items():
            while True:
                try:
                    prompt = f"{Colors.YELLOW}{key.replace('_', ' ').title()} [{default}]: {Colors.END}"
                    value_input = input(prompt) or str(default)
                    value = int(value_input)

                    if value < 0:
                        print(f"{Colors.RED}✗ Value must be non-negative{Colors.END}")
                        continue
                    if value == 0 and config["enable"] == True:
                        config["enable"] = False
                        print(f"{Colors.GREEN}✓ DDos Protection is disable{Colors.END}")
                        return config
                    config[key] = value
                    print(f"{Colors.GREEN}✓ {key.replace('_', ' ').title()}: {value}{Colors.END}")
                    break

                except ValueError:
                    print(f"{Colors.RED}✗ Enter a valid integer{Colors.END}")

        return config

    @staticmethod
    def select_private_ip_families(pre_selected: Optional[List[str]] = None) -> List[str]:
        """
        Interactive private IP family selection for blocking with iptables.

        Private IP ranges (RFC 1918):
        - 10.0.0.0/8 (Class A): 10.0.0.0 to 10.255.255.255
        - 172.16.0.0/12 (Class B): 172.16.0.0 to 172.31.255.255
        - 192.168.0.0/16 (Class C): 192.168.0.0 to 192.168.255.255

        Args:
            pre_selected: List of pre-selected IP families (optional)
                         Accepted values: ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']

        Returns:
            List of selected private IP family ranges
        """

        # Define private IP families with descriptions
        ip_families = {
            '10.0.0.0/8': {
                'description': 'Class A Private Range',
                'details': '10.0.0.0 - 10.255.255.255 (16,777,216 addresses)',
                'common_use': 'Large enterprise networks'
            },
            '172.16.0.0/12': {
                'description': 'Class B Private Range',
                'details': '172.16.0.0 - 172.31.255.255 (1,048,576 addresses)',
                'common_use': 'Docker networks, medium enterprises'
            },
            '192.168.0.0/16': {
                'description': 'Class C Private Range',
                'details': '192.168.0.0 - 192.168.255.255 (65,536 addresses)',
                'common_use': 'Home/small office networks'
            }
        }

        selected_families = []

        # Validate and use pre-selected families
        if pre_selected:
            valid_families = [ip for ip in pre_selected if ip in ip_families]
            if valid_families:
                print(f"{Colors.GREEN}✓ IP families set from parameters:{Colors.END}")
                for ip in valid_families:
                    print(f"  • {ip} - {ip_families[ip]['description']}")
                    selected_families.append(ip)
                return selected_families
            else:
                print(f"{Colors.YELLOW}✗ Invalid pre-selected families, proceeding with manual selection{Colors.END}")

        # Interactive IP family selection
        print(f"\n{Colors.BOLD} Private IP Family Selection for Blocking{Colors.END}")
        print("─" * 70)
        print(f"{Colors.CYAN}Select which private IP ranges to block:{Colors.END}\n")

        family_list = list(ip_families.keys())
        selections = {}

        # Display all options
        for i, (cidr, info) in enumerate(ip_families.items(), 1):
            selections[str(i)] = cidr
            print(f"{Colors.CYAN}{i}.{Colors.END} {cidr}")
            print(f"   {Colors.BOLD}{info['description']}{Colors.END}")
            print(f"   {info['details']}")
            print(f"   Common use: {Colors.YELLOW}{info['common_use']}{Colors.END}\n")

        # Interactive selection loop
        print(f"{Colors.BOLD}Enter choices (comma-separated, e.g., '1,3' or 'all'):{Colors.END}")
        print(f"{Colors.YELLOW}You can select: 'all' | 'none' | specific numbers{Colors.END}\n")

        while True:
            try:
                choice = input(f"{Colors.YELLOW}Your selection: {Colors.END}").strip().lower()

                if choice == 'all':
                    selected_families = family_list
                    break
                elif choice == 'none':
                    selected_families = []
                    break
                else:
                    # Parse comma-separated choices
                    choices = [c.strip() for c in choice.split(',')]
                    selected_families = []

                    for c in choices:
                        if c in selections:
                            selected_families.append(selections[c])
                        else:
                            selected_families = []
                            break
                    if not selected_families and choice:
                        selected_families = []
                        break
                    break

            except (ValueError, KeyboardInterrupt) as e:
                print(f"\n{Colors.RED}✗ Operation cancelled{Colors.END}")
                selected_families = []
                break

        # Display selected families
        print(f"\n{Colors.GREEN}✓ Selected IP families for blocking:{Colors.END}")
        if selected_families:
            for ip in selected_families:
                print(f"  • {ip_families[ip]['description']}: {ip}")
        else:
            print(f"  {Colors.YELLOW}None selected{Colors.END}")

        return selected_families


class TrafficMonitor:
    """Real-time network traffic monitoring and statistics collection."""

    def __init__(self, interface: str, executor: SystemCommandExecutor):
        self.interface = interface
        self.executor = executor
        self.running = False
        self.stats = {
            'start_time': None,
            'tcp_established': 0,
            'tcp_listen': 0,
            'udp_listen': 0,
            'tx_packets': 0,
            'rx_packets': 0,
            'tx_bytes_transferred': 0,
            'rx_bytes_transferred': 0
        }

        # Baseline counters for relative measurements
        self.delta_counters = {'rx_bytes': 0, 'tx_bytes': 0,
                               'rx_packets': 0, 'tx_packets': 0}

        self.logger = logging.getLogger(f"{__name__}.{self.__class__.__name__}")
        self._reset_delta_counters()

    def start_monitoring(self):
        """Start background monitoring thread."""
        self.running = True
        self.stats['start_time'] = datetime.now()

        monitor_thread = threading.Thread(target=self._monitor_loop, daemon=True)
        monitor_thread.start()

        self.logger.info("Traffic monitoring started")

    def stop_monitoring(self):
        """Stop monitoring gracefully."""
        self.running = False
        self.logger.info("Traffic monitoring stopped")

    def _monitor_loop(self):
        """Main monitoring loop executed in background thread."""
        while self.running:
            try:
                # Update interface statistics
                self._update_interface_stats()

                # Update connection statistics
                self._update_connection_stats()

                time.sleep(TIMES_TEMP)  # Update every TIMES_TEMP seconds

            except Exception as e:
                self.logger.error(f"Monitoring error: {e}")
                time.sleep(5)  # Wait longer on errors

    def _read_interface_counters(self) -> Tuple[int, int, int, int]:
        """
        Read network interface counters from /sys filesystem.

        Returns:
            Tuple of (rx_bytes, tx_bytes, rx_packets, tx_packets)
        """
        try:
            with open(f'/sys/class/net/{self.interface}/statistics/rx_bytes', 'r') as f:
                rx_bytes = int(f.read().strip())

            with open(f'/sys/class/net/{self.interface}/statistics/tx_bytes', 'r') as f:
                tx_bytes = int(f.read().strip())

            with open(f'/sys/class/net/{self.interface}/statistics/rx_packets', 'r') as f:
                rx_packets = int(f.read().strip())

            with open(f'/sys/class/net/{self.interface}/statistics/tx_packets', 'r') as f:
                tx_packets = int(f.read().strip())

            return rx_bytes, tx_bytes, rx_packets, tx_packets

        except (IOError, ValueError) as e:
            self.logger.error(f"Failed to read interface counters: {e}")
            return 0, 0, 0, 0

    def _reset_delta_counters(self):
        """Reset baseline counters for relative measurements."""
        rx_bytes, tx_bytes, rx_packets, tx_packets = self._read_interface_counters()
        self.delta_counters = {
            'rx_bytes': rx_bytes,
            'tx_bytes': tx_bytes,
            'rx_packets': rx_packets,
            'tx_packets': tx_packets
        }

    def delta_bytes(self, curr: int, prev: int, max_uint64=2 ** 64) -> int:
        """ Calculate the difference between two 64-bit network byte counters,
        correctly handling wrap-around (overflow) of the counter."""
        return (curr - prev) % max_uint64

    def _update_interface_stats(self):
        """Update interface transfer statistics."""
        try:
            rx_bytes, tx_bytes, rx_packets, tx_packets = self._read_interface_counters()

            # Calculate relative transfers since monitoring started
            self.stats['tx_bytes_transferred'] = self.delta_bytes(int(tx_bytes), int(self.delta_counters['tx_bytes']))
            self.stats['rx_bytes_transferred'] = self.delta_bytes(int(rx_bytes), int(self.delta_counters['rx_bytes']))
            self.stats['tx_packets'] = self.delta_bytes(int(tx_packets), int(self.delta_counters['tx_packets']))
            self.stats['rx_packets'] = self.delta_bytes(int(rx_packets), int(self.delta_counters['rx_packets']))
            self.delta_counters['tx_bytes'] = tx_bytes
            self.delta_counters['rx_bytes'] = rx_bytes
            self.delta_counters['tx_packets'] = tx_packets
            self.delta_counters['rx_packets'] = rx_packets

        except Exception as e:
            self.logger.error(f"Failed to update interface statistics: {e}")

    def _update_connection_stats(self):
        """Update network connection statistics using ss command."""
        try:
            # Count established TCP connections
            result_est = self.executor.execute_command(['ss', '-tn', 'state', 'established'])
            if hasattr(result_est, 'stdout'):
                est_lines = result_est.stdout.strip().split('\n')
                self.stats['tcp_established'] = max(len(est_lines) - 1, 0)  # Exclude header

            # Count listening TCP sockets
            result_listen = self.executor.execute_command(['ss', '-tnl'])
            if hasattr(result_listen, 'stdout'):
                listen_lines = result_listen.stdout.strip().split('\n')
                self.stats['tcp_listen'] = max(len(listen_lines) - 1, 0)

            # Count UDP sockets
            result_udp = self.executor.execute_command(['ss', '-un'])
            if hasattr(result_udp, 'stdout'):
                udp_lines = result_udp.stdout.strip().split('\n')
                self.stats['udp_listen'] = max(len(udp_lines) - 1, 0)

        except Exception as e:
            self.logger.error(f"Failed to update connection statistics: {e}")

    def get_stats(self) -> Dict:
        """
        Get current monitoring statistics.

        Returns:
            Dictionary containing current statistics
        """
        if self.stats['start_time']:
            uptime = datetime.now() - self.stats['start_time']
            self.stats['uptime_seconds'] = int(uptime.total_seconds())

        return self.stats.copy()

    def print_status(self):
        """Print formatted status information."""
        stats = self.get_stats()
        uptime = stats.get('uptime_seconds', 0)

        print(f"\n{Colors.BOLD} MANTIS Gateway Stats last {TIMES_TEMP}s{Colors.END}")
        print("─" * 40)
        print(f" Interface: {Colors.CYAN}{self.interface}{Colors.END}")
        print(f"⏱ Uptime: {Colors.GREEN}{uptime // 3600:02d}:{(uptime % 3600) // 60:02d}:{uptime % 60:02d}{Colors.END}")

        total_packets = stats.get('tx_packets', 0) + stats.get('rx_packets', 0)
        total_bytes = stats.get('tx_bytes_transferred', 0) + stats.get('rx_bytes_transferred', 0)

        print(f" Packets TX: {Colors.YELLOW}{stats.get('tx_packets', 0):,}{Colors.END} "
              f"RX: {Colors.YELLOW}{stats.get('rx_packets', 0):,}{Colors.END} "
              f"Total: {Colors.YELLOW}{total_packets:,}{Colors.END}")

        print(f" Bytes TX: {Colors.PURPLE}{stats.get('tx_bytes_transferred', 0):,}{Colors.END} "
              f"RX: {Colors.PURPLE}{stats.get('rx_bytes_transferred', 0):,}{Colors.END} "
              f"Total: {Colors.PURPLE}{total_bytes:,}{Colors.END}")

    def print_connection_stats(self):
        """Print network connection statistics."""
        print(f"\n{Colors.BOLD}🌐 Gateway Connection Statistics{Colors.END}")
        print("─" * 40)
        print(f" Interface: {Colors.CYAN}{self.interface}{Colors.END}")
        print(f" TCP Established: {Colors.GREEN}{self.stats.get('tcp_established', 0)}{Colors.END}")
        print(f" TCP Listening: {Colors.YELLOW}{self.stats.get('tcp_listen', 0)}{Colors.END}")
        print(f" UDP Sockets: {Colors.PURPLE}{self.stats.get('udp_listen', 0)}{Colors.END}")


class BlacklistManager:
    """Manage dynamic IP/CIDR blacklist from file with hot-reload."""
    
    def __init__(self, executor: SystemCommandExecutor, blacklist_file: str = "/etc/mantis/blacklist.txt"):
        directory = os.path.dirname(self.blacklist_file)
        if directory:
            try:
                os.makedirs(directory, exist_ok=True)
            except OSError as e:
                self.logger.error(f"Failed to create directory {directory}: {e}")
        if not os.path.exists(self.blacklist_file):
            try:
                with open(self.blacklist_file, 'a'):
                    pass 
                self.logger.info(f"Created empty blacklist file: {self.blacklist_file}")
            except OSError as e:
                self.logger.error(f"Failed to create file {self.blacklist_file}: {e}")        
        self.executor = executor
        self.blacklist_file = blacklist_file
        self.current_blacklist = set()
        self.logger = logging.getLogger(f"{__name__}.{self.__class__.__name__}")
        self.running = False
    
    def load_blacklist_from_file(self) -> set:
        """Load IP/CIDR entries from blacklist file."""
        entries = set()
        if not os.path.exists(self.blacklist_file):
            self.logger.warning(f"Blacklist file not found: {self.blacklist_file}")
            return entries
        try:
            with open(self.blacklist_file, 'r') as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith('#'):
                        continue
                    if self._validate_ip_or_cidr(line):
                        entries.add(line)
            self.logger.info(f"Loaded {len(entries)} entries from blacklist")
            return entries
        except IOError as e:
            self.logger.error(f"Failed to read blacklist file: {e}")
            return entries

    @staticmethod
    def _validate_ip_or_cidr(entry: str) -> bool:
        """Validate IP address or CIDR notation."""
        ipv4_pattern = r'^(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?$'
        if not re.match(ipv4_pattern, entry):
            return False
        if '/' in entry:
            try:
                prefix = int(entry.split('/')[1])
                return 0 <= prefix <= 32
            except (ValueError, IndexError):
                return False
        try:
            parts = entry.split('/')[0].split('.')
            return all(0 <= int(octet) <= 255 for octet in parts)
        except (ValueError, IndexError):
            return False

    def apply_blacklist_rules(self, entries: set) -> bool:
        """Apply iptables rules to block blacklisted IPs/CIDRs in FORWARD chain."""
        if not entries:
            return True
        commands = []
        for entry in entries:
            commands.append(['sudo', 'iptables', '-A', 'FORWARD', '-s', entry, '-j', 'DROP'])
            commands.append(['sudo', 'iptables', '-A', 'FORWARD', '-d', entry, '-j', 'DROP'])
        self.executor.execute_command_list(commands, ignore_errors=True)
        self.logger.info(f"Applied {len(entries)} blacklist rules {commands}")
        print(f"{Colors.GREEN}✓ Blacklist: {len(entries)} rules applied{Colors.END}")
        return True

    def remove_blacklist_rules(self, entries: set) -> bool:
        """Remove blacklist iptables rules from FORWARD chain."""
        commands = []
        for entry in entries:
            commands.append(['sudo', 'iptables', '-D', 'FORWARD', '-s', entry, '-j', 'DROP'])
            commands.append(['sudo', 'iptables', '-D', 'FORWARD', '-d', entry, '-j', 'DROP'])
        self.executor.execute_command_list(commands, ignore_errors=True)
        self.logger.info(f"Removed {len(entries)} blacklist rules")
        return True

    def hot_reload_blacklist(self) -> bool:
        """Check for blacklist changes and reload if needed."""
        new_blacklist = self.load_blacklist_from_file()
        added = new_blacklist - self.current_blacklist
        removed = self.current_blacklist - new_blacklist
        if not added and not removed:
            return False
        if added:
            self.logger.info(f"Added: {added}")
            print(f"{Colors.CYAN} New blacklist: {', '.join(added)}{Colors.END}")
            self.apply_blacklist_rules(added)
        if removed:
            self.logger.info(f"Removed: {removed}")
            print(f"{Colors.YELLOW} Removed: {', '.join(removed)}{Colors.END}")
            self.remove_blacklist_rules(removed)
        self.current_blacklist = new_blacklist
        return True

    def start_monitoring(self, check_interval: int = 30):
        """Start background monitoring thread."""
        self.running = True
        monitor_thread = threading.Thread(target=self._monitor_loop, args=(check_interval,), daemon=True)
        monitor_thread.start()
        self.logger.info(f"Blacklist monitoring started (interval: {check_interval}s)")

    def _monitor_loop(self, check_interval: int):
        """Background loop for periodic blacklist checks."""
        while self.running:
            try:
                self.hot_reload_blacklist()
                time.sleep(check_interval)
            except Exception as e:
                self.logger.error(f"Blacklist monitoring error: {e}")
                time.sleep(check_interval)

    def stop_monitoring(self):
        """Stop the monitoring thread."""
        self.running = False

    def cleanup(self):
        """Remove all blacklist rules."""
        if self.current_blacklist:
            self.remove_blacklist_rules(self.current_blacklist)


class MANTISGateway:
    """Main MANTIS Gateway application controller."""

    def __init__(self):
        self.interface = None
        self.config = {}
        self.dos_config = {}
        self.args_passed = False

        # Initialize core components
        self.executor = SystemCommandExecutor()
        self.backup = SystemBackup(self.executor)
        self.traffic_controller = None
        self.monitor = None
        self.running = False
        self.blacklist_manager = None

        # Setup logging
        self.logger = self._setup_logging()

        # Setup signal handlers for graceful shutdown
        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)

    def _setup_logging(self) -> logging.Logger:
        """Configure application logging."""
        logger = logging.getLogger(__name__)
        logger.setLevel(logging.INFO)

        # Console handler for important messages
        handler = logging.StreamHandler()
        handler.setLevel(logging.WARNING)
        formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
        handler.setFormatter(formatter)
        logger.addHandler(handler)

        return logger

    def _signal_handler(self, signum, frame):
        """
        Handle termination signals for graceful shutdown.

        Args:
            signum: Signal number
            frame: Current stack frame
        """
        print(f"\n{Colors.YELLOW} Received termination signal ({signum})...{Colors.END}")
        self.logger.info(f"Termination signal received: {signum}")
        self.shutdown()

    def run(self):
        """Execute main gateway application flow."""
        try:
            # Validate root privileges
            if os.geteuid() != 0:
                print(f"{Colors.RED}✗ Root privileges required (run with sudo){Colors.END}")
                sys.exit(1)

            # Display application banner
            InteractiveSetup.print_banner()

            # Interactive configuration setup
            self.interface = InteractiveSetup.select_interface(
                self.config.get('interface'), self.executor)

            self.config = InteractiveSetup.select_traffic_limits(
                self.config, self.args_passed)

            self.dos_config = InteractiveSetup.select_dos_protection(
                self.config, self.args_passed)

            self.ip_limit = InteractiveSetup.select_private_ip_families()

            # Create system backups
            print(f"\n{Colors.BLUE} Creating System Configuration Backup{Colors.END}")
            self.backup.backup_iptables()
            self.backup.backup_tc([self.interface])

            # Initialize traffic controller
            self.traffic_controller = TrafficController(
                self.interface, self.config, self.dos_config, self.executor, self.ip_limit)

            if not self.traffic_controller.setup_traffic_control():
                raise Exception("Traffic control setup failed")

            print(f"\n{Colors.BLUE} Initializing Blacklist Manager{Colors.END}")
            self.blacklist_manager = BlacklistManager(self.executor)
            initial_blacklist = self.blacklist_manager.load_blacklist_from_file()
            if initial_blacklist:
                self.blacklist_manager.current_blacklist = initial_blacklist
                self.blacklist_manager.apply_blacklist_rules(initial_blacklist)
                print(f"{Colors.GREEN}✓ Blacklist loaded: {len(initial_blacklist)} entries{Colors.END}")
            self.blacklist_manager.start_monitoring(check_interval=30)

            # Start traffic monitoring
            self.monitor = TrafficMonitor(self.interface, self.executor)
            self.monitor.start_monitoring()

            # Start main operation loop
            self.running = True
            print(f"\n{Colors.GREEN} MANTIS Gateway 2.0 ACTIVE{Colors.END}")
            print(f"{Colors.CYAN}Press Ctrl+C to stop and restore system{Colors.END}")

            self._main_loop()

        except KeyboardInterrupt:
            print(f"\n{Colors.YELLOW} User interruption{Colors.END}")

        except Exception as e:
            print(f"\n{Colors.RED}✗ Critical error: {e}{Colors.END}")
            self.logger.error(f"Critical application error: {e}")

        finally:
            self.shutdown()

    def _main_loop(self):
        """Main application loop with periodic status updates."""
        last_status_time = time.time()

        while self.running:
            try:
                # Display status every TIMES_TEMP seconds
                if time.time() - last_status_time >= TIMES_TEMP:
                    self.monitor.print_connection_stats()
                    self.monitor.print_status()
                    last_status_time = time.time()

                time.sleep(1)

            except KeyboardInterrupt:
                break

    def shutdown(self):
        """Perform graceful shutdown with system restoration."""
        if not self.running:
            return

        self.running = False
        print(f"\n{Colors.YELLOW}🔄 Shutting down MANTIS Gateway...{Colors.END}")

        # Stop monitoring
        if self.monitor:
            self.monitor.stop_monitoring()

            # Display final statistics
            final_stats = self.monitor.get_stats()
            total_packets = final_stats.get('tx_packets', 0) + final_stats.get('rx_packets', 0)
            total_bytes = final_stats.get('tx_bytes_transferred', 0) + final_stats.get('rx_bytes_transferred', 0)

            print(f"\n{Colors.BOLD}📈 Final Statistics:{Colors.END}")
            print(f"   Total packets processed: {total_packets:,}")
            print(f"   Total bytes transferred: {total_bytes:,}")

        # Stop blacklist manager
        if self.blacklist_manager:
                self.blacklist_manager.stop_monitoring()
                self.blacklist_manager.cleanup()

        # Restore original system configurations
        if self.backup.restore_all():
            print(f"\n{Colors.GREEN} System restored successfully{Colors.END}")
        else:
            print(f"\n{Colors.YELLOW}⚠ Some restoration issues occurred{Colors.END}")

        print(f"{Colors.CYAN} MANTIS Gateway 2.0 shutdown complete!{Colors.END}")
        self.logger.info("MANTIS Gateway shutdown completed")


def main():
    """Application entry point with command-line argument parsing."""
    global TIMES_TEMP
    parser = argparse.ArgumentParser(
        description='MANTIS Gateway 2.0 - Advanced Sandbox Traffic Controller',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sudo python3 mantis_gateway_v2.py                    # Interactive setup
  sudo python3 mantis_gateway_v2.py --config config.json    # Use configuration file
  sudo python3 mantis_gateway_v2.py --times_temp 30    # Stats ervy 30 s

Configuration file format (JSON):
{
  "interface": "eth0",
  "bandwidth_limit": 20,
  "blocked_ports": [22, 23, 1433, 3389],
  "syn_rate_limit": 20,
  "udp_rate_limit": 30,
  "icmp_rate_limit": 10,
  "conn_limit": 100,
  "ssh_conn_limit": 5
}
        """)

    parser.add_argument("-v", "--version", action='version', version='MANTIS Gateway 2.0.0')
    parser.add_argument("-c", "--config", metavar='FILE',
                       help='JSON configuration file path (skips interactive setup)')
    parser.add_argument("-t", "--times_temp", type=int, default=30, metavar='SECONDS',
                        help='Monitoring update interval in seconds (default: 30, must be > 0)')
    args = parser.parse_args()

    # Initialize gateway
    gateway = MANTISGateway()

    # Load configuration from file if provided
    if args.times_temp <= 0:
        print(f"{Colors.RED}✗ Error: --times_temp must be greater than 0, set at default value 30{Colors.END}")
        TIMES_TEMP = 30
    else:
        TIMES_TEMP = args.times_temp
    if args.config and os.path.exists(args.config):
        try:
            with open(args.config, 'r') as config_file:
                gateway.config = json.load(config_file)
                gateway.args_passed = True
                print(f"{Colors.GREEN}✓ Configuration loaded from {args.config}{Colors.END}")

        except (json.JSONDecodeError, IOError) as e:
            print(f"{Colors.RED}✗ Failed to load configuration: {e}{Colors.END}")
            print(f"{Colors.YELLOW}Proceeding with interactive setup{Colors.END}")

    elif args.config:
        print(f"{Colors.YELLOW}⚠ Configuration file '{args.config}' not found{Colors.END}")
        print(f"{Colors.YELLOW}Proceeding with interactive setup{Colors.END}")

    # Run the gateway
    gateway.run()


if __name__ == '__main__':
    main()
