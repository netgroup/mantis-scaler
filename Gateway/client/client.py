#!/usr/bin/env python
import os
import sys
import time
import json
import shutil
import subprocess
import threading
import logging
import requests
import random
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from concurrent.futures import ThreadPoolExecutor
from dotenv import load_dotenv
from zipfile import ZipFile

import warnings
import logging

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
warnings.filterwarnings("ignore", message=".*TripleDES.*")
warnings.filterwarnings("ignore", category=DeprecationWarning)

# Remove warning
try:
    from cryptography.utils import CryptographyDeprecationWarning
    warnings.filterwarnings("ignore", category=CryptographyDeprecationWarning)
except ImportError:
    pass


from scapy.all import *

from rich.console import Console
from rich.table import Table
from rich.live import Live
from rich import box
from rich.text import Text

try:
    from revert_vm import revert_to_current_snapshot
    from pcap_parser_v2 import parse_pcap
except ImportError as e:
    print(f"CRITICAL ERROR: Missing modules. {e}")
    sys.exit(1)

load_dotenv()


MAX_RETRIES = 1
MAX_GLOBAL_RETRIES = 5
SNAPSHOT_SYNC_TIME = 600
GUEST_BOOT_MAX_TIME = 600
MALWARE_EXECUTION_TIME = 60*5
REBOOT_WAIT_TIME = 600
LOGS_BASE_DIR = "/mnt/data/"

INTERFACE = "haznet"
ROUTER_IP = "10.55.73.254"
ROUTER_MAC = "BC:24:11:8B:3D:B8"

VM_POOL = [
    {"proxmox_name": "Win11-11", "name": "Win11-11", "ip": "10.55.73.111", "port": 5000, "mac": "00:14:22:8F:7D:A1"},
    {"proxmox_name": "Win11-12", "name": "Win11-12", "ip": "10.55.73.112", "port": 5000, "mac": "00:14:22:8F:7D:A2"},
    {"proxmox_name": "Win11-13", "name": "Win11-13", "ip": "10.55.73.113", "port": 5000, "mac": "00:14:22:8F:7D:A3"},
    {"proxmox_name": "Win11-14", "name": "Win11-14", "ip": "10.55.73.114", "port": 5000, "mac": "00:14:22:8F:7D:A4"},
    {"proxmox_name": "Win11-15", "name": "Win11-15", "ip": "10.55.73.115", "port": 5000, "mac": "00:14:22:8F:7D:A5"},
    {"proxmox_name": "Win11-16", "name": "Win11-16", "ip": "10.55.73.116", "port": 5000, "mac": "00:14:22:8F:7D:A6"},
    {"proxmox_name": "Win11-17", "name": "Win11-17", "ip": "10.55.73.117", "port": 5000, "mac": "00:14:22:8F:7D:A7"},
    {"proxmox_name": "Win11-18", "name": "Win11-18", "ip": "10.55.73.118", "port": 5000, "mac": "00:14:22:8F:7D:A8"},
    {"proxmox_name": "Win11-19", "name": "Win11-19", "ip": "10.55.73.119", "port": 5000, "mac": "00:14:22:8F:7D:A9"},
    {"proxmox_name": "Win11-20", "name": "Win11-20", "ip": "10.55.73.120", "port": 5000, "mac": "00:14:22:8F:7D:A0"}
]

TCPDUMP_LOCK = threading.Lock()
ACTIVE_SNIFFERS = {}
ACTIVE_SNIFFERS_LOCK = threading.Lock()

REVERT_SEMAPHORE = threading.Semaphore(5)

# Log file
logging.basicConfig(filename="campaign_debug.log", level=logging.INFO, format='[%(asctime)s] %(message)s', datefmt='%H:%M:%S')
log = logging.getLogger(__name__)
log.disabled = True
console = Console()

# ==========================================
# CHECK
# ==========================================
def verify_mac_pool():
    macs = [vm['mac'] for vm in VM_POOL]
    if len(macs) != len(set(macs)):
        duplicates = [mac for mac in set(macs) if macs.count(mac) > 1]
        console.print(f"[bold red]✗ ERROR: Duplicate MAC addresses found: {duplicates}[/bold red]")
        return False
    return True

def diagnostic_check():
    # 1. MAC
    if not verify_mac_pool():
        return False

    # 2. INTERFACE
    try:
        result = subprocess.run(['ip', 'link', 'show', INTERFACE],
                              capture_output=True, timeout=5)
        if result.returncode != 0:
            console.print(f"[bold red]✗ Interface {INTERFACE} not found! [/bold red]")
            return False
    except Exception as e:
        console.print(f"[bold red]✗ Interface verification error: {e}[/bold red]")
        return False

    # 3. tcpdump
    try:
        result = subprocess.run(['which', 'tcpdump'],
                              capture_output=True, timeout=5)
        if result.returncode != 0:
            console.print("[bold red]✗ tcpdump not found[/bold red]")
            return False
    except Exception as e:
        console.print(f"[bold red]✗ Error verify tcpdump: {e}[/bold red]")
        return False

    # 4. Check root
    if os.geteuid() != 0:
        console.print("[bold red]✗ Root privilege required![/bold red]")
        return False

    return True


class CampaignMonitor:
    def __init__(self):
        self.lock = threading.Lock()
        self.total_files = 0
        self.processed = 0
        self.skipped = 0

        # Stato per ogni VM
        self.vms = {
            vm['name']: {
                "status": "WAITING",
                "file": "---",
                "ok": 0,
                "traffic": 0,
                "error": 0,
                "retry": 0,
                "style": "dim white"
            } for vm in VM_POOL
        }

    def set_total(self, n):
        with self.lock: self.total_files = n

    def update_vm(self, name, status, file=None, style="white"):
        with self.lock:
            self.vms[name]["status"] = status
            self.vms[name]["style"] = style
            if file: self.vms[name]["file"] = file

    def count_result(self, name, result_type):
        with self.lock:
            if result_type == 'ok' or result_type == 'error':
                self.processed += 1
            if result_type in self.vms[name]:
                self.vms[name][result_type] += 1

    def increment_retry(self, name):
        with self.lock:
            self.vms[name]['retry'] += 1

    def reset_retry(self, name):
        with self.lock:
            self.vms[name]['retry'] = 0

MONITOR = CampaignMonitor()

def get_dashboard_table():
    with MONITOR.lock:
        skipped = getattr(MONITOR, 'skipped', 0)

        # Global count
        tot_ok = sum(v['ok'] for v in MONITOR.vms.values())
        tot_traf = sum(v['traffic'] for v in MONITOR.vms.values())
        tot_err = sum(v['error'] for v in MONITOR.vms.values())
        tot_retry = sum(v['retry'] for v in MONITOR.vms.values())
        perc = (MONITOR.processed / MONITOR.total_files * 100) if MONITOR.total_files > 0 else 0

        table = Table(box=box.HEAVY_EDGE, expand=True)

        # Header
        title = f"MANTIS SCALER | Progress: {MONITOR.processed}/{MONITOR.total_files} ({int(perc)}%)"
        table.title = title

        # Col
        table.add_column("VM Name", style="bold cyan", width=12)
        table.add_column("Actual State", width=20, justify="center")
        table.add_column("File", ratio=1)
        table.add_column("Processed", justify="right", style="green")
        table.add_column("Traffic", justify="right", style="yellow")
        table.add_column("Execution", justify="right", style="orange1")
        table.add_column("Error", justify="right", style="red")

        if skipped > 0:
            table.add_row(
                "[dim italic]PRE-SCAN[/dim italic]",
                "[dim]COMPLETED[/dim]",
                "[dim]Last session .[/dim]",
                f"[dim]{skipped}[/dim]",
                f"[dim]{skipped}[/dim]",
                "[dim]0[/dim]",
                "[dim]0[/dim]"
            )

        for name, data in MONITOR.vms.items():
            fname = data['file']
            if len(fname) > 40: fname = fname[:20] + "..." + fname[-17:]

            table.add_row(
                name,
                f"[{data['style']}]{data['status']}[/{data['style']}]",
                fname,
                str(data['ok']+data['error']),
                str(data['traffic']),
                str(data['retry']),
                str(data['error'])
            )

        table.add_section()
        table.add_row(
            "[bold]TOTAL[/bold]",
            "",
            "",
            f"[bold green]{tot_ok+tot_err+skipped}[/bold green]",
            f"[bold yellow]{tot_traf+skipped}[/bold yellow]",
            f"[bold orange1]{tot_retry}[/bold orange1]",
            f"[bold red]{tot_err}[/bold red]"
        )

        return table

# ==========================================
# CLIENT
# ==========================================
class RobustClient:
    def __init__(self, vm_conf, trace_name, output_dir):
        self.vm_conf = vm_conf
        self.vm_name = vm_conf['name']
        self.mac_address = vm_conf['mac']
        self.ip = vm_conf['ip']
        self.base_url = f"http://{vm_conf['ip']}:{vm_conf['port']}"
        self.trace_path = os.path.join(output_dir, trace_name)

        if os.path.isdir(self.trace_path): shutil.rmtree(self.trace_path)
        os.makedirs(self.trace_path, exist_ok=True)

        self.log_file = os.path.join(self.trace_path, "logs.txt")
        self.capture_file = os.path.join(self.trace_path, f"{trace_name}.pcap")
        self.sniffer_log = os.path.join(self.trace_path, "sniffer_debug.log")
        self.session = requests.Session()
        self.session.mount('http://', HTTPAdapter(max_retries=Retry(total=5, backoff_factor=1)))
        self.sniffer = None
        self.sniffer_log_fd = None

    def start_capture(self):
        try:
            # LOCK
            with TCPDUMP_LOCK:
                self.sniffer_log_fd = open(self.sniffer_log, 'w')

                cmd = [
                    'tcpdump',
                    '-i', INTERFACE,
                    '-w', self.capture_file,
                    'ether', 'host', self.mac_address,
                    '-v'
                ]

                self.sniffer_log_fd.write(f"[{self.vm_name}] Comand: {' '.join(cmd)}\n")
                self.sniffer_log_fd.write(f"[{self.vm_name}] MAC: {self.mac_address}\n")
                self.sniffer_log_fd.write(f"[{self.vm_name}] File: {self.capture_file}\n")
                self.sniffer_log_fd.write(f"[{self.vm_name}] INTERFACE: {INTERFACE}\n")
                self.sniffer_log_fd.write(f"[{self.vm_name}] Timestamp: {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
                self.sniffer_log_fd.flush()

                self.sniffer = subprocess.Popen(
                    cmd,
                    stdout=self.sniffer_log_fd,
                    stderr=subprocess.STDOUT,
                    text=True
                )

                with ACTIVE_SNIFFERS_LOCK:
                    ACTIVE_SNIFFERS[self.vm_name] = {
                        'pid': self.sniffer.pid,
                        'mac': self.mac_address,
                        'file': self.capture_file,
                        'started': time.time()
                    }

                time.sleep(0.3)
                if self.sniffer.poll() is not None:
                    self.sniffer_log_fd.write(f"[{self.vm_name}] ERROR: tcpdump terminated prematurely (returncode={self.sniffer.returncode})\n")
                    self.sniffer_log_fd.flush()
                    raise Exception(f"tcpdump failed to start (returncode={self.sniffer.returncode})")

        except Exception as e:
            console.print(f"[bold red][{self.vm_name}] Sniffer startup error: {e}[/bold red]")
            raise

    def stop_capture(self):
        try:
            if self.sniffer and self.sniffer.poll() is None:
                self.sniffer.terminate()
                try:
                    self.sniffer.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.sniffer.kill()
                    self.sniffer.wait()

            if self.sniffer_log_fd:
                self.sniffer_log_fd.close()

            with ACTIVE_SNIFFERS_LOCK:
                if self.vm_name in ACTIVE_SNIFFERS:
                    del ACTIVE_SNIFFERS[self.vm_name]

            if os.path.exists(self.capture_file):
                size = os.path.getsize(self.capture_file)
                console.print(f"[cyan][{self.vm_name}] saved PCAP ({size} bytes)[/cyan]")
            else:
                console.print(f"[yellow][{self.vm_name}] WARNING: PCAP not found! [/yellow]")

        except Exception as e:
            console.print(f"[yellow][{self.vm_name}] Error stop_capture: {e}[/yellow]")

    def wait_for_vm(self, timeout):
        start = time.time()
        while time.time() - start < timeout:
            try:
                if requests.get(f"{self.base_url}/ping", timeout=2).status_code == 200: return True
            except: time.sleep(2)
        return False

    def safe_req(self, method, endpoint, **kwargs):
        ign = kwargs.pop('ignore_timeout', False)
        try:
            r = self.session.request(method, f"{self.base_url}{endpoint}", **kwargs)
            r.raise_for_status(); return r
        except requests.exceptions.ReadTimeout:
            if ign: return "TIMEOUT_OK"
            raise
        except: raise

    def download_logs(self):
        try:
            lzip = os.path.join(self.trace_path, "temp.zip")
            with self.session.get(f"{self.base_url}/get-logs", stream=True, timeout=60) as r:
                if r.status_code!=200: return False
                with open(lzip, 'wb') as f:
                    for c in r.iter_content(8192): f.write(c)
            with ZipFile(lzip, 'r') as z: z.extractall(self.trace_path)
            if os.path.exists(os.path.join(self.trace_path, "logs_crash.txt")):
                 os.rename(os.path.join(self.trace_path, "logs_crash.txt"), self.log_file)
            return True
        except: return False

    def recover(self):
        if self.wait_for_vm(REBOOT_WAIT_TIME):
            time.sleep(10); return self.download_logs()
        return False

    def write_meta(self):
        data = {
            'infected_mac_address': self.vm_conf['mac'],
            'infected_ip_address': self.vm_conf['ip'],
            'gateway_mac_address': ROUTER_MAC,
            'gateway_ip_address': ROUTER_IP,
        }
        with open(os.path.join(self.trace_path, "meta.json"), 'w') as f:
            json.dump(data, f, indent=4)


# ==========================================
# WORKER
# ==========================================
def analyze_sample(vm, malware_path, output_dir, needs_revert, attemp = 0):
    fname = os.path.basename(malware_path)
    vm_name = vm['name']

    time.sleep(random.randint(0, 60))

    # 1. REVERT
    if needs_revert:
        MONITOR.update_vm(vm_name, "Waiting for Revert Slot...", fname, "blue")

        # ACQUIRE REVERT SLOTS (max 5 at the same time)
        acquired = REVERT_SEMAPHORE.acquire(timeout=600)  # 10 min timeout
        if not acquired:
            MONITOR.update_vm(vm_name, "REVERT TIMEOUT", fname, "bold red")
            return False, False, "BROKEN"

        try:
            MONITOR.update_vm(vm_name, "Reverting...", fname, "blue")
            retry_delay = 15

            for attempt in range(1, MAX_RETRIES + 1):
                try:
                    if revert_to_current_snapshot(
                        os.getenv("PROXMOX_HOST"), os.getenv("USERNAME"),
                        os.getenv("TOKEN_VALUE"), os.getenv("TOKEN_NAME"),
                        vm['proxmox_name'], SNAPSHOT_SYNC_TIME, GUEST_BOOT_MAX_TIME, True,
                        vm['ip'], vm['port']
                    ) != 0:
                        raise RuntimeError("snapshot revert failed")
                    break

                except Exception as e:
                    log.error(f"{vm_name} Revert Error ( {attempt}/{MAX_RETRIES}): {e}")
                    if attempt < MAX_RETRIES:
                        MONITOR.update_vm(vm_name, f"Retry Revert ({attempt})...", fname, "yellow")
                        time.sleep(retry_delay)
                    else:
                        MONITOR.update_vm(vm_name, "REVERT FAIL", fname, "bold red")
                        return False, False, "BROKEN"

        finally:
            REVERT_SEMAPHORE.release()

    # 2. INIT
    c = RobustClient(vm, os.path.splitext(fname)[0], output_dir)
    MONITOR.update_vm(vm_name, "Wait Agent", fname, "yellow")

    if not c.wait_for_vm(GUEST_BOOT_MAX_TIME):
        MONITOR.update_vm(vm_name, "AGENT DEAD", fname, "bold red")
        return False, False, True

    # 3. EXECUTION
    MONITOR.update_vm(vm_name, "Running", fname, "green")
    c.start_capture()
    console.print(f"[cyan][{vm_name}] Sniffer filters MAC: {c.mac_address}[/cyan]")
    dirty = True
    started = False
    traffic = False

    try:
        c.safe_req('POST', '/upload-program', files={'file': (fname, open(malware_path, 'rb'))}, timeout=120)
        try:
            if attemp > 0:
                MONITOR.increment_retry(vm['name'])
            c.safe_req('POST', '/start', json={'program': f"C:/malwareTraces/uploads/{fname}", 'args': ''}, timeout=45, ignore_timeout=True)
            started = True
        except requests.exceptions.HTTPError as e:
            if e.response.status_code == 500:
                dirty = False
                raise e
            raise e

        # Visual Countdown
        for i in range(MALWARE_EXECUTION_TIME, 0, -1):
            if i % 2 == 0:
                MONITOR.update_vm(vm_name, f"Run ({i}s), {attemp}/{MAX_RETRIES}", fname, "green")
            time.sleep(1)

        MONITOR.update_vm(vm_name, "Download Logs", fname, "cyan")
        try:
            c.safe_req('POST', '/stop', json='', timeout=120)
            c.download_logs()
        except:
            MONITOR.update_vm(vm_name, "CRASHED! Recovering", fname, "bold red")
            c.recover()

    except Exception as e:
        pass

    finally:
        c.stop_capture()
        c.write_meta()

        # 4. PARSING & CHECK TRAFFIC
        MONITOR.update_vm(vm_name, "Parsing PCAP", fname, "magenta")
        try:
            clean_pcap = os.path.join(c.trace_path, "clean.pcap")
            log_file = os.path.join(c.trace_path, "logs.txt")
            if not os.path.exists(c.log_file):
                with open(c.log_file,'w') as f: f.write("")

            if os.path.exists(log_file) and os.path.getsize(log_file) > 0:
                traffic = True
            elif not os.path.exists(log_file):
                started = False
            elif os.path.getsize(log_file) <= 0:
                traffic = False

        except: pass

    MONITOR.update_vm(vm_name, "IDLE", "-", "dim white")
    get_dashboard_table()
    return started, traffic, dirty


# ==========================================
# HELPER: CHECK LOG
# ==========================================
def check_existing_traffic(log_file):
    if os.path.exists(log_file) and os.path.getsize(log_file) > 0:
        return True
    return False

# ==========================================
# PRINCIPAL FUNCTION: RUN CAMPAIGN
# ==========================================
def run_campaign(mode, src):
    abs_src = os.path.abspath(src)
    if not os.path.exists(abs_src):
        console.print("[bold red]Folder not found[/bold red]")
        return

    # 1. RENAME .EXE FILE IF NECESSARY
    for f in os.listdir(abs_src):
        file_path = os.path.join(abs_src, f)
        if os.path.isfile(file_path) and not f.endswith(".exe"):
            try:
                new_name = f + ".exe"
                os.rename(file_path, os.path.join(abs_src, new_name))
            except Exception as e:
                console.print(f"[yellow]Error {f}: {e}[/yellow]")

    # 2. FILE LIST
    files = [os.path.join(abs_src, f) for f in os.listdir(abs_src) if f.endswith(".exe")]
    if not files:
        console.print("[bold red]No .exe files found.[/bold red]")
        return

    # 3. PRE-SCAN DISTRIBUTED
    files_to_process = []
    already_done_count = 0
    dist_output_base = os.path.join(LOGS_BASE_DIR, "Distributed")

    if mode == 2:
        console.print("[cyan]--- Pre-scanning existing results ---[/cyan]")
        for f in files:
            fname = os.path.basename(f)
            trace_name = os.path.splitext(fname)[0]
            trace_path = os.path.join(dist_output_base, trace_name)
            log_file = os.path.join(trace_path, "logs.txt")
            if os.path.exists(trace_path):
                if check_existing_traffic(log_file):
                    already_done_count += 1
                else:
                    try:
                        shutil.rmtree(trace_path)
                        files_to_process.append(f)
                    except:
                        files_to_process.append(f)
            else:
                files_to_process.append(f)
    else:
        files_to_process = files.copy()

    # 4. SETUP MONITOR
    total_files_count = len(files) * len(VM_POOL) if mode == 1 else len(files)
    MONITOR.set_total(total_files_count)
    if mode == 2 and already_done_count > 0:
        with MONITOR.lock:
            MONITOR.processed = already_done_count
            MONITOR.skipped = already_done_count

    # 5. SHARED VARIABLE CONFIGURATION
    queue = files_to_process.copy()
    qlock = threading.Lock()

    # Variables for deterministic termination (Mode 2)
    TARGET_TOTAL = len(files_to_process)
    processed_count = 0
    attempt_tracker = {}

    # --- WORKER ---
    def worker(vm):
        nonlocal processed_count

        # Random initial delay
        time.sleep(random.uniform(1, 5))
        try:
            dirty = True
            while True:
                # ---------------- MOD 1 ----------------
                if mode == 1:
                    for f in files_to_process:
                        retry_count = 0
                        MONITOR.reset_retry(vm['name'])
                        while retry_count < MAX_RETRIES:
                            retry_count += 1
                            res, traf, d = analyze_sample(vm, f, os.path.join(LOGS_BASE_DIR, "Comparative", vm['name']),
                                                          dirty)
                            if res:
                                MONITOR.reset_retry(vm['name'])
                                break
                            if d == "BROKEN":
                                MONITOR.update_vm(vm['name'], "DEAD", "Revert Fail", "bold red")
                                return
                            dirty = True
                            MONITOR.increment_retry(vm['name'])
                            MONITOR.update_vm(vm['name'], f"RETRY {retry_count}/{MAX_RETRIES}", os.path.basename(f),
                                              "orange1")

                        res_type = 'ok' if res else 'error'
                        if traf: MONITOR.count_result(vm['name'], 'traffic')
                        MONITOR.count_result(vm['name'], res_type)
                        dirty = d
                    break

                    # ---------------- MOD 2 ----------------
                else:
                    current_file = None
                    should_yield = False

                    with qlock:
                        if processed_count >= TARGET_TOTAL:
                            break

                        if not queue:
                            pass
                        else:
                            current_file = queue.pop(0)

                    if current_file is None:
                        time.sleep(1.0)
                        continue

                    f = current_file

                    with qlock:
                        if f not in attempt_tracker: attempt_tracker[f] = {}
                        my_attempts = attempt_tracker[f].get(vm['name'], 0)

                        if my_attempts >= MAX_RETRIES:
                            any_hope_left = False
                            for v in VM_POOL:
                                if attempt_tracker[f].get(v['name'], 0) < MAX_RETRIES:
                                    any_hope_left = True
                                    break
                            if any_hope_left:
                                queue.append(f)
                                should_yield = True
                            else:
                                should_yield = False
                        else:
                            should_yield = False

                    if should_yield:
                        MONITOR.update_vm(vm['name'], "Waiting...", "---", "dim white")
                        time.sleep(2.0)
                        continue

                    if my_attempts >= MAX_RETRIES:
                        res, traf, d = False, False, dirty
                    else:
                        res, traf, d = analyze_sample(vm, f, dist_output_base, dirty, my_attempts+1)

                    if d == "BROKEN":
                        MONITOR.update_vm(vm['name'], "DEAD", "Revert Fail", "bold red")
                        with qlock: queue.insert(0, f)
                        return

                    trace_name = os.path.splitext(os.path.basename(f))[0]
                    trace_path = os.path.join(dist_output_base, trace_name)

                    if traf:  # SUCCESS
                        with qlock:
                            if f in attempt_tracker: del attempt_tracker[f]
                            processed_count += 1
                        MONITOR.count_result(vm['name'], 'traffic')
                        MONITOR.count_result(vm['name'], 'ok')
                        try:
                            os.makedirs(trace_path, exist_ok=True)
                            with open(os.path.join(trace_path, "execution.log"), "w") as elog:
                                elog.write(f"SUCCESS_VM: {vm['name']}\nAttempts: {my_attempts + 1}\n")
                        except:
                            pass

                    else:  # FAIL
                        with qlock:
                            old_val = attempt_tracker[f].get(vm['name'], 0)
                            attempt_tracker[f][vm['name']] = old_val + 1
                            my_new_attempts = attempt_tracker[f][vm['name']]

                            total_attempts_globally = sum(attempt_tracker[f].values())
                            final_hope = False

                            if total_attempts_globally < MAX_GLOBAL_RETRIES:
                                for v in VM_POOL:
                                    local_attempts = attempt_tracker[f].get(v['name'], 0)
                                    if local_attempts < MAX_RETRIES:
                                        final_hope = True
                                        break

                            final_hope = False
                            for v in VM_POOL:
                                if attempt_tracker[f].get(v['name'], 0) < MAX_RETRIES and attempt_tracker[f].get(v['name'], 0) < MAX_GLOBAL_RETRIES:
                                    final_hope = True
                                    break

                            if final_hope:
                                queue.append(f)
                            else:
                                processed_count += 1

                        if final_hope:
                            MONITOR.update_vm(vm['name'], f"RETRY {my_new_attempts}/{MAX_RETRIES}", os.path.basename(f),
                                              "orange1")
                        else:
                            MONITOR.update_vm(vm['name'], "FAILED (All VMs)", os.path.basename(f), "bold red")
                            if res:
                                MONITOR.count_result(vm['name'], 'ok')
                            else:
                                MONITOR.count_result(vm['name'], 'error')

                    dirty = d

        except Exception as e:
            console.print(f"[bold red]THREAD ERROR {vm['name']}: {e}[/bold red]")

    # 6. START DASHBOARD AND THREAD
    with Live(get_dashboard_table(), refresh_per_second=4, console=console) as live:
        def updater():
            while True:
                time.sleep(0.5)
                live.update(get_dashboard_table())

        threading.Thread(target=updater, daemon=True).start()

        with ThreadPoolExecutor(max_workers=len(VM_POOL)) as ex:
            ex.map(worker, VM_POOL)

        live.update(get_dashboard_table())

        # Final report
        console.print("\n[bold cyan]=== SNIFFING REPORT ===[/bold cyan]\n")
        with ACTIVE_SNIFFERS_LOCK:
            if ACTIVE_SNIFFERS:
                console.print("[bold red] WARNING: Sniffing still active [/bold red]")
                for vm_name, info in ACTIVE_SNIFFERS.items():
                    console.print(f"  {vm_name}: PID={info['pid']}, MAC={info['mac']}")
            else:
                console.print("[green]✓ All sniffing has been stopped successfully [/green]")

        console.print("[bold green] Campaign completed [/bold green]")


def manual_test():
    vm = VM_POOL[0]
    console.print(f"\n--- MANUAL TEST: {vm['name']} ---")

    print("1. Reverting...")
    try:
        revert_to_current_snapshot(os.getenv("PROXMOX_HOST"), os.getenv("USERNAME"), os.getenv("TOKEN_VALUE"),
                                   os.getenv("TOKEN_NAME"), vm['proxmox_name'], SNAPSHOT_SYNC_TIME, GUEST_BOOT_MAX_TIME,
                                   True, vm['ip'], vm['port'])
    except Exception as e:
        console.print(f"Revert Error: {e}");
        return

    trace_name = "manual_test_run"
    output_dir = "manual_tests"
    c = RobustClient(vm, trace_name, output_dir)
    console.print("2. Wait Agent...")

    if not c.wait_for_vm(GUEST_BOOT_MAX_TIME): print("Agent Dead"); return

    c.start_capture()
    print("3. Executing wget...")
    c.safe_req('POST', '/start', json={'program': "C:/Windows/System32/wget.exe", 'args': "google.com"}, timeout=45,
               ignore_timeout=True)
    time.sleep(15)

    c.safe_req('POST', '/stop', json='', timeout=10)
    c.download_logs()
    c.stop_capture()

    # Parsing PCAP ---
    print("4. Parsing PCAP (Generating clean.pcap)...")
    try:
        clean_pcap = os.path.join(c.trace_path, "clean.pcap")
        err_file = os.path.join(c.trace_path, "err.txt")

        if not os.path.exists(c.log_file):
            with open(c.log_file, 'w') as f: f.write("")

        parse_pcap(c.log_file, c.capture_file, clean_pcap, err_file)
        console.print(f"[green]✓ Clean PCAP generato: {clean_pcap}[/green]")
    except Exception as e:
        console.print(f"[bold red]Errore: {e}[/bold red]")

    console.print(f"DONE. Output: {c.trace_path}")

if __name__ == '__main__':
    if os.geteuid() != 0:
        console.print("[bold red]Serve SUDO[/bold red]")
        exit(1)
    if not os.getenv("PROXMOX_HOST"):
        console.print("[bold red]ERROR: missing .env [/bold red]")
        exit(1)

    if not diagnostic_check():
        sys.exit(1)

    console.print("[bold cyan]1. Comparative (Pool)[/bold cyan]")
    console.print("[bold cyan]2. Distributed (Pool)[/bold cyan]")
    console.print("[bold cyan]3. Manual Test [/bold cyan]")
    ans = input("Scegli: ")

    src = "/mnt/data/trace/Bazaar.2025.08/exe_files"

    if ans=="1": run_campaign(1, src)
    elif ans=="2": run_campaign(2, src)
    elif ans=="3": manual_test()

    LOGS_BASE_DIR = src
