from proxmoxer import ProxmoxAPI
import sys
import logging
import argparse
from rich.progress import track
import requests
import time

log = logging.getLogger()
log.disabled = True

# Proxmox snapshots are provided as a flat list of dictionaries,
# without tree structure or nested child snapshots.
# There is no attribute like 'childSnapshotList'. Each snapshot is independent,
# with attributes such as 'name', 'description', 'vmstate', etc.
# Recursive functions to explore child snapshots are unnecessary and incompatible.

def list_snapshots_recursively(snapshots):
    snapshot_data = []
    for snapshot in snapshots:
        snap_text = "Name: %s; Description: %s; Vmstate: %s" % (
            snapshot['name'], snapshot.get('description',''), snapshot.get('vmstate',''))
        snapshot_data.append(snap_text)
    return snapshot_data

def get_snapshots_by_name_recursively(snapshots, snapname):
    snap_obj = []
    for snapshot in snapshots:
        if snapshot['name'] == snapname:
            snap_obj.append(snapshot)
    return snap_obj

def get_current_snap_obj(snapshots):
    """
    Function to find snapshot marked [CURRENT] in the description
    """
    snap_obj = []
    for snapshot in snapshots:
        if '[CURRENT]' in (snapshot.get('description','') or ''):
            snap_obj.append(snapshot)
    return snap_obj

def get_vm_by_name(proxmox, vm_name):
    for vm in proxmox.cluster.resources.get(type='vm'):
        if vm['name'] == vm_name:
            return vm['vmid'], vm['node']
    log.error(f"No VM found called {vm_name}")
    sys.exit()

def set_current_marker(proxmox, node, vmid, snapname):
    snapshots = proxmox.nodes(node).qemu(vmid).snapshot.get()
    # 1. Remove the marker from all other snapshots
    for snap in snapshots:
        desc = snap.get('description', '')
        if '[CURRENT]' in desc:
            new_desc = desc.replace('[CURRENT]', '')
            proxmox.nodes(node).qemu(vmid).snapshot(snap['name']).config.put(description=new_desc)
    # 2. Set marker on the current snapshot
    for snap in snapshots:
        if snap['name'] == snapname:
            new_desc = (snap.get('description', '') or '') + ' [CURRENT]'
            proxmox.nodes(node).qemu(vmid).snapshot(snapname).config.put(description=new_desc)

def is_vm_running(st):
    return st.get("status") == "running"

def is_vm_stopped(st):
    return st.get("status") == "stopped"

def revert_to_snap(proxmox, node, vmid, snapshot, current, vm_ip, vm_port,
                   snapshot_sync_max_time=120, guest_boot_max_time=120):
    log.info(f"Reverting to {snapshot['name']}...")
    proxmox.nodes(node).qemu(vmid).snapshot(snapshot['name']).rollback.post()
    command_sent = False
    for i in track(range(snapshot_sync_max_time), description="Waiting for snapshot sync (lock release)..."):
        time.sleep(1)
        if i % 3 == 0:
            st = proxmox.nodes(node).qemu(vmid).status.current.get()
            vm_lock = st.get("lock")
            if vm_lock:
                log.debug(f"VM is locked ({vm_lock}). Waiting...")
                continue
            log.info("Snapshot rollback complete (lock released).")
            time.sleep(7)
            if is_vm_running(st):
                log.info("VM is running. Issuing reboot...")
                proxmox.nodes(node).qemu(vmid).status.reboot.post()
            else:
                log.info("VM is stopped. Issuing start...")
                proxmox.nodes(node).qemu(vmid).status.start.post()
            command_sent = True
            break
    if not command_sent:
        log.error(f"Timeout: Snapshot rollback did not complete in {snapshot_sync_max_time}s.")
        return False
    vm_is_running_state = False
    service_is_ready = False
    service_url = f"http://{vm_ip}:{vm_port}/"
    log.info(f"Waiting for VM to boot and service at {service_url} to respond...")
    for i in track(range(guest_boot_max_time), description="Waiting for VM Boot + HTTP Service..."):
        time.sleep(1)
        if i % 3 == 0:
            if not vm_is_running_state:
                st = proxmox.nodes(node).qemu(vmid).status.current.get()
                if is_vm_running(st):
                    vm_is_running_state = True
                    log.info("VM is 'running'. Now polling for HTTP service...")
                else:
                    continue
            if vm_is_running_state:
                try:
                    requests.get(service_url, timeout=2)
                    log.info(f"Service at {service_url} is RESPONSIVE.")
                    service_is_ready = True
                    break
                except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as e:
                    log.debug(f"Service at {service_url} not ready ({type(e).__name__}). Retrying...")
    if not service_is_ready:
        log.error(f"Timeout: HTTP service at {service_url} did not respond after {guest_boot_max_time}s.")
        return False
    if not current:
        set_current_marker(proxmox, node, vmid, snapshot['name'])
    log.info("Done. VM and HTTP service are ready for operations.")
    return True

def get_current_snapshot(proxmox, node, vmid):
    snapshots = proxmox.nodes(node).qemu(vmid).snapshot.get()
    current_snap_obj = get_current_snap_obj(snapshots)
    if not current_snap_obj:
        log.error("No current snapshot found (marker missing)")
        return None

    log.info(f"Virtual machine current snapshot is: {current_snap_obj[0]['name']}")
    return current_snap_obj


def GetArgs():
    parser = argparse.ArgumentParser(description='Process args for snapshot revert on Proxmox VM')
    parser.add_argument('-s', '--host', required=True, action='store', help='Remote host to connect to')
    parser.add_argument('-o', '--port', type=int, default=8006, action='store', help='Proxmox Port')
    parser.add_argument('-u', '--user', required=True, action='store', help='User name for Proxmox')
    parser.add_argument('-p', '--password', required=True, action='store', help='Password or API Token Value')
    parser.add_argument('-v', '--vm', required=True, action='store', help='VM name')
    parser.add_argument('-n', '--snapshot', required=False, action='store', help='Specific Snapshot name (optional)')
    parser.add_argument('--token-name', required=False, action='store', help='Token Name (e.g. root@pam!tokenid)',
                        default=None)
    parser.add_argument('--use-token', action='store_true', help='Set this flag to use Token Auth instead of Password')
    parser.add_argument('--vm-ip', default="10.55.73.100", help='IP of the Guest VM for health check')
    parser.add_argument('--vm-port', default=5000, type=int, help='Port of the service on Guest VM')

    args = parser.parse_args()
    return args

def revert_to_current_snapshot(host, user, password, token_name, vm_name, snapshot_sync_max_time = 120, guest_boot_max_time = 120, use_token = True, vm_ip = "10.55.73.100", vm_port = "5000"):
    """
    For compatibility with older versions, the port parameter has been kept
    """
    proxmox = None
    try:
        if use_token:
            proxmox = ProxmoxAPI(host, user=user, token_name=token_name, token_value=password, verify_ssl=False)
        else:
            proxmox = ProxmoxAPI(host, user=user, password=password, verify_ssl=False)
        proxmox.session.timeout = 20
        vmid, node = get_vm_by_name(proxmox, vm_name)
        snapshots = proxmox.nodes(node).qemu(vmid).snapshot.get()
        log.info("----------------- PRINTING SNAPSHOTS --------------- ")
        snapshot_paths = list_snapshots_recursively(snapshots)
        for snap in snapshot_paths:
            log.info(snap)
        log.info("----------------- CURRENT SNAPSHOT --------------- ")
        current_snap_obj = get_current_snap_obj(snapshots)
        if current_snap_obj:
            log.info("Current snapshot: %s" % current_snap_obj[0]['name'])
            if not revert_to_snap(proxmox, node, vmid, current_snap_obj[0], True, vm_ip, vm_port, snapshot_sync_max_time, guest_boot_max_time):
                return -1
        else:
            log.error("No current snapshot found. Set marker or use --snapshot.")
            return -1
    except Exception as e:
        log.error(f"Error during revert_to_current_snapshot: {e}")
        return -1
    return 0


def main():
    args = GetArgs()

    log.disabled = False
    logging.basicConfig(level=logging.INFO)

    try:
        if args.snapshot:
            proxmox = None
            if args.use_token and args.token_name:
                proxmox = ProxmoxAPI(args.host, user=args.user, token_name=args.token_name, token_value=args.password,
                                     verify_ssl=False)
            else:
                proxmox = ProxmoxAPI(args.host, user=args.user, password=args.password, verify_ssl=False)

            vmid, node = get_vm_by_name(proxmox, args.vm)
            snapshots = proxmox.nodes(node).qemu(vmid).snapshot.get()
            snap_obj = get_snapshots_by_name_recursively(snapshots, args.snapshot)

            if snap_obj:
                revert_to_snap(proxmox, node, vmid, snap_obj[0], True, args.vm_ip, args.vm_port)
            else:
                log.error("Snapshot not found: %s" % args.snapshot)
                return -1
        else:
            revert_to_current_snapshot(
                host=args.host,
                user=args.user,
                password=args.password,  
                token_name=args.token_name, 
                vm_name=args.vm,
                use_token=args.use_token, 
                vm_ip=args.vm_ip,
                vm_port=args.vm_port
            )
        return 0
    except Exception as e:
        log.error(f"Error in main: {e}")
        return -1

if __name__ == "__main__":
    main()
