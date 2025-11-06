from proxmoxer import ProxmoxAPI
import sys
import logging
import argparse
from rich.progress import track
import time

log = logging.getLogger()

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

def is_vm_running(proxmox, node, vmid):
    st = proxmox.nodes(node).qemu(vmid).status.current.get()
    return st.get("status") == "running"
def revert_to_snap(proxmox, node, vmid, snapshot, current, snapshot_sync_max_time = 60):
    # Proxmox uses simple synchronous REST APIs with JSON dictionaries
    log.info(f"Reverting to {snapshot['name']}...")
    proxmox.nodes(node).qemu(vmid).snapshot(snapshot['name']).rollback.post()
    for i in track(range(snapshot_sync_max_time), description="Waiting for snapshot to sync..."):
        time.sleep(1)
        if i % 15 == 0 and i > 50:
            if is_vm_running(proxmox, node, vmid):
                time.sleep(5)
                break
    log.info("Snapshot rollback done. Restart the VM...")
    proxmox.nodes(node).qemu(vmid).status.reboot.post()
    for i in track(range(snapshot_sync_max_time), description="Waiting for restart vm..."):
        time.sleep(1)
        if i % 15 == 0 and i > 50:
            if is_vm_running(proxmox, node, vmid):
                time.sleep(15)
                break

    if not current:
        set_current_marker(proxmox, node, vmid, snapshot['name'])
    log.info("Done.")

def get_current_snapshot(proxmox, node, vmid):
    snapshots = proxmox.nodes(node).qemu(vmid).snapshot.get()
    current_snap_obj = get_current_snap_obj(snapshots)
    if not current_snap_obj:
        log.error("No current snapshot found (marker missing)")
        return None
    # current_snapshot = "Name: %s; Description: %s; Vmstate: %s" % (
    #     current_snap_obj[0]['name'],
    #     current_snap_obj[0].get('description',''),
    #     current_snap_obj[0].get('vmstate',''))
    log.info(f"Virtual machine current snapshot is: {current_snap_obj[0]['name']}")
    return current_snap_obj

def GetArgs():
    parser = argparse.ArgumentParser(description='Process args for snapshot revert on Proxmox VM')
    parser.add_argument('-s', '--host', required=True, action='store', help='Remote host to connect to')
    parser.add_argument('-o', '--port', type=int, default=8006, action='store', help='Port to connect on')
    parser.add_argument('-u', '--user', required=True, action='store', help='User name for Proxmox')
    parser.add_argument('-p', '--password', required=True, action='store', help='Password or API Token')
    parser.add_argument('-v', '--vm', required=True, action='store', help='VM name')
    parser.add_argument('-n', '--snapshot', required=False, action='store', help='Snapshot name')
    args = parser.parse_args()
    return args

def revert_to_current_snapshot(host, user, password, token_name, vm_name, snapshot_sync_max_time = 120 ,use_token = True):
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
            revert_to_snap(proxmox, node, vmid, current_snap_obj[0], True, snapshot_sync_max_time)
        else:
            log.error("No current snapshot found. Set marker or use --snapshot.")
            return -1
    except Exception as e:
        log.error(f"Error during revert_to_current_snapshot: {e}")
        return -1
    return 0


def main():
    args = GetArgs()
    try:
        if args.snapshot:
            if args.token_name:
                proxmox = ProxmoxAPI(args.host, user=args.user, token_value=args.password, token_name=args.token, use_token=args.usetoken)
            else:
                proxmox = ProxmoxAPI(args.host, user=args.user, password=args.password, verify_ssl=False)
            vmid, node = get_vm_by_name(proxmox, args.vm)
            snapshots = proxmox.nodes(node).qemu(vmid).snapshot.get()
            snap_obj = get_snapshots_by_name_recursively(snapshots, args.snapshot)
            if snap_obj:
                revert_to_snap(proxmox, node, vmid, snap_obj[0], True)
            else:
                log.error("Snapshot not found: %s" % args.snapshot)
                return -1
        else:
            revert_to_current_snapshot(args.host, args.user, args.token, args.password, int(args.port), args.vm)
        return 0
    except Exception as e:
        log.error(f"Error in main: {e}")
        return -1

if __name__ == "__main__":
    main()
