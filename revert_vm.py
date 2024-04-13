from pyVim.connect import SmartConnect, Disconnect
from pyVmomi import vim, vmodl
from pyVim.task import WaitForTasks
import sys
import logging

import argparse
log = logging.getLogger()

def list_snapshots_recursively(snapshots):
    snapshot_data = []
    for snapshot in snapshots:
        snap_text = "Name: %s; Description: %s; CreateTime: %s; State: %s" % (
                                        snapshot.name, snapshot.description,
                                        snapshot.createTime, snapshot.state)
        snapshot_data.append(snap_text)
        snapshot_data = snapshot_data + list_snapshots_recursively(
                                        snapshot.childSnapshotList)
    return snapshot_data


def get_snapshots_by_name_recursively(snapshots, snapname):
    snap_obj = []
    for snapshot in snapshots:
        if snapshot.name == snapname:
            snap_obj.append(snapshot)
        else:
            snap_obj = snap_obj + get_snapshots_by_name_recursively(
                                    snapshot.childSnapshotList, snapname)
    return snap_obj


def get_current_snap_obj(snapshots, snapob):
    snap_obj = []
    for snapshot in snapshots:
        if snapshot.snapshot == snapob:
            snap_obj.append(snapshot)
        snap_obj = snap_obj + get_current_snap_obj(
                                snapshot.childSnapshotList, snapob)
    return snap_obj

def get_vm_by_name(service_instance, vm_name):
    content = service_instance.RetrieveContent()
    # Search for all VMs
    objview = content.viewManager.CreateContainerView(content.rootFolder,
                                                        [vim.VirtualMachine],
                                                        True)
    vmList = objview.view
    objview.Destroy()
    vm_found =False
    snapshot_found =False

    for vm in vmList:
        if vm.name == vm_name:
            return vm
    log.error("No VM found called {vm_name}")
    sys.exit()

#def revert_to_snap(service_instance, vm, snapshot_name):
#    snap_obj = get_snapshots_by_name_recursively(
#                        vm.snapshot.rootSnapshotList, snapshot_name)
#    snap_obj = snap_obj[0].snapshot
#    if len(snap_obj) == 0 or snapshot_name != snap_obj.name:
#        print(f"Snapshot not found with name {snapshot_name}")
#        sys.exit()
#    print ("Reverting snapshot ", snapshot_name)
#    task = [snap_obj.RevertToSnapshot_Task()]
#    WaitForTasks(task, service_instance)

def revert_to_snap(service_instance, snapshot):
    log.info(f"Reverting to {snapshot.name}...")
    snap_obj = snapshot.snapshot
    task = [snap_obj.RevertToSnapshot_Task()]
    WaitForTasks(task, service_instance)
    log.info("Done.")

def get_current_snapshot(service_instance, vm):
    current_snapref = vm.snapshot.currentSnapshot
    current_snap_obj = get_current_snap_obj(
                        vm.snapshot.rootSnapshotList, current_snapref)
    current_snapshot = "Name: %s; Description: %s; " \
                       "CreateTime: %s; State: %s" % (
                            current_snap_obj[0].name,
                            current_snap_obj[0].description,
                            current_snap_obj[0].createTime,
                            current_snap_obj[0].state)
    log.info(f"Virtual machine %s current snapshot is: {current_snap_obj[0].name}")
    return current_snap_obj



#def revert_to_snap(service_instance, snapshot_name, vm_name):
#
#    content = service_instance.RetrieveContent()
#    # Search for all VMs
#    objview = content.viewManager.CreateContainerView(content.rootFolder,
#                                                        [vim.VirtualMachine],
#                                                        True)
#    vmList = objview.view
#    objview.Destroy()
#    vm_found =False
#    snapshot_found =False
#
#    for vm in vmList:
#        if vm.name == vm_name:
#            vm_found = True
#            snapshots = vm.snapshot.rootSnapshotList
#            for snapshot in snapshots:
#                    print(f"available snapshot: {snapshot.name}")
#                    if snapshot_name == snapshot.name:
#                        snapshot_found = True
#                        snap_obj = snapshot.snapshot
#                        print ("Reverting snapshot ", snapshot.name)
#                        task = [snap_obj.RevertToSnapshot_Task()]
#                        WaitForTasks(task, service_instance)
#    if not vm_found:
#        print(f"VM {vm_name} not found")
#    elif not snapshot_found:
#        print(f"Snapshot {snapshot_name} not found")


        

def GetArgs():
   """
   Supports the command-line arguments listed below.
   """

   parser = argparse.ArgumentParser(description='Process args for shutting down a Virtual Machine')
   parser.add_argument('-s', '--host', required=True, action='store', help='Remote host to connect to')
   parser.add_argument('-o', '--port', type=int, default=443, action='store', help='Port to connect on')
   parser.add_argument('-u', '--user', required=True, action='store', help='User name to use when connecting to host')
   parser.add_argument('-p', '--password', required=False, action='store', help='Password to use when connecting to host')
   parser.add_argument('-v', '--vm', required=True, action='store', help='VM name')
   parser.add_argument('-n', '--snapshot', required=True, action='store', help='Snapshot name')
   args = parser.parse_args()
   return args


def revert_to_current_snapshot(host, user, password, port, vm_name):
    service_instance = None
    try:
        service_instance = SmartConnect(host=host,
                                        user=user,
                                        pwd=password,
                                        port=int(port),
                                        disableSslCertValidation=True)


        if not service_instance:
            log.error("Could not connect to the specified host using specified "
                  "username and password")
            return -1
        log.info(f"Connected to {service_instance}")

        # get vm
        vm = get_vm_by_name(service_instance, vm_name)

        # get current snapshot
        current_snapref = vm.snapshot.currentSnapshot
        current_snap_obj = get_current_snap_obj(
                            vm.snapshot.rootSnapshotList, current_snapref)
        current_snapshot = "Name: %s; Description: %s; " \
                           "CreateTime: %s; State: %s" % (
                                current_snap_obj[0].name,
                                current_snap_obj[0].description,
                                current_snap_obj[0].createTime,
                                current_snap_obj[0].state)
        log.info(f"Virtual machine current snapshot is {current_snap_obj[0].name}")
        #print(current_snapshot)

        #revert to the current snapshot
        revert_to_snap(service_instance, current_snap_obj[0])

        Disconnect(service_instance)
    except vmodl.MethodFault as error:
        log.error("Caught vmodl fault : " + error.msg)
        return -1

    return 0


def main():
    service_instance = None


    args = GetArgs()
    revert_to_current_snapshot(args.host, args.user, args.password, int(args.port), args.vm)

    return

    try:
        service_instance = SmartConnect(host=args.host,
                                        user=args.user,
                                        pwd=args.password,
                                        port=int(args.port),
                                        disableSslCertValidation=True)


        if not service_instance:
            log.error("Could not connect to the specified host using specified "
                  "username and password")
            return -1
        log.info(f"Connected to {service_instance}")

        # get vm
        vm = get_vm_by_name(service_instance, args.vm)

        log.info("----------------- PRINTING SNAPSHOTS --------------- ")

        # printing SNAPSHOTS
        snapshot_paths = list_snapshots_recursively(
                            vm.snapshot.rootSnapshotList)
        for snapshot in snapshot_paths:
            log.info(snapshot)

        # get current snapshot
        log.info("----------------- CURRENT SNAPSHOT --------------- ")
        current_snapref = vm.snapshot.currentSnapshot
        current_snap_obj = get_current_snap_obj(
                            vm.snapshot.rootSnapshotList, current_snapref)
        current_snapshot = "Name: %s; Description: %s; " \
                           "CreateTime: %s; State: %s" % (
                                current_snap_obj[0].name,
                                current_snap_obj[0].description,
                                current_snap_obj[0].createTime,
                                current_snap_obj[0].state)
        log.info(f"Virtual machine %s current snapshot is {vm.name}")
        log.info(current_snapshot)

        revert_to_snap(service_instance, current_snap_obj[0])


        return 
        import time
        #revert_to_snap(service_instance, "clean", "avs-eset-endpoint-security-win.mastiff")
        revert_to_snap(service_instance, args.snapshot, args.vm)

        Disconnect(service_instance)
    except vmodl.MethodFault as error:
        log.error("Caught vmodl fault : " + e.msg)
        return -1

    return 0

# Start program
if __name__ == "__main__":
    main()
