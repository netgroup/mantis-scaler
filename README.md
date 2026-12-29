# MANTIS Scaler

[![License: MIT](https://img.shields.io/badge/license-MIT-2ea44f)](LICENSE)
[![Part of: MANTIS](https://img.shields.io/badge/part_of-MANTIS-8250df)](https://github.com/netgroup/mantis-framework)
[![Hypervisor: Proxmox VE](https://img.shields.io/badge/hypervisor-Proxmox_VE-e57000)](#requirements)
[![Guests: Windows 11](https://img.shields.io/badge/guests-Windows_11-0078d4)](#2-prepare-the-windows-vms)

The Scaler runs a malware collection on a pool of Windows virtual machines and saves one network trace per sample, containing only the packets attributed to the malware.

It is part of [**MANTIS**](https://github.com/netgroup/mantis-framework), a set of tools for generating network traffic datasets from malware samples. Start there for an overview of the project and its datasets.

![A malware collection is distributed to many virtual machines, which produce one traffic trace per sample.](assets/scaler.svg)

> [!TIP]
> **Only want to use the traces?** You don't need the Scaler. Use the [MANTIS Mixer](https://github.com/netgroup/mantis-mixer) with the [available datasets](https://github.com/netgroup/mantis-framework#datasets).

[How it works](#how-it-works) · [Requirements](#requirements) · [Setup](#setup) · [Run a campaign](#run-a-campaign) · [Build a dataset](#build-a-dataset) · [Agent API](#agent-api)

## How it works

A Linux gateway controls the virtual machines and carries all their Internet traffic. For each sample, it:

1. Restores a VM to its clean snapshot.
2. Uploads the sample to the agent running in the VM.
3. Starts capturing the VM's traffic and runs the sample for five minutes.
4. Downloads the log of the [Tracer](https://github.com/netgroup/mantis-tracer), which lists the sockets opened by the malware.
5. Uses the log to extract the malware's packets from the full capture.

The last step runs in a [separate script](#extract-the-malware-traffic), so it does not slow down the campaign.

| Folder | Runs on | Contents |
| --- | --- | --- |
| [`Gateway/client`](Gateway/client) | Linux gateway | Campaign, packet extraction, and dataset scripts |
| [`Gateway/traffic_controller`](Gateway/traffic_controller) | Linux gateway | Bandwidth limits, blocked ports, and IP blacklist |
| [`Guest_VM`](Guest_VM) | Windows VMs | Agent, startup tasks, and Proxmox VM configurations |

## Requirements

- A Proxmox VE server and an API token that can restore, start, and reboot the VMs.
- A Linux gateway with Python 3.11 or later, `tcpdump`, `iproute2`, and `iptables`.
- One or more Windows 11 VMs with Python and the [MANTIS Tracer](https://github.com/netgroup/mantis-tracer).
- An isolated network for the VMs, with the gateway as their only way out. You must configure routing and NAT on the gateway yourself.

The Scaler runs the samples you give it, and the VMs have their antivirus and firewall turned off. Do not connect them to other machines. This repository does not include malware samples.

## Setup

### 1. Prepare the gateway

```bash
git clone https://github.com/netgroup/mantis-scaler.git
cd mantis-scaler
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

Create `Gateway/client/.env` with your Proxmox credentials:

```ini
PROXMOX_HOST="192.0.2.10"
USERNAME="user@pam"
TOKEN_NAME="your_token_name"
TOKEN_VALUE="your_token_secret"
```

Then replace the example values in `Gateway/client/client.py` with your own:

| Setting | Meaning |
| --- | --- |
| `VM_POOL` | Proxmox name, IP address, agent port, and MAC address of each VM |
| `INTERFACE` | Gateway network interface connected to the VMs |
| `ROUTER_IP`, `ROUTER_MAC` | Gateway addresses on that interface |
| `LOGS_BASE_DIR` | Folder for the results |
| `src`, near the end of the file | Folder with the malware samples |
| `MALWARE_EXECUTION_TIME` | Execution time of each sample, in seconds |

### 2. Prepare the Windows VMs

1. Create the VMs from the files in [`Guest_VM/conf`](Guest_VM/conf). Change the disks, network bridge, and MAC addresses to match your server. The other settings make the VM look like a physical computer.
2. Install the [Tracer](https://github.com/netgroup/mantis-tracer) driver as a service named `Mantis`.
3. Copy the files in `Guest_VM` to `C:\Mantis`, then install the Python packages:

   ```bat
   pip install flask requests pyautogui pywin32
   ```

4. In `C:\Mantis\server.py`, set `LAUNCHER_EXE` and `TESTINGCLIENT_EXE` to the paths of the two Tracer programs.
5. Import the four `.xml` files into Windows Task Scheduler. In each task, replace the user with your own, except for tasks that run as `SYSTEM`. Enable automatic login, because the agent starts when the user logs in.
6. Restart the VM and check from the gateway that the agent replies `pong`:

   ```bash
   curl http://VM_IP:5000/ping
   ```

7. Take a snapshot in Proxmox and write `[CURRENT]` in its description. The Scaler restores the snapshot with this marker.

### 3. Limit the malware traffic

Start the traffic controller on the gateway and keep it running during the campaign:

```bash
sudo python3 Gateway/traffic_controller/mantis_gateway_v2.py
```

It asks for the network interface, bandwidth limit, ports to block, and private networks to block. Press `Ctrl+C` to stop it and restore the previous rules. See the [traffic controller guide](Gateway/traffic_controller/README.md) for all options.

## Run a campaign

```bash
cd Gateway/client
sudo ../../.venv/bin/python client.py
```

Choose a mode from the menu:

| Mode | What it does | Results |
| --- | --- | --- |
| **1. Comparative** | Runs every sample on every VM | `LOGS_BASE_DIR/Comparative/<VM>/` |
| **2. Distributed** | Divides the samples among the VMs, and skips those that already have results | `LOGS_BASE_DIR/Distributed/` |
| **3. Manual test** | Runs `wget` on the first VM to check the setup. Requires `C:\Windows\System32\wget.exe` | `manual_tests/` |

Start with the manual test, then use **Distributed** for a collection. The Scaler adds `.exe` to the names of samples that don't have it.

### Extract the malware traffic

In `Gateway/client/pcap_generator.py`, set `BASE_DIR` to the results folder, such as `/mnt/data/Distributed`, and `HISTORY_FILE` to a file inside it. Then run this in a second terminal, from `Gateway/client`:

```bash
sudo ../../.venv/bin/python pcap_generator.py 8
```

The number sets how many samples to process in parallel. The script checks for new results every 15 seconds until you press `Ctrl+C`.

Each sample has its own folder:

| File | Contents |
| --- | --- |
| `clean.pcap` | Only the packets attributed to the malware |
| `<sample>.pcap` | All the VM's traffic |
| `logs.txt` | Tracer log. It is empty if the malware opened no sockets |
| `pid.txt` | Output of the Tracer launcher |
| `meta.json` | IP and MAC addresses of the VM and gateway |

## Build a dataset

In `Gateway/client/build_trace.py`, set `MALWARE_SRC_DIR` to the samples folder. Then create the YAML file that describes the traces:

```bash
../../.venv/bin/python build_trace.py \
  --base-dir /mnt/data/Distributed \
  --output dataset.yaml \
  --title "My dataset" \
  --description "Malware traffic collected with MANTIS"
```

Only samples with malware traffic and all the files listed above are included.

**Have you created a new dataset?** Tell us in the [mantis-research group](https://groups.google.com/g/mantis-research) or write to [mantis-research@googlegroups.com](mailto:mantis-research@googlegroups.com).

## Agent API

The gateway controls each VM through these HTTP endpoints on port 5000. They have no authentication.

| Endpoint | Method | What it does |
| --- | --- | --- |
| `/ping` | GET | Replies `pong` when the agent is ready |
| `/upload-program` | POST | Uploads a program in the `file` form field |
| `/download-program` | POST | Downloads a program from the address in the `url` form field |
| `/start` | POST | Starts the Tracer and the program. JSON fields: `program` and optional `args` |
| `/stop` | POST | Stops the Tracer |
| `/get-logs` | GET | Returns a ZIP file with `logs.txt` and `pid.txt` |

## Paper and citation

MANTIS is described in the manuscript *Accurate Attribution of Malware Network Traffic for Evolving Security Datasets*. The link will be added when a public version is available. To cite MANTIS, use the [BibTeX entry in the main repository](https://github.com/netgroup/mantis-framework#paper-and-citation).

## Contributors

MANTIS is developed at the CNIT NAM Lab and the University of Rome Tor Vergata.

- Lorenzo Bracciale ([@lorenzobracciale](https://github.com/lorenzobracciale))
- Giulio Sidoretti ([@giulio-sido](https://github.com/giulio-sido))
- Marco Calavaro ([@IlConteCvma](https://github.com/IlConteCvma))
- Eugenio Di Gaetano ([@EugenioDiGaetano](https://github.com/EugenioDiGaetano))
- Andrea Mayer ([@skorpion17](https://github.com/skorpion17))
- Stefano Salsano ([@StefanoSalsano](https://github.com/StefanoSalsano))
- Giuseppe Bianchi
- Pierpaolo Loreti ([@pierpaolo-loreti](https://github.com/pierpaolo-loreti))

Thanks also to [@d3af90d](https://github.com/d3af90d) for their code contributions.

## License

The MANTIS Scaler is released under the [MIT License](LICENSE).
