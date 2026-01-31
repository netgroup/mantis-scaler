# MANTIS SCALER

This repository contains the code for the Scaler component of the MANTIS framework.

## Repository Structure

The code is organized into two main directories, reflecting the architecture of the analysis environment:

### **Gateway (Linux - Master)**
Designed to run on the Linux machine acting as the "Master" or Gateway.

* **`client/`**: Contains the main orchestration logic.
* **`traffic_controller/`**: Network Traffic Controller for Sandbox Environments
   
    > **Documentation:** Please refer to the [Traffic Network Guide](Gateway/traffic_controller/README.md) for detailed setup instructions.

### **Guest_VM (Windows - Victim)**
Designed to be deployed on the Windows Virtual Machines (VMs).

* **`server.py`**: The agent software that listens for commands from the Gateway.
* **`conf/`**: Contains all configuration files.

## **1. Gateway:** Environment Setup Instructions
#### **Installation & Setup**
* **Copy Files:** Download **all** files from the repository folder `gateway` to your Linux machine.
* **Install Dependencies:** 
```bash
    pip install -r requirements.txt
```
#### **Configuration**
1.1. Create a `.env` file in the root directory of the script. These credentials are required to access the Proxmox API for reverting VMs to their clean snapshots after every analysis.
```python
    USERNAME="foo@pam"
    PROXMOX_HOST = "192.168.97.2"
    TOKEN_NAME = "your_token_name"
    TOKEN_VALUE = "your_token_secret"
```
1.2. **Global Parameters (Script Header)**
Configure the parameters at the top of the `client.py` script:
    - `MAX_RETRIES`: The maximum number of consecutive attempts a single Virtual Machine will make to process a specific malware sample (or revert its snapshot) before declaring a local failure.
    - `MAX_GLOBAL_RETRIES`: The maximum total number of attempts allowed for a specific malware sample across the entire pool of VMs.
    - `SNAPSHOT_SYNC_TIME`: Timeout (seconds) to wait for Proxmox to complete a snapshot revert.
    - `GUEST_BOOT_MAX_TIME`: Timeout (seconds) to wait for the Windows Agent to come online after a revert.
    - `MALWARE_EXECUTION_TIME`: Duration (seconds) to run the malware.
    - `VM_POOL`: A list of dictionaries defining your available VMs (Name, IP, Port, MAC Address).

## **2. Guest VM Setup (Windows)**
#### **2.1. Proxmox Configuration (Hypervisor)**
* **Import Configuration:** The Virtual Machines on Proxmox **must** be configured using the specific `.conf` files provided in this repository.
* **Hardware Masking:** These configuration files contain essential hardware settings (e.g., vmgenid, CPU masking, hidden virtualization flags) required for the correct execution of the analysis environment. Do not create the VMs manually; you must import these configurations.

#### **2.2. Internal VM Setup**
* **Create Directory:** Inside the Windows VM, create the directory **`C:\Mantis`**.
* **Copy Files:** Download **all** files from the repository folder `Guest_VM` and place them directly inside `C:\Mantis`.
* **Task Scheduler:** Import the provided XML tasks into the Windows Task Scheduler.
    * **Important:** You **must** use the exact path `C:\Mantis`. The XML task files are pre-configured to point to scripts located in this specific directory. If you use a different path, the automated tasks will fail to start.
#### **2.3. Global Parameters (Script Header)**
The server script, `server.py`, must be executed with administrator privileges on each Windows VM. This script is a Python Flask application that starts a web server, offering APIs for remote management of malware testing operations:
Before running the server, update the following constants in the script to match your environment:
- `LAUNCHER_EXE`: Path to the Launcher executable.
- `TESTINGCLIENT_EXE`: Path to the driver executable.
* **Important:** Manually create the `uploads` folder inside the base directory (e.g., `C:\Mantis\Workspace\uploads`) to ensure the server can save received files correctly. 

## 3. Execution & Workflow

On the Gateway (Linux) machine, execute the Python script (e.g., `python3 client.py`).

#### 3.1. Execution Modes
The script provides three main execution modes via the console menu:

* **Comparative (Pool):** Runs the campaign using the defined `VM_POOL`.
* **Distributed (Pool):** Runs the campaign with distributed logic (resuming previous sessions, handling global retries).
* **Manual Test:** Runs a single test on the first available VM to verify the infrastructure.

#### 3.2. Automated Workflow
The following workflow is implemented automatically for every malware sample processed:

1. **Revert VM:** The system reverts the target Virtual Machine to its clean snapshot via the Proxmox API.
2. **Initialize Client:** A `Client` object is instantiated, and the system waits for the VM Agent to become responsive.
3. **Upload Payload:** The malware executable is uploaded to the VM via the `upload_program` endpoint.
4. **Start Sniffer:** The Gateway starts `tcpdump` to capture network traffic from the specific VM's MAC address.
5. **Execute Malware:** The Agent is instructed to run the malware. The system waits for the defined `MALWARE_EXECUTION_TIME`.
6. **Stop & Collect:** The execution is stopped. Logs (Process, File, Registry) are generated and downloaded from the VM.
7. **Stop Sniffer:** The network capture is stopped and saved.
8. **Metadata Generation:** A `meta.json` file is created containing IP/MAC details for context.

## 4. PCAP Parsing (Automated Monitor)

**Important:** The PCAP parsing process is **decoupled** from the main analysis campaign. Instead of parsing traffic synchronously (which would slow down the workflow), a dedicated background monitor script is used.

### Configuration
Before running configure the following variables at the top of the file to match your environment:

```python
# Set this to your actual analysis output directory
BASE_DIR = "" 

# Ensure this points to the correct location of the parser script
PARSER_SCRIPT = "pcap_parser_v2.py"

# File used to track processed samples (ensure the path exists)
HISTORY_FILE = "processed_history.txt"
```

#### Setup & Usage
This script watches the output directory for completed analyses (indicated by the presence of `logs.txt` and `meta.json`) and processes them automatically.

**Run this command in a separate terminal window (or screen session) on the Gateway:**

```bash
# Syntax: python3 <monitor_script_name.py> [max_workers]
# Example (Running with 8 parallel workers):
python3 pcap_monitor.py 8
```
#### How it Works
1. **Continuous Monitoring:** The script scans the `BASE_DIR` every 15 seconds for new folders.
2. **Deduplication:** It maintains a `processed_history.txt` file to ensure the same sample is never processed twice (Thread-safe).
3. **Execution:** When a new sample is found, a worker thread launches the `pcap_parser_v2.py` script.
4. **Validation:** The system generates a temporary clean PCAP and compares packet counts to verify the parsing was successful before replacing the final `clean.pcap`.

## API Endpoints

- `/upload-program` - POST

Upload an executable with a POST request.

```bash
curl -X POST -F "file=@/home/user/program.exe" http://pyserver.ip/upload-program
```

- `/download-program` - POST

Make the server download an executable from a web server.

```bash
curl -i -XPOST --data 'url=https://example.com/program.exe' https://pyserver.ip/download-program
```

- `/start` - POST JSON

Start the analysis process.

Accept as parameter the `program_name` and the `arguments` (optional).


```bash
curl -i -H "Content-Type: application/json" -XPOST --data '{"program" : "C:/Windows/System32/ping.exe", "args" : "-a -n 3 google.com"}' http://pyserver.ip/start
```

- `/stop` - POST JSON

Stop the analysis process.



```bash
curl -i -H "Content-Type: application/json" -XPOST --data '' http://pyserver.ip/stop
```


- `/get-logs` - GET

Get a `logs.zip` containing the log in CSV format.

```bash
curl -XGET 'http://pyserver.ip/get-logs' > result.zip
```


- `/ping` - GET

Check server status/health. Returns "pong" if the server is running.

```bash
curl -X GET http://pyserver.ip/ping
```
