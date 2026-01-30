# MANTIS SCALER

This repository contains the code for the Scaler component of the MANTIS framework.

## Repository Structure

The code is organized into two main directories, reflecting the architecture of the analysis environment:

### **1. Gateway (Linux - Master)**
Designed to run on the Linux machine acting as the "Master" or Gateway.

* **`client/client.py`**: Contains the main orchestration logic to manage experiments and communication with the guests.
* **`traffic_controller/`**: Network Traffic Controller for Sandbox Environments 
* **`utility_tool/`**: A collection of auxiliary scripts and helper tools for maintenance and specific tasks.

### **2. Guest_VM (Windows - Victim)**
Designed to be deployed on the Windows Virtual Machines (VMs).

* **`server.py`**: The agent software that listens for commands from the Gateway.
* **`installation/`**: Contains all configuration files and scripts required to set up the Windows environment and install dependencies directly.

## Environment Setup Instructions

1. All network traffic from the Windows VMs must pass through the Linux machine, which will be configured as the default gateway.
2. To ensure proper functionality, Windows Defender must be disabled on the Windows VMs.
3. Proxmox has been used as the virtualization platform.
4. All the binaries required by the server are already compiled on the Windows VM (Launcher, Driver).


## Server Component

The server script, `server.py`, must be executed with administrator privileges on each Windows VM. This script is a Python Flask application that starts a web server, offering APIs for remote management of malware testing operations.

### Configuration
Before running the server, update the following constants in the script to match your environment:

- `BASE_DIR`: The directory used by the server for all operations (Default: `C:\malwareTraces`).
- `LAUNCHER_EXE`: Path to the Launcher executable.
- `TESTINGCLIENT_EXE`: Path to the driver executable.

**Setup:**
1. Download server.py from this repository .
2. **Important:** Manually create the `uploads` folder inside the base directory (e.g., `C:\malwareTraces\uploads`) to ensure the server can save received files correctly.
3. 

After installing the required dependencies, start the server by running the following command in PowerShell:
```powershell
python3.exe .\server.py
```

## Client Component

On the master machine (Linux), execute the Python script `client.py`. 

### Configuration

1. Create a `.env` file containing the credentials required to access Proxmox, which will be used to revert the virtual machine to its snapshot after each malware execution:
```python
    USERNAME="foo"
    PROXMOX_HOST = "192.168.97.2"
    TOKEN_NAME = "token_name"
    TOKEN_VALUE = "token"
    VM_NAME = "Windows11-test"
```
2. Configure the parameters at the top of the `client.py` script:
    - Name of the virtual machine.
    - IP and MAC addresses used in the network configuration.
    - Timing parameters for setup and malware execution.

### Execution

The script provides two main execution modes:
- `main`: For step-by-step execution.
- `run_campaign`: For batch processing, accepting a directory containing malware executables to process.

### Workflow
This workflow is implement inside main and run_campaign for all the malware.

1. Revert the virtual machine to its snapshot using `revert_to_current_snapshot`.
2. Create a client object `Client` specifying the trace name.
3. Upload a malware executable using the client `upload_program` method.
4. Start network capture using the client `start_capture` method.
5. Wait for the malware execution duration.
6. Stop the driver and generate logs using the client `stop_program` method
7. Retrieve logs using the client `get_results` method
8. Stop the network capture using the client `stop_capture` method.
9. Write metadata using the client `write_meta` method
10. Cross-reference logs with network captures using the `parse_pcap` function.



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



