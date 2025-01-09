#!/usr/bin/env python
from scapy.all import *
import requests
import os
import time
import json
import shutil
import subprocess
from dotenv import load_dotenv
from zipfile import ZipFile
import logging
from rich.logging import RichHandler
from rich.progress import track

from revert_vm import revert_to_current_snapshot
from pcap_parser_v2 import parse_pcap


FORMAT = "%(message)s"
logging.basicConfig(
    level="NOTSET", format=FORMAT, datefmt="[%X]", handlers=[RichHandler()]
)
log = logging.getLogger()
log.setLevel(logging.INFO)

load_dotenv()  # take environment variables from .env file

# VMWARE SETTINGS

#create a .env with
#USERNAME="foo"
#PASSWORD="foo"
VSPHERE_HOST = "pluto.mrt.red"
VM_NAME = "Windows 11 22H2"

# TOPOLOGY SETTINGS
INFECTED_VM_IP_ADDRESS = "192.168.1.52"
INFECTED_VM_PORT = 5000
LOGS_DIR = "sdb1/logs_win11_21_06"
INFECTED_VM_MAC_ADDRESS = "00:50:56:8c:8a:4a"
INTERFACE = "ens35"
ROUTER_IP_ADDRESS = "192.168.1.1"
ROUTER_MAC_ADDRESS = "00:50:56:8c:16:64"

# EXPERIMENT SETTINGS
MALWARE_EXECUTION_TIME = 60*5
SNAPSHOT_SYNC_TIME = 60
MAX_TRACE_SIZE = 10e9 # 1GB
REMOVE_TRACE_AFTER_ANALYSIS = False

class Client:
    def __init__(self, ip=None, port=INFECTED_VM_PORT, mac_address=INFECTED_VM_MAC_ADDRESS, trace_name="foo"):
        self.TARGET_IP_ADDRESS = ip 
        self.TARGET_PORT = port
        self.TARGET_MAC_ADDRESS = mac_address

        self.trace_name = trace_name
        self.trace_path = os.path.join(LOGS_DIR, trace_name)
        if os.path.isdir(self.trace_path):
            print(f"Deleting previous instance of {self.trace_path}")
            shutil.rmtree(self.trace_path)
        os.makedirs(self.trace_path, exist_ok=True)

    # SCAPY SNIFFER IS TOO SLOW
    #def start_capture(self):
    #    self.sniffer = AsyncSniffer(iface=INTERFACE, filter=f"ether host {self.TARGET_MAC_ADDRESS} ")
    #    self.sniffer.start()
    #    log.info("Capture in progress")

    #def stop_capture(self):
    #    result = self.sniffer.stop()
    #    filename = f"{self.trace_name}.pcap"
    #    filepath = os.path.join(self.trace_path, filename)
    #    self.capture_file =  filepath
    #    wrpcap(filepath, result)
    #    time.sleep(2) # just to be sure the packets are written correctly
    #    log.info(f"Packets written in {filepath}")
    #    #print("Done.")

    def start_capture(self):
        self.capture_file = os.path.join(self.trace_path, f"{self.trace_name}.pcap")
        self.sniffer = subprocess.Popen(['tcpdump', '-i', INTERFACE, '-w', self.capture_file, 'ether', 'host',  self.TARGET_MAC_ADDRESS], stdout=subprocess.PIPE)
        log.info(f"Capture in progress...")

    def stop_capture(self):
        self.sniffer.terminate()
        log.info(f"Packets written in {self.capture_file}")


    def download_program(self, program_url):
        """
        Download a 'program_url' from a url. Place the file in the uploads directory (default: C:\\malwareTraces\\uploads).

        curl -i -XPOST --data 'url=https://file-examples.com/storage/fe43b0d1bd65f9764f32c66/2017/11/file_example_MP3_700KB.mp3' http://10.0.254.33:5000/download-program
        """
        url = f"http://{self.TARGET_IP_ADDRESS}:{self.TARGET_PORT}/download-program"
        payload = {"url" : program_url}
        log.info(f"Downloading program: {program_url}")
        try:
            r = requests.post(url, data = payload, timeout=20)
        except requests.exceptions.Timeout as e:
            log.error(f"Download timeout")
            raise e
        #print(r.text)
        log.info(f"Server answer: {r.status_code}")




    def upload_program(self, filename):
        """
        Upload 'filename' in the server. Place the file in the uploads directory (default: C:\\malwareTraces\\uploads).

        curl -X POST -F "file=@/Users/lorenzo/Downloads/tower-e1684341267940.jpg" http://10.0.254.33:5000/upload-program
        """
        assert(os.path.isfile(filename))
        with open(f'{filename}','rb') as readfile:
            files = {'file': readfile}
            log.info(f"Uploading program: {filename}")
            url = f"http://{self.TARGET_IP_ADDRESS}:{self.TARGET_PORT}/upload-program"
            try:
                r = requests.post(url, files=files, timeout=20)
            except requests.exceptions.Timeout as e:
                log.error(f"Upload timeout")
                raise e
            #print(r.text)
            log.info(f"Server answer: {r.status_code}")



    def start_program(self, program, args):
        """
        Start 'program' with 'args'

        curl -i -H "Content-Type: application/json" -XPOST --data '{"program" : "C:/Windows/System32/ping.exe", "args" : "-a -n 3 google.com"}' http://10.0.254.33:5000/start
        """
        url = f"http://{self.TARGET_IP_ADDRESS}:{self.TARGET_PORT}/start"
        payload = {"program" : program, "args" : args}
        try:
            r = requests.post(url, json = payload, timeout=20)
        except requests.exceptions.Timeout as e:
            log.error(f"Start program timeout")
            raise e
        log.info(f"Starting program: {program} {args}")
        log.info(f"Server answer: {r.status_code}")
        #print(r.text)

    def stop_program(self):
        """
        Stop the program

        curl -i -H "Content-Type: application/json" -XPOST --data '' http://10.0.254.33:5000/stop
        """
        url = f"http://{self.TARGET_IP_ADDRESS}:{self.TARGET_PORT}/stop"
        try:
            r = requests.post(url, json = '', timeout=60)
        except requests.exceptions.Timeout as e:
            log.error(f"Stop program timeout")
            raise e
            # return False
        log.info(f"Stopping program")
        log.info(f"Server answer: {r.status_code}")
        #print(r.text)
        # return True

    def get_results(self):
        """
        Fetch the log in 'filename'

        curl -XGET 'http://10.0.254.33:5000/get-logs' > result.zip
        """
        url = f"http://{self.TARGET_IP_ADDRESS}:{self.TARGET_PORT}/get-logs"
        log.info(f"Fetching logs")
        try:
            r = requests.get(url, timeout=20)
        except requests.exceptions.Timeout as e:
            log.error(f"Get results timeout")
            raise e
        log.info(f"Server answer: {r.status_code}")
        filename = f"{self.trace_name}.zip"
        filepath = os.path.join(self.trace_path, filename) 
        with open(filepath, 'wb') as outfile:
            outfile.write(r.content)
        # unzip 
        with ZipFile(filepath, 'r') as zip: 
            # printing all the contents of the zip file 
            # zip.printdir() 
            # extracting files right inside the folder
            for zip_info in zip.infolist():
                if zip_info.is_dir():
                    continue
                zip_info.filename = os.path.basename(zip_info.filename)
                zip.extract(zip_info, self.trace_path)
        self.log_file = os.path.join(self.trace_path, "logs.txt")
        log.info(f"Log file created: {self.log_file}")

    def write_meta(self):
        """
        Write a metafile with some details about the capture
        """
        filename = f"{self.trace_name}_meta.json"
        filepath = os.path.join(self.trace_path, filename) 
        data = {
            'infected_mac_address': self.TARGET_MAC_ADDRESS,
            'infected_ip_address': self.TARGET_IP_ADDRESS,
            'gateway_mac_address': ROUTER_MAC_ADDRESS,
            'gateway_ip_address': ROUTER_IP_ADDRESS,
        }
        with open(filepath, 'w') as f:
            json.dump(data, f, indent=4)
        log.info(f"Metadata written on {filepath}")

    def analyse_logs(self):
        """
        Run the analysis
        """
        clean_pcap = os.path.join(self.trace_path, "clean.pcap")
        logs_errors = os.path.join(self.trace_path, "logs_errors.txt")
        log_file_size = os.stat(self.log_file).st_size
        capture_file_size = os.stat(self.capture_file).st_size
        print(f"analysing logs:")
        print(f"\tlogfile: {self.log_file} (size: {log_file_size})")
        print(f"\tcapture file: {self.capture_file} (size: {capture_file_size})")
        print(f"\tclean pcap: {clean_pcap}")
        print(f"\tlogs errors: {logs_errors}")
        parse_pcap(self.log_file, self.capture_file, clean_pcap, logs_errors) 



def analyse_sample(malware_file, capture_name):
    """
    Do the whole analysis and create the clean trace
    """
    c = Client(INFECTED_VM_IP_ADDRESS, trace_name=capture_name)
    c.upload_program(malware_file)
    c.start_capture()
    path, file = os.path.split(malware_file)
    c.start_program(f"C:/MalwareTraces/uploads/{file}", "")
    for i in track(range(MALWARE_EXECUTION_TIME), description="Malware is running..."):
        time.sleep(1)  # Wait some time for collecting the data
    # if not c.stop_program():
    #     return
    c.stop_program()
    c.get_results() 
    c.stop_capture()
    # check if capture is too big, then discard
    if os.path.getsize(c.capture_file) > MAX_TRACE_SIZE:
        print("capture file too big, discarding...")
        shutil.rmtree(c.trace_path)
        return
    c.write_meta() 
    c.analyse_logs()
    parse_pcap(c.log_file, c.capture_file, os.path.join(c.trace_path, "clean.pcap")) 
    if REMOVE_TRACE_AFTER_ANALYSIS:
        os.remove(c.capture_file)

def run_campaign(malware_path):
    """
    Run an analysis for all the malware samples in 'malware_path'
    TODO: refactor "onlyfiles" to "onlyfans"
    """
    onlyfiles = [f for f in os.listdir(malware_path) if os.path.isfile(os.path.join(malware_path, f))]
    log.info(f"{len(onlyfiles)} files to analyse")
    success = error = 0
    for file in onlyfiles:
        malware_file_with_path = os.path.join(malware_path, file)
        filename, extension = os.path.splitext(file)
        print(f"total: {len(onlyfiles)} success: {success} error: {error}")
        log.info(f"analyzing {malware_file_with_path}")
        #print(f"filename: {filename}, extension:{extension}")
        if not extension.endswith('exe'): 
            os.rename(malware_file_with_path, malware_file_with_path + '.exe')
            malware_file_with_path = malware_file_with_path + '.exe'
        # revert to a clean snapshot
        revert_to_current_snapshot(VSPHERE_HOST, os.getenv("USERNAME"), os.getenv("PASSWORD"), 443, VM_NAME)

        for i in track(range(SNAPSHOT_SYNC_TIME), description="Waiting for snapshot to sync..."):
            time.sleep(1)  # Wait some time for collecting the data
        try:
            analyse_sample(malware_file_with_path, filename)
            log.info("analysis done!")
            success += 1
        except Exception as e:
            print(e)
            print(traceback.format_exc())
            # delete folder in case of exceptions
            trace_path = os.path.join(LOGS_DIR, filename)
            shutil.rmtree(trace_path)
            error += 1
            continue # go to next malware



def main():
    revert_to_current_snapshot(VSPHERE_HOST, os.getenv("USERNAME"), os.getenv("PASSWORD"), 443, VM_NAME)
    ###### Create a Client object for a specific trace

    c = Client(INFECTED_VM_IP_ADDRESS, trace_name="wget_repubblica_v8")
    #c = Client(INFECTED_VM_IP_ADDRESS, trace_name="ping_wget_udp_v2")
    #c = Client(INFECTED_VM_IP_ADDRESS, trace_name="avemaria_61a_lb5")
    #c = Client(INFECTED_VM_IP_ADDRESS, trace_name="test_createprocess1")

    ###### Download the malware

    #c.download_program('https://file-examples.com/storage/fe43b0d1bd65f9764f32c66/2017/11/file_example_MP3_700KB.mp3')
    # possible sources:
    # - https://bazaar.abuse.ch/browse/tag/RAT/
    # - https://vx-underground.org/Samples/VirusSign%20Collection
    # - https://virusshare.com/

    ###### ... or upload the malware
    #c.upload_program('../malwares/61a8d6678098ddfa8d1b418cc5d851823d6b09bd5bb4fcf68f0f0797abe61873.exe')
    #c.upload_program('./tests/create_process/createprocess2.exe')
    
    for i in track(range(SNAPSHOT_SYNC_TIME), description="Waiting for snapshot to sync..."):
        time.sleep(1)  # Wait some time for collecting the data
    ###### Start the capture
    c.start_capture()

    ###### Starting a program
    #c.start_program("C:/Windows/System32/ping.exe", "1.1.1.1")
    c.start_program("C:/Windows/System32/wget.exe", "repubblica.it")
    #c.start_program("C:/Users/bruno/Desktop/ping_wget_ping_udp.bat", "")
    #c.start_program("C:/MalwareTraces/uploads/61a8d6678098ddfa8d1b418cc5d851823d6b09bd5bb4fcf68f0f0797abe61873.exe", "")
    #c.start_program("C:/MalwareTraces/uploads/createprocess2.exe", '"ping 8.8.8.8"')

    ###### Wait some time
    for i in track(range(MALWARE_EXECUTION_TIME), description="Malware is running..."):
        time.sleep(1)  # Wait some time for collecting the data

    ###### Closing routine
    # close the driver
    c.stop_program() 
    # download the log
    c.get_results() 
    # stopping the capture
    c.stop_capture() 
    

    # writing meta information about capture parameters
    c.write_meta() 
    # create a clean trace
    parse_pcap(c.log_file, c.capture_file, os.path.join(c.trace_path, "clean.pcap"))

    ###### Reverting the VM
    #revert_to_current_snapshot(VSPHERE_HOST, os.getenv("USERNAME"), os.getenv("PASSWORD"), 443, VM_NAME)


if __name__ == '__main__':
    if os.geteuid() != 0:
        log.error("You need to have root privileges to run this script.\nPlease try again, this time using 'sudo'. Exiting.")
        exit()
    #main()
    #run_campaign("sdb1/malware_samples_virussing/")
    #run_campaign("sdb1/virussign_2024_06_09/")
    run_campaign("sdb1/vs1/")
    
