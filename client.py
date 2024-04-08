#!/usr/bin/env python
from scapy.all import *
import requests
import os
import time
import json
from dotenv import load_dotenv
from zipfile import ZipFile

from revert_vm import revert_to_current_snapshot
from pcap_parser import parse_pcap

load_dotenv()  # take environment variables from .env.

VSPHERE_HOST = "pluto.mrt.red"
VM_NAME = "Windows 11 22H2"
#create a .env with
#USERNAME="foo"
#PASSWORD="foo"

TARGET_IP_ADDRESS = "192.168.1.50"
TARGET_PORT = 5000
LOGS_DIR = "logs"
TARGET_MAC_ADDRESS = "00:50:56:8c:8a:4a"
INTERFACE = "ens35"
ROUTER_IP_ADDRESS = "192.168.1.1"
ROUTER_MAC_ADDRESS = "00:50:56:8c:16:64"




class Client:
    def __init__(self, ip=None, port=TARGET_PORT, mac_address=TARGET_MAC_ADDRESS, trace_name="foo"):
        self.TARGET_IP_ADDRESS = ip 
        self.TARGET_PORT = port
        self.TARGET_MAC_ADDRESS = mac_address

        self.trace_name = trace_name
        self.trace_path = os.path.join(LOGS_DIR, trace_name)
        os.makedirs(self.trace_path, exist_ok=True)

    def start_capture(self):
        self.sniffer = AsyncSniffer(iface=INTERFACE, filter=f"ether host {self.TARGET_MAC_ADDRESS} ")
        self.sniffer.start()
        print("Capture in progress")

    def stop_capture(self):
        result = self.sniffer.stop()
        filename = f"{self.trace_name}.pcap"
        filepath = os.path.join(self.trace_path, filename)
        self.capture_file =  filepath
        print(f"writing packets in {filepath}...")
        wrpcap(filepath, result)
        print("Done.")


    def download_program(self, program_url):
        """
        Download a 'program_url' from a url. Place the file in the uploads directory (default: C:\\malwareTraces\\uploads).

        curl -i -XPOST --data 'url=https://file-examples.com/storage/fe43b0d1bd65f9764f32c66/2017/11/file_example_MP3_700KB.mp3' http://10.0.254.33:5000/download-program
        """
        url = f"http://{self.TARGET_IP_ADDRESS}:{self.TARGET_PORT}/download-program"
        payload = {"url" : program_url}
        r = requests.post(url, data = payload)
        print(r.text)




    def upload_program(self, filename):
        """
        Upload 'filename' in the server. Place the file in the uploads directory (default: C:\\malwareTraces\\uploads).

        curl -X POST -F "file=@/Users/lorenzo/Downloads/tower-e1684341267940.jpg" http://10.0.254.33:5000/upload-program
        """
        assert(os.path.isfile(filename))
        files = {'file': open(f'{filename}','rb')}
        url = f"http://{self.TARGET_IP_ADDRESS}:{self.TARGET_PORT}/upload-program"
        r = requests.post(url, files=files)
        print(r.text)



    def start_program(self, program, args):
        """
        Start 'program' with 'args'

        curl -i -H "Content-Type: application/json" -XPOST --data '{"program" : "C:/Windows/System32/ping.exe", "args" : "-a -n 3 google.com"}' http://10.0.254.33:5000/start
        """
        url = f"http://{self.TARGET_IP_ADDRESS}:{self.TARGET_PORT}/start"
        payload = {"program" : program, "args" : args}
        r = requests.post(url, json = payload)
        print(r.text)

    def stop_program(self):
        """
        Stop the program

        curl -i -H "Content-Type: application/json" -XPOST --data '' http://10.0.254.33:5000/stop
        """
        url = f"http://{self.TARGET_IP_ADDRESS}:{self.TARGET_PORT}/stop"
        r = requests.post(url, json = '')
        print(r.text)

    def get_results(self):
        """
        Fetch the log in 'filename'

        curl -XGET 'http://10.0.254.33:5000/get-logs' > result.zip
        """
        url = f"http://{self.TARGET_IP_ADDRESS}:{self.TARGET_PORT}/get-logs"
        r = requests.get(url)
        filename = f"{self.trace_name}.zip"
        filepath = os.path.join(self.trace_path, filename) 
        open(filepath, 'wb').write(r.content)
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
            print('Done!')
        self.log_file = os.path.join(self.trace_path, "logs.txt")

    def write_meta(self):
        """
        Write a metafile with some details about the capture
        """
        filename = f"{self.trace_name}_meta.json"
        filepath = os.path.join(self.trace_path, filename) 
        data = {
            'target_mac_address': self.TARGET_MAC_ADDRESS,
            'target_ip_address': self.TARGET_IP_ADDRESS,
            'gateway_mac_address': ROUTER_MAC_ADDRESS,
            'gateway_ip_address': ROUTER_IP_ADDRESS,
        }
        with open(filepath, 'w') as f:
            json.dump(data, f, indent=4)
        print(f"Metadata written on {filepath}")



def main():
    #c = Client(TARGET_IP_ADDRESS, trace_name="ping_wget_udp_v2")
    c = Client(TARGET_IP_ADDRESS, trace_name="avemaria_61a")
    #c.download_program('https://file-examples.com/storage/fe43b0d1bd65f9764f32c66/2017/11/file_example_MP3_700KB.mp3')
    # li scarichiamo da:
    # https://bazaar.abuse.ch/browse/tag/RAT/
    c.upload_program('../malwares/61a8d6678098ddfa8d1b418cc5d851823d6b09bd5bb4fcf68f0f0797abe61873.exe')
    #time.sleep(5)
    #c.start_program("C:/Windows/System32/ping.exe", "1.1.1.1")
    #time.sleep(7)
    #c.start_program("C:/Windows/System32/wget.exe", "repubblica.it")
    #time.sleep(5)

    c.start_capture()
    #c.start_program("C:/Users/bruno/Desktop/ping_wget_ping_udp.bat", "")

    c.start_program("C:/MalwareTraces/uploads/61a8d6678098ddfa8d1b418cc5d851823d6b09bd5bb4fcf68f0f0797abe61873.exe", "")
    time.sleep(30)
    c.stop_program()
    #time.sleep(3)
    c.get_results()
    c.stop_capture()
    c.write_meta()

    
    cleaned_pcap = os.path.join(c.trace_path, "clean.pcap")
    print(f"generating cleaning pcap in {cleaned_pcap}")
    parse_pcap(c.log_file, c.capture_file, cleaned_pcap)

    # reverting the VM
    revert_to_current_snapshot(VSPHERE_HOST, os.getenv("USERNAME"), os.getenv("PASSWORD"), 443, VM_NAME)


if __name__ == '__main__':
    if os.geteuid() != 0:
        exit("You need to have root privileges to run this script.\nPlease try again, this time using 'sudo'. Exiting.")
    main()
