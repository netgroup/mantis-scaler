#!/usr/bin/env python
import requests
import os
import time

TARGET_IP_ADDRESS = "192.168.1.50"
TARGET_PORT = 5000
LOGS_DIR = "logs"
LOGS_FILE = "trace1"



class Client:
    def __init__(self, ip=None, port=None):
        self.TARGET_IP_ADDRESS = ip 
        if port:
            self.TARGET_PORT = port
        else:
            self.TARGET_PORT = TARGET_PORT
        if not os.path.exists(LOGS_DIR): 
            os.makedirs(LOGS_DIR) 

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

    def get_results(self, filename):
        """
        Fetch the log in 'filename'

        curl -XGET 'http://10.0.254.33:5000/get-logs' > result.zip
        """
        url = f"http://{self.TARGET_IP_ADDRESS}:{self.TARGET_PORT}/get-logs"
        r = requests.get(url)
        open(f'{LOGS_DIR}/{filename}.zip', 'wb').write(r.content)



def main():
    c = Client(TARGET_IP_ADDRESS)
    c.download_program('https://file-examples.com/storage/fe43b0d1bd65f9764f32c66/2017/11/file_example_MP3_700KB.mp3')
    #c.upload_program('README.md')
    time.sleep(5)
    c.start_program("C:/Windows/System32/ping.exe", "1.1.1.1")
    time.sleep(7)
    c.start_program("C:/Windows/System32/wget.exe", "repubblica.it")
    time.sleep(5)
    c.start_program("C:/Windows/System32/ping.exe", "google.com")
    time.sleep(7)
    c.stop_program()
    time.sleep(3)
    c.get_results(LOGS_FILE)
    


if __name__ == '__main__':
    main()
