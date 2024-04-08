from flask import Flask, request, send_file
import requests
import subprocess
import win32api, win32file
import os
import zipfile
import time

app = Flask(__name__)


UPLOAD_FOLDER = r"C:\malwareTraces\uploads"
LAUNCHER_EXE = r"C:\Users\bruno\Desktop\Driver\Launcher.exe"
TESTINGCLIENT_EXE = r"C:\Users\bruno\Desktop\Driver\TestingClient.exe"
LOGS_FOLDER = r"C:\malwareTraces"


@app.route('/download-program', methods=['POST'])
def download():
    """
    Make the server to download file and save it in UPLOAD_FOLDER
    If URL is "https://example.com/folder/file.exe", file will be named "file.exe"
    Es: curl -i -XPOST --data 'url=https://malware.com/file.exe' http:/server.ip/download-program
    """
    url = request.form.get('url')
    filename = url.split("/")[-1]
    response = requests.get(url)

    file_path = os.path.join(UPLOAD_FOLDER, filename)

    with open(file_path, 'wb') as file:
        file.write(response.content)
    print("File downloaded successfully")
    return filename, 200



@app.route('/upload-program', methods=['POST'])
def upload():
    """
    Upload a file to the server.
    File is attached in the 'file' parameter of the POST.
    Es: curl -X POST -F "file=@/home/user/files/infiniteNetworkRequests.exe" http://server.ip/upload-program
    """
    if 'file' not in request.files:
        return "No file part", 404

    file = request.files['file']
    if file.filename == '':
        return "No selected file", 404

    filename = file.filename
    file.save(os.path.join(UPLOAD_FOLDER, filename))

    print("File uploaded successfully")
    return filename, 200


@app.route('/start', methods=['POST'])
def start():
    '''
    Load the driver and run the malware

    Two params:
    1. 'program_name' - Mandatory - Binary path
    2. 'args' - Optional - Binary args
    curl -i -H "Content-Type: application/json" -XPOST --data '{"program" : "C:/Windows/System32/ping.exe", "args" : "-a -n 3 192.168.122.1"}' http://server.ip/start
    '''
    #- sc start TraceDriver  #amm
    #- Launcher -1 <PATH> 
    data = request.get_json(force=True)
    command = data.get('program', '')
    args = data.get('args', '').split(' ')

    os.system('w32tm /resync /force')
    print("Synch with NTP")

    if not os.path.isfile(command):
        return f"{command} not exists", 404

    #print(f"calling start with command {command} and args {args}")
    # launch the driver as administrator
    # sc start TraceDriver
    #starting_driver = subprocess.run(['runas', '/noprofile', '/user:Administrator', 'sc', 'start', 'TraceDriver'])
    starting_driver = subprocess.run(['sc', 'start', 'TraceDriver'])
    print("Driver started")

    # launch  Launcher -1 malware.exe
    launcher_process = subprocess.Popen([LAUNCHER_EXE, '-1', command] + args)
    print("Program launched: " + str([LAUNCHER_EXE, '-1', command] + args))

    return f"Launching {command} with pid {launcher_process.pid}", 200

@app.route('/stop', methods=['POST'])
def stop():
    '''
    Stop the driver. This will generate the log.
   curl -i -H "Content-Type: application/json" -XPOST --data '' http://pyserver.ip/stop
    '''

    # stop process monitor
    stop_process = subprocess.run([TESTINGCLIENT_EXE, 'stop'] )
    print("Program launched: " + str([TESTINGCLIENT_EXE, 'stop']))

    # sc stop TraceDriver  # as adm
    #stopping_driver = subprocess.run(['runas', '/noprofile', '/user:Administrator', 'sc', 'stop', 'TraceDriver'])
    stopping_driver = subprocess.run(['sc', 'stop', 'TraceDriver'])
    print("Driver stopped")

    return f"Driver stopped", 200

@app.route('/get-logs', methods=['GET'])
def result():
    """
    Collect the log.
    curl -i -H "Content-Type: application/json" -XPOST ' http://server.ip/get-logs
    """

    logfile = os.path.join(LOGS_FOLDER , 'logs.txt')
    compresed_logfile = os.path.join(LOGS_FOLDER, 'logs.zip')
    try:
        files_to_zip = [logfile, ]
        with zipfile.ZipFile(compresed_logfile, 'w') as zipf:
            for file_path in files_to_zip:
                zipf.write(file_path)
    except Exception as e:
        print(e)
        return "Error in result processing.", 404, {'Content-Type': 'text/html'}

    print("logs compressed, sending to server...")
    return send_file(compresed_logfile, as_attachment=True)


if __name__ == '__main__':
    # Create these folders
    assert(os.path.exists(UPLOAD_FOLDER))
    assert(os.path.exists(LOGS_FOLDER))
    assert(os.path.isfile(LAUNCHER_EXE))
    os.system('w32tm /config /manualpeerlist:"192.168.1.1" /syncfromflags:manual /update')
    os.system('net start w32time')
    print("---> You need to run this program as administrator <---")
    app.run(host='0.0.0.0', port=5000)
