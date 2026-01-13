from flask import Flask, request, send_file
import subprocess
import os
import zipfile
import time
import shutil
import sys

app = Flask(__name__)

# --- CONFIGURAZIONE ---
BASE_DIR = r"C:\malwareTraces"
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")

# File per la gestione dello stato
LOCK_FILE = os.path.join(BASE_DIR, "analysis.lock")
LOG_FILE = os.path.join(BASE_DIR, "logs.txt")
PID_FILE = os.path.join(BASE_DIR, "pid.txt")
CRASH_ZIP = os.path.join(BASE_DIR, "crash_logs.zip")
LOGS_ZIP = os.path.join(BASE_DIR, "logs.zip")

# Binari Mantis
LAUNCHER_EXE = r"C:\Users\bruno\Desktop\Mantis\x64\Release\Launcher.exe"
TESTINGCLIENT_EXE = r"C:\Users\bruno\Desktop\Mantis\x64\Release\TestingClient.exe"

def init_server():
    if not os.path.exists(UPLOAD_FOLDER):
        os.makedirs(UPLOAD_FOLDER)

    # 1. Disabilita Firewall
    try:
        subprocess.run("netsh advfirewall set allprofiles state off", shell=True)
        print("[INIT] Firewall disabilitato.", flush=True)
    except:
        pass

    # 2. Recovery Crash
    if os.path.exists(LOCK_FILE):
        print("[BOOT] Rilevato riavvio anomalo (BSOD/Crash).", flush=True)
        if os.path.exists(LOG_FILE):
            try:
                with zipfile.ZipFile(CRASH_ZIP, 'w', zipfile.ZIP_DEFLATED) as zipf:
                    zipf.write(LOG_FILE, arcname='logs_crash.txt')
            except: pass
        try: os.remove(LOCK_FILE)
        except: pass
    else:
        print("[BOOT] Avvio pulito.", flush=True)

init_server()

@app.route('/ping', methods=['GET'])
def ping(): return "pong", 200

@app.route('/download-program', methods=['POST'])
def download():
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
    if 'file' not in request.files: return "No file", 400
    f = request.files['file']
    save_path = os.path.join(UPLOAD_FOLDER, f.filename)
    f.save(save_path)
    print(f"[UPLOAD] {f.filename}", flush=True)
    return "OK", 200

@app.route('/start', methods=['POST'])
def start():
    try:
        data = request.get_json(force=True)
        command = data.get('program', '')
        args_raw = data.get('args', '')

        if isinstance(args_raw, list): args_list = args_raw
        else: args_list = args_raw.split(' ') if args_raw else []

        print(f"[START REQUEST] {command}", flush=True)

        # 1. Crea Lock File
        with open(LOCK_FILE, 'w') as f: f.write(str(time.time()))

        # 2. Sync NTP
        try: subprocess.run(['w32tm', '/resync', '/force'], timeout=3, capture_output=True)
        except: pass

        # 3. Avvio Driver
        print("[DRIVER] Avvio Mantis...", flush=True)
        subprocess.run(['sc', 'start', 'Mantis'], capture_output=True)

        # 4. Avvio Malware (Fast Fail Check)
        work_dir = os.path.dirname(command)
        if not work_dir: work_dir = UPLOAD_FOLDER

        full_cmd = [LAUNCHER_EXE, '-1', command] + args_list
        print(f"[EXEC] Comando: {full_cmd}", flush=True)

        try:
            proc = subprocess.Popen(full_cmd, cwd=work_dir, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            stdout_data, _ = proc.communicate(timeout=20)
            stdout_data = str(stdout_data)
            if "CreateProcessA failed" in stdout_data or "errror" in stdout_data or "ERROR" in stdout_data or "not valid Win32" in stdout_data:
                print(f"[DEBUG] {stdout_data}")
                raise ValueError('Malware fail')
            print(f"[SUCCESS] PID Avviato {proc.pid}")

            print(f"[DEBUG] {stdout_data}")
            try:
                with open(PID_FILE, 'w') as f:
                    f.write(stdout_data)
                    f.flush()
                    print(f"[DEBUG] PID scritto su file: {proc.pid}")
            except Exception as e:
                return f"Errore scrittura PID: {e}", 500
            return f"Started PID {proc.pid}", 200

        except Exception as e:
            print(f"[START FAIL] Il processo non può essere avviato {e}", flush=True)

            if os.path.exists(LOCK_FILE): os.remove(LOCK_FILE)

            if os.path.exists(command):
                try: os.remove(command)
                except: pass

            # Restituiamo ERRORE 500 al client
            return f"Launch Failed: {str(e)}", 500

    except Exception as e:
        print(f"[START ERROR] {e}", flush=True)
        return str(e), 500

@app.route('/stop', methods=['POST'])
def stop():
    print("[STOP] Stopping analysis...", flush=True)
    try:
        # Tentativo gentile
        subprocess.run([TESTINGCLIENT_EXE, 'stop'], timeout=5, capture_output=True)
        subprocess.run(['sc', 'stop', 'Mantis'], timeout=5, capture_output=True)
    except:
        # Se fallisce o va in timeout, non importa.
        # Rispondiamo OK così il client prosegue col revert.
        print("[WARN] Stop forzato o timeout driver.", flush=True)

    if os.path.exists(LOCK_FILE): os.remove(LOCK_FILE)

    return "Stopped", 200

@app.route('/get-logs', methods=['GET'])
def result():
    files_to_zip = {
        LOG_FILE: 'logs.txt',
        PID_FILE: 'pid.txt'
    }

    try:
        with zipfile.ZipFile(LOGS_ZIP, 'w', zipfile.ZIP_DEFLATED) as zipf:
            for filepath, arcname in files_to_zip.items():
                if os.path.exists(filepath):
                    zipf.write(filepath, arcname=arcname)

        return send_file(LOGS_ZIP, as_attachment=True)
    except Exception as e:
        return f"Error zipping: {e}", 500


if __name__ == '__main__':
    print("--- MANTIS SERVER READY ---", flush=True)
    app.run(host='0.0.0.0', port=5000, threaded=True)
