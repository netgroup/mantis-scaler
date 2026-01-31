import os
import sys
import subprocess
import datetime
import time
import threading
from scapy.all import PcapReader

BASE_DIR = "/mnt/data/{type_of_analysis}"
#BASE_DIR = "/mnt/data/Distributed/5min_v4/Distributed"
PARSER_SCRIPT = "pcap_parser_v2.py"
HISTORY_FILE = "/mnt/data/{type_of_analysis}/processed_history.txt"
CHECK_INTERVAL = 15

# --- THREAD SAFETY ---
history_lock = threading.Lock()
processed_set = set()

def load_history():
    if not os.path.exists(HISTORY_FILE):
        return set()
    try:
        with open(HISTORY_FILE, "r") as f:
            return set(line.strip() for line in f if line.strip())
    except:
        return set()

def save_to_history(folder_name):
    with history_lock:
        with open(HISTORY_FILE, "a") as f:
            f.write(f"{folder_name}\n")
        processed_set.add(folder_name)

def get_pcap_info(file_path):
    if not os.path.exists(file_path) or os.path.getsize(file_path) == 0:
        return 0, None
    try:
        count = 0
        with PcapReader(file_path) as pcap:
            for _ in pcap:
                count += 1
        return count, True
    except:
        return 0, None

def process_folder(folder_name, python_exe):
    folder_path = os.path.join(BASE_DIR, folder_name)
    original_pcap = os.path.join(folder_path, f"{folder_name}.pcap")
    log_file = os.path.join(folder_path, "logs.txt")
    clean_pcap = os.path.join(folder_path, "clean.pcap")
    temp_clean = os.path.join(folder_path, "clean_new_verify.pcap")

    if not os.path.exists(os.path.join(folder_path, "meta.json")):
        return False

    if not os.path.exists(log_file) or os.path.getsize(log_file) == 0:
        return False

    if not os.path.exists(original_pcap):
        return False

    old_count, _ = get_pcap_info(clean_pcap)

    cmd = [python_exe, PARSER_SCRIPT, "-l", log_file, "-t", original_pcap, "-o", temp_clean]

    try:
        subprocess.run(cmd, capture_output=True, text=True, check=True)
        new_count, _ = get_pcap_info(temp_clean)

        print(f"[{datetime.datetime.now().strftime('%H:%M:%S')}] Riparato: {folder_name}")
        if old_count != new_count:
            print(f"      Packets: {old_count} -> {new_count}")

        if os.path.exists(temp_clean):
            os.replace(temp_clean, clean_pcap)
            return True
    except Exception as e:
        print(f"      Error: {folder_name}: {e}")
    return False

def worker_thread(folders_to_process, python_exe):
    for folder in folders_to_process:
        if folder not in processed_set:
            if process_folder(folder, python_exe):
                save_to_history(folder)

def start_monitor(max_workers=4):
    global processed_set
    python_exe = sys.executable
    processed_set = load_history()

    print(f"=== MANTIS PCAP GENERATOR ===")
    print(f"PCAP already created: {len(processed_set)}")
    print(f"Worker: {max_workers}\n")

    try:
        while True:
            current_folders = [f for f in os.listdir(BASE_DIR)
                             if os.path.isdir(os.path.join(BASE_DIR, f))]

            to_process = []
            for f in current_folders:
                if f not in processed_set:
                    log_path = os.path.join(BASE_DIR, f, "logs.txt")
                    if os.path.exists(log_path) and os.path.getsize(log_path) > 0:
                        to_process.append(f)

            if to_process:
                print(f"[{datetime.datetime.now().strftime('%H:%M:%S')}] New file with traffic: {len(to_process)}")
                threads = []
                chunk_size = max(1, len(to_process) // max_workers)

                for i in range(0, len(to_process), chunk_size):
                    chunk = to_process[i:i + chunk_size]
                    t = threading.Thread(target=worker_thread, args=(chunk, python_exe))
                    t.start()
                    threads.append(t)

                for t in threads:
                    t.join()

            time.sleep(CHECK_INTERVAL)
    except KeyboardInterrupt:
        print("\nSTOP.")

if __name__ == "__main__":
    max_workers = int(sys.argv[1]) if len(sys.argv) > 1 else 4
    start_monitor(max_workers=max_workers)