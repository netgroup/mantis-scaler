import os
import argparse
from scapy.all import *
from rich.console import Console
from rich.table import Table
from rich.progress import track


def read_lines(file):
    if not os.path.isfile(file):
        return 0
    with open(file, 'r') as fp:
        lines = len(fp.readlines())
        return lines

def get_packets_number(pcap_file):
    if not os.path.isfile(pcap_file):
        return 0
    count = 0
    for packet in rdpcap(pcap_file):
            count += 1
    return count


def print_logs(dirname="logs"):
    """
    Printing the stats for log files
    """
    table = Table(title="Logs dir")

    table.add_column("Folder", style="magenta")
    table.add_column("logs lines", justify="right", style="cyan")
    table.add_column("trace size", justify="right", style="cyan")
    table.add_column("clean pkts", justify="right", style="green")
    #table.add_column("logs errors", justify="right", style="red")
    table.add_column("sanity", style="red")
    logs_n = 0
    filled_logs_n = 0

    for d in track(os.listdir(dirname), "Analysing data..."):
        logs_n += 1
        dir_path = os.path.join(dirname, d)
        if os.path.isdir(dir_path):
            clean_file = os.path.join(dir_path, "clean.pcap")
            log_file = os.path.join(dir_path, "logs.txt")
            log_file_error = os.path.join(dir_path, "logs_errors.txt")
            trace_file = os.path.join(dir_path, f"{d}.pcap")
            trace_size = 0
            if os.path.isfile(trace_file):
                trace_size = os.path.getsize(trace_file)
            clean_size = 0
            if os.path.isfile(clean_file):
                clean_size = os.path.getsize(clean_file)
            clean_packets_number = get_packets_number(clean_file)
            #log_size = os.path.getsize(log_file)
            log_lines = read_lines(log_file) 
            log_error_lines = read_lines(log_file_error) if os.path.isfile(log_file_error) else 0
            #print(f"{clean_file} {clean_size} \n {log_file} {log_size}")
            # Sanity checks
            if log_lines == 0 and clean_packets_number == 0:
                check = '[bold grey]- '
            elif (log_lines > 0 and clean_packets_number == 0) or \
                (log_lines == 0 and clean_packets_number > 0):
                check = '[bold red]X '
            else:
                check = '[green]:heavy_check_mark:'
            if log_lines > 0:
                filled_logs_n += 1
            #if log_lines > clean_packets_number:
            if log_lines > 0:
                table.add_row(d, str(log_lines), str(trace_size), str(clean_packets_number), check)
                #table.add_row(d, str(log_lines), str(trace_size), str(clean_packets_number), str(log_error_lines), check)

    console = Console()
    console.print(table)
    console.print(f"Reported {filled_logs_n} runs with at least one packet logged, over {logs_n} malware analyzed")

def parse_args():
    parser = argparse.ArgumentParser()
    #parser.add_argument("-d", metavar="logs_dir_path", default="logs", help="path to logs dir")
    parser.add_argument("directory", metavar="logs_dir_path", default="logs", help="path to logs dir")
    args = parser.parse_args()
    print(args.directory)
    return args.directory

if __name__ == '__main__':
    dirname = parse_args()
    print_logs(dirname)
