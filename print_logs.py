import os
import argparse
from scapy.all import *
from rich.console import Console
from rich.table import Table
from rich.progress import track


def read_lines(file):
    with open(file, 'r') as fp:
        lines = len(fp.readlines())
        return lines

def get_packets_number(pcap_file):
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
    table.add_column("clean pkts", justify="right", style="green")
    table.add_column("logs errors", justify="right", style="red")
    table.add_column("sanity", style="red")

    for d in track(os.listdir(dirname), "Analysing data..."):
        dir_path = os.path.join(dirname, d)
        if os.path.isdir(dir_path):
            clean_file = os.path.join(dir_path, "clean.pcap")
            log_file = os.path.join(dir_path, "logs.txt")
            log_file_error = os.path.join(dir_path, "logs_errors.txt")
            if os.path.isfile(clean_file):
                clean_size = os.path.getsize(clean_file)
                clean_packets_number = get_packets_number(clean_file)
                #log_size = os.path.getsize(log_file)
                log_lines = read_lines(log_file) 
                log_error_lines = read_lines(log_file_error) if os.path.isfile(log_file_error) else 0
                #print(f"{clean_file} {clean_size} \n {log_file} {log_size}")
                if log_lines == 0 and clean_packets_number == 0:
                    check = '[bold grey]- '
                elif (log_lines > clean_packets_number) or \
                   (log_lines == 0 and clean_packets_number > 0) or \
                   (clean_packets_number > log_lines * 2.5): 
                    check = '[bold red]X '
                else:
                    check = '[green]:heavy_check_mark:'
                table.add_row(d, str(log_lines), str(clean_packets_number), str(log_error_lines), check)
                #if log_lines > clean_packets_number:

    console = Console()
    console.print(table)

def parse_args():
    parser = argparse.ArgumentParser()
    parser.add_argument("-d", metavar="logs_dir_path", default="logs", help="path to logs dir")
    args = parser.parse_args()
    print(args.d)
    return args.d

if __name__ == '__main__':
    dirname = parse_args()
    print_logs(dirname)
