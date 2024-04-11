import os
from scapy.all import *
from rich.console import Console
from rich.table import Table

def read_lines(file):
    with open(file, 'r') as fp:
        lines = len(fp.readlines())
        return lines

def get_packets_number(pcap_file):
    count = 0
    for packet in rdpcap(pcap_file):
            count += 1
    return count


def print_logs():
    """
    Printing the stats for log files
    """
    table = Table(title="Logs dir")

    table.add_column("Folder", style="magenta")
    table.add_column("logs lines", justify="right", style="cyan")
    table.add_column("clean pkts", justify="right", style="green")
    table.add_column("ok?", style="red")

    LOGS_PATH = "logs"
    for d in os.listdir(LOGS_PATH):
        dir_path = os.path.join(LOGS_PATH, d)
        if os.path.isdir(dir_path):
            clean_file = os.path.join(dir_path, "clean.pcap")
            log_file = os.path.join(dir_path, "logs.txt")
            if os.path.isfile(clean_file):
                clean_size = os.path.getsize(clean_file)
                clean_packets_number = get_packets_number(clean_file)
                #log_size = os.path.getsize(log_file)
                log_lines = read_lines(log_file) 
                #print(f"{clean_file} {clean_size} \n {log_file} {log_size}")
                check = '[bold red]X ' if  log_lines > clean_packets_number else '[green]:heavy_check_mark:'
                table.add_row(d, str(log_lines), str(clean_packets_number), check)
                #if log_lines > clean_packets_number:

    console = Console()
    console.print(table)

if __name__ == '__main__':
    print_logs()
