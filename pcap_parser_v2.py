from scapy.all import *
import pandas as pd
import argparse
import logging
import json
import os

TRACE = "/home/bruno/malware-tracer-agent/sdb1/logs_win11/wget_repubblica_v5/wget_repubblica_v5.pcap"
LOGS = "/home/bruno/malware-tracer-agent/sdb1/logs_win11/wget_repubblica_v5/logs.txt"
OUT_FILE = "/home/bruno/malware-tracer-agent/sdb1/logs_win11/wget_repubblica_v5/clean.pcap"

MARGIN = 3 # [s]
LDAP_DELTA = 116444736000000000 # [100 ns]

IPPROTO_TCP = 6
IPPROTO_UDP = 17
IPPROTO_ICMP = 1

tcp_conn_list = list()
pkt_list_out = list()

COLUMNS = ["tstamp",
           "sock_op",
           "pid",
           "tid",
           "ip.proto",
           "srcport"
           ]

CLOSE = "CLOSE"


logFormatter = logging.Formatter(
    "%(asctime)s [%(threadName)-12.12s] [%(levelname)-5.5s]  %(message)s")
rootLogger = logging.getLogger("logger")
consoleHandler = logging.StreamHandler()
consoleHandler.setFormatter(logFormatter)
rootLogger.addHandler(consoleHandler)


def parse_args():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "-t",
        metavar="trace_file_path",
        default=TRACE,
        help="path to trace file or to directory with all traces (for SLIPS)"
        )
    parser.add_argument(
        "-l",
        metavar="logs_file_path",
        default=LOGS,
        help="path to logs file or to active malwares JSON log file (for SLIPS)"
        )
    parser.add_argument(
        "-o",
        metavar="out_file_path",
        default=OUT_FILE,
        help="path to out file"
        )
    parser.add_argument(
        "--debug",
        action='store_true',
        help="print debug logs"
        )
    parser.add_argument(
        "--slips",
        action='store_true',
        help="parse SLIPS logs"
        )
    args = parser.parse_args()
    return args.l, args.t, args.o, args.debug, args.slips


def read_logs(log_file):
    logs = pd.read_csv(log_file, header=None, names=COLUMNS)
    # remove the delta and convert from 100 ns to seconds (1e7)
    logs["tstamp"] = logs["tstamp"].apply(lambda x: (x - LDAP_DELTA) / 1e7)
    logs.fillna("", inplace=True)
    return logs


def read_trace(trace_file):
    trace = rdpcap(trace_file)
    return trace


def check_pkt_eq_log(pkt, log, icmp_reply_seq=False):
    # TODO: what if malware opens listening port
    # what if this port is known, like port 80
    # do cross check with metadata and local ip addr?
    if log["ip.proto"] == IPPROTO_UDP:
        if UDP in pkt:
            return (pkt[UDP].sport == log["srcport"])
        else:
            return False
    elif log["ip.proto"] == IPPROTO_TCP:
        if TCP in pkt:
            return (pkt[TCP].sport == log["srcport"])
        else:
            return False
    else:
        # generic
        rootLogger.debug("generic packet (not TCP or UDP), skipping...")
        return False


def find_pkt(log, trace):
    # get first packet in trace from timestamp
    # start from first packet
    for idx in range(len(trace)):
        # start search only when distance to target timestamp is below margin
        if (log["tstamp"] - trace[idx].time) > MARGIN:
            continue
        # end search if delay is greater than MARGIN
        if (trace[idx].time - log["tstamp"]) > MARGIN:
            rootLogger.warning(f"delay margin exceeded, log: {log['tstamp']}, cur pkt in trace: {trace[idx].time}")
            return -1
        if check_pkt_eq_log(trace[idx], log):
            return idx
        # end of trace reached
        rootLogger.warning(f"not found. log: {log['tstamp']}, cur pkt in trace: {trace[idx].time}")
    return -1

def find_pkt_close(tstamp, trace):
    # get last packet index in trace from timestamp
    # start from first packet
    for idx in range(len(trace)):
        # end search if delay is greater than MARGIN
        if (trace[idx].time - tstamp) > MARGIN:
            break
    # found or end of trace reached
    return idx


def compare_tcp_conn(pkt, conn):
    # TODO ipv6
    if IP in pkt:
        sadd = pkt[IP].src
        dadd = pkt[IP].dst
    else:
        return False
    if TCP in pkt:
        sport = pkt[TCP].sport
        dport = pkt[TCP].dport
    else:
        return False

    return (
        (sadd == conn["sock1"]["ip"] and
         sport == conn["sock1"]["port"] and
         dadd == conn["sock2"]["ip"] and
         dport == conn["sock2"]["port"])
        or
        (dadd == conn["sock1"]["ip"] and
         dport == conn["sock1"]["port"] and
         sadd == conn["sock2"]["ip"] and
         sport == conn["sock2"]["port"])
        )


def compare_udp_conn(pkt, conn):
    # TODO ipv6
    if IP in pkt:
        sadd = pkt[IP].src
        dadd = pkt[IP].dst
    else:
        return False
    if UDP in pkt:
        sport = pkt[UDP].sport
        dport = pkt[UDP].dport
    else:
        return False

    return (
        (sadd == conn["sock1"]["ip"] and
         sport == conn["sock1"]["port"] and
         dadd == conn["sock2"]["ip"] and
         dport == conn["sock2"]["port"])
        or
        (dadd == conn["sock1"]["ip"] and
         dport == conn["sock1"]["port"] and
         sadd == conn["sock2"]["ip"] and
         sport == conn["sock2"]["port"])
        )



def find_tcp(log, trace):
    '''
    A TCP socket has been opened with a specific source port
    Simply take all the packets in the trace that share the same port
    '''

    # skip CLOSE
    if log["sock_op"] == CLOSE:
        return

    pkt_conn_list = list()

    # find first packet
    first_pkt_idx = find_pkt(log, trace)
    if first_pkt_idx < 0:
        # not found
        return
    # TCP connection
    conn = {
        "sock1": {"ip": trace[first_pkt_idx][IP].src,
                  "port": trace[first_pkt_idx][TCP].sport},
        "sock2": {"ip": trace[first_pkt_idx][IP].dst,
                  "port": trace[first_pkt_idx][TCP].dport}
    }
    pkt_idx_list = list()
    for idx in range(first_pkt_idx, len(trace)):
        if compare_tcp_conn(trace[idx], conn):
            rootLogger.debug(f"found: pkt #{idx}")
            pkt_idx_list.append(idx)
            # add to pkt conn list
            pkt_conn_list.append(trace[idx])
    # do pkt list out
    pkt_list_out.extend(pkt_conn_list)
    # start removing from the last one, to not break the index
    for idx in reversed(pkt_idx_list):
        rootLogger.debug(f"elim #{idx}")
        trace.pop(idx)



def find_udp(log, trace):
    '''
    A UDP socket has been opened with a specific source port
    Simply take all the packets in the trace that share the same port
    '''

    # skip CLOSE
    if log["sock_op"] == CLOSE:
        return

    pkt_conn_list = list()

    # find first packet
    first_pkt_idx = find_pkt(log, trace)
    if first_pkt_idx < 0:
        # not found
        return
    # UDP connection
    conn = {
        "sock1": {"ip": trace[first_pkt_idx][IP].src,
                  "port": trace[first_pkt_idx][UDP].sport},
        "sock2": {"ip": trace[first_pkt_idx][IP].dst,
                  "port": trace[first_pkt_idx][UDP].dport}
    }
    pkt_idx_list = list()
    for idx in range(first_pkt_idx, len(trace)):
        if compare_udp_conn(trace[idx], conn):
            rootLogger.debug(f"found: pkt #{idx}")
            pkt_idx_list.append(idx)
            # add to pkt conn list
            pkt_conn_list.append(trace[idx])
    # do pkt list out
    pkt_list_out.extend(pkt_conn_list)
    # start removing from the last one, to not break the index
    for idx in reversed(pkt_idx_list):
        rootLogger.debug(f"elim #{idx}")
        trace.pop(idx)


def find_tcp_check_time(log, trace, logs, log_idx):
    '''
    A TCP socket has been opened with a specific source port
    Find if there is a CLOSE logged on that connection
    Take all the packets in the trace that share the same port
    and are comprised between the OPEN and CLOSE timestamps
    '''

    # skip CLOSE
    if log["sock_op"] == CLOSE:
        return

    pkt_conn_list = list()

    # find first packet
    first_pkt_idx = find_pkt(log, trace)
    if first_pkt_idx < 0:
        # not found
        return
    rootLogger.debug(f"first packet found at index {first_pkt_idx}")

    # check if there is CLOSE logged and in case take timestamp
    close_tstamp = -1
    for idx in range(log_idx + 1, len(logs)):
        if (
            logs.iloc[idx]["sock_op"] == CLOSE
            and
            logs.iloc[idx]["srcport"] == log["srcport"]
            ):
            close_tstamp = logs.iloc[idx]["tstamp"]
            break

    # if close is found, find last packet
    if close_tstamp < 0:
        last_pkt_idx = len(trace) - 1
    else:
        last_pkt_idx = find_pkt_close(close_tstamp, trace)
    rootLogger.debug(f"last packet index has to be lower than {last_pkt_idx}")

    # TCP connection
    conn = {
        "sock1": {"ip": trace[first_pkt_idx][IP].src,
                  "port": trace[first_pkt_idx][TCP].sport},
        "sock2": {"ip": trace[first_pkt_idx][IP].dst,
                  "port": trace[first_pkt_idx][TCP].dport}
    }
    pkt_idx_list = list()
    for idx in range(first_pkt_idx, last_pkt_idx + 1):
        if compare_tcp_conn(trace[idx], conn):
            rootLogger.debug(f"found: pkt #{idx}")
            pkt_idx_list.append(idx)
            # add to pkt conn list
            pkt_conn_list.append(trace[idx])
    # do pkt list out
    pkt_list_out.extend(pkt_conn_list)
    # start removing from the last one, to not break the index
    for idx in reversed(pkt_idx_list):
        rootLogger.debug(f"elim #{idx}")
        trace.pop(idx)

def find_udp_check_time(log, trace, logs, log_idx):
    '''
    A UDP socket has been opened with a specific source port
    Find if there is a CLOSE logged on that connection
    Take all the packets in the trace that share the same port
    and are comprised between the OPEN and CLOSE timestamps
    '''

    # skip CLOSE
    if log["sock_op"] == CLOSE:
        return

    pkt_conn_list = list()

    # find first packet
    first_pkt_idx = find_pkt(log, trace)
    if first_pkt_idx < 0:
        # not found
        return
    rootLogger.debug(f"first packet found at index {first_pkt_idx}")
    rootLogger.debug(trace[first_pkt_idx].time)

    # check if there is CLOSE logged and in case take timestamp
    close_tstamp = -1
    for idx in range(log_idx + 1, len(logs)):
        if (
            logs.iloc[idx]["sock_op"] == CLOSE
            and
            logs.iloc[idx]["srcport"] == log["srcport"]
            ):
            close_tstamp = logs.iloc[idx]["tstamp"]
            break

    # if close is found, find last packet
    if close_tstamp < 0:
        last_pkt_idx = len(trace) - 1
    else:
        last_pkt_idx = find_pkt_close(close_tstamp, trace)
    rootLogger.debug(f"last packet index has to be lower than {last_pkt_idx}")

    pkt = trace[first_pkt_idx]

    if IP in pkt:
        ip_src = pkt[IP].src
        ip_dst = pkt[IP].dst
    elif IPv6 in pkt:
        ip_src = pkt[IPv6].src
        ip_dst = pkt[IPv6].dst
    else:
        # Se non è né IPv4 né IPv6 (es. ARP), saltiamo il pacchetto o logghiamo
        print(f"  Salto pacchetto non-IP all'indice {first_pkt_idx}: {pkt.summary()}")
        return

    conn = {
        "sock1": {"ip": ip_src,
                  "port": pkt[UDP].sport},
        "sock2": {"ip": ip_dst,
                  "port": pkt[UDP].dport}
    }

    pkt_idx_list = list()
    for idx in range(first_pkt_idx, last_pkt_idx + 1):
        if compare_udp_conn(trace[idx], conn):
            rootLogger.debug(f"found: pkt #{idx}")
            pkt_idx_list.append(idx)
            # add to pkt conn list
            pkt_conn_list.append(trace[idx])
    # do pkt list out
    pkt_list_out.extend(pkt_conn_list)
    # start removing from the last one, to not break the index
    for idx in reversed(pkt_idx_list):
        rootLogger.debug(f"elim #{idx}")
        trace.pop(idx)

def parse_pcap(logs_file, trace_file, out_file, dbg=False):
    global tcp_conn_list, pkt_list_out

    tcp_conn_list = list()
    pkt_list_out = list()

    if dbg:
        rootLogger.setLevel(logging.DEBUG)
    else:
        rootLogger.setLevel(logging.INFO)
    logs = read_logs(logs_file)
    rootLogger.debug(f"##########\nlogs:\n{logs}\n")
    trace = read_trace(trace_file)
    rootLogger.debug(f"##########\ntrace:\n{trace}\n")
    for idx, log in logs.iterrows():
        if log["ip.proto"] == IPPROTO_TCP:
            rootLogger.debug(f"TCP packet: {log.values}")
            # find_tcp(log, trace)
            find_tcp_check_time(log, trace, logs, idx)
        elif log["ip.proto"] == IPPROTO_UDP:
            rootLogger.debug(f"UDP packet: {log.values}")
            # find_udp(log, trace)
            find_udp_check_time(log, trace, logs, idx)
        elif log["ip.proto"] == IPPROTO_ICMP:
            rootLogger.debug(f"SKIPPING ICMP packet:\n{log}")
            # find_icmp(log, trace)
        else:
            rootLogger.debug(f"SKIPPING generic packet: ip.proto = {log['ip.proto']}")
            # find_ip_generic(log, trace)
    # sort pkt list by timestamp and make scapy pkt list
    trace_out = PacketList(sorted(pkt_list_out, key=lambda x: x.time))
    # write output pcap
    wrpcap(out_file, trace_out)


def parse_slips(in_dir, malware_list):
    global tcp_conn_list, pkt_list_out
    tcp_conn_list = list()
    pkt_list_out = list()

    with open(malware_list, "r") as file:
        malwares = json.load(file)
    i = 0
    for malware in malwares:
        trace_file = os.path.join(in_dir, malware, f"{malware}.pcap")
        logs_file = os.path.join(in_dir, malware, "slips_logs/alerts.json")
        if not os.path.exists(trace_file) or not os.path.exists(logs_file):
            continue
        i += 1
        print(f"\n############### Processing malware #{i} ###############\n")
        if i == 155:
            print(f"skipping 155: {malware}")
            continue
        out_file = os.path.join(in_dir, malware, "slips.pcap")
        with open(logs_file, "r") as file:
            for line in file:
                if "192.168.1.1" in line or "10.254.0.10" in line:
                    continue
                log = json.loads(line)
                attach = log.get("Attach")
                if attach is not None:
                    attach = attach[0]
                    content = attach.get("Content")
                    if content is None:
                        continue
                if "threat level: high" in content:
                    Source = log.get("Source")
                    if Source is None:
                        print(f"no Source in log: {log}")
                    elif len(Source) == 1:
                        print(f"no destination in log from malware {malware}:\n\n{log}")
                    else:
                        print(f'port: {log["Source"][1]["Port"][0]}, proto: {log["Source"][1]["Proto"][0]}')
                    # break
        # break


def parse_pcap_first_pid(logs_file, trace_file, out_file, dbg=False):
    global tcp_conn_list, pkt_list_out

    tcp_conn_list = list()
    pkt_list_out = list()
    pid = None

    if dbg:
        rootLogger.setLevel(logging.DEBUG)
    else:
        rootLogger.setLevel(logging.INFO)
    logs = read_logs(logs_file)
    rootLogger.debug(f"##########\nlogs:\n{logs}\n")
    trace = read_trace(trace_file)
    rootLogger.debug(f"##########\ntrace:\n{trace}\n")
    for idx, log in logs.iterrows():
        # use only first PID
        if pid is None:
            pid = log["pid"]
        elif pid != log["pid"]:
            continue
        if log["ip.proto"] == IPPROTO_TCP:
            rootLogger.debug(f"TCP packet: {log.values}")
            # find_tcp(log, trace)
            find_tcp_check_time(log, trace, logs, idx)
        elif log["ip.proto"] == IPPROTO_UDP:
            rootLogger.debug(f"UDP packet: {log.values}")
            # find_udp(log, trace)
            find_udp_check_time(log, trace, logs, idx)
        elif log["ip.proto"] == IPPROTO_ICMP:
            rootLogger.debug(f"SKIPPING ICMP packet:\n{log}")
            # find_icmp(log, trace)
        else:
            rootLogger.debug(f"SKIPPING generic packet: ip.proto = {log['ip.proto']}")
            # find_ip_generic(log, trace)
    # sort pkt list by timestamp and make scapy pkt list
    trace_out = PacketList(sorted(pkt_list_out, key=lambda x: x.time))
    # write output pcap
    wrpcap(out_file, trace_out)


if __name__ == "__main__":
    logs_file, trace_file, out_file, dbg, slips = parse_args()
    if slips:
        parse_slips(in_dir=trace_file, malware_list=logs_file)
    else:
        parse_pcap(logs_file, trace_file, out_file, dbg)
bruno@gruno-gw:~/mantis-s
