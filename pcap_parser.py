from scapy.all import *
import pandas as pd
import argparse
import logging

#TODO ARP

TRACE = "logs/virussign.com_31e6af26bb87de410ce6a56701730ea9.vir/virussign.com_31e6af26bb87de410ce6a56701730ea9.vir.pcap"
LOGS = "logs/virussign.com_31e6af26bb87de410ce6a56701730ea9.vir/logs.txt"
OUT_FILE = "logs/virussign.com_31e6af26bb87de410ce6a56701730ea9.vir/prova.pcap"
LOG_ERR_FILE = "logs/virussign.com_31e6af26bb87de410ce6a56701730ea9.vir/logs_errors.txt"

MARGIN = 500 # [s]
TCP_CONN_MARGIN = 0.3
LDAP_DELTA = 116444736000000000 # [100 ns]

ETH_P_IP = 0x0800
ETH_P_ARP = 0x0806
IPPROTO_TCP = 6
IPPROTO_UDP = 17
IPPROTO_ICMP = 1
ECHO_REQ = 8
ECHO_REP = 0

OUT = "OUT"
IN = "IN"

tcp_conn_list = list()
pkt_list_out = list()

COLUMNS = ["tstamp",
           "direction",
           "pid",
           "tid",
           "eth.src",
           "eth.dst",
           "eth.type",
           "ip.src",
           "ip.dst",
           "ip.proto",
           "srcport",
           "dstport",
           "seqn"
           ]


logFormatter = logging.Formatter(
    "%(asctime)s [%(threadName)-12.12s] [%(levelname)-5.5s]  %(message)s")
rootLogger = logging.getLogger("logger")
consoleHandler = logging.StreamHandler()
consoleHandler.setFormatter(logFormatter)
rootLogger.addHandler(consoleHandler)

# logger for errors in logs file
errLogger = logging.getLogger("err_logger")


def parse_args():
    parser = argparse.ArgumentParser()
    parser.add_argument("-t", metavar="trace_file_path", default=TRACE, help="path to trace file")
    parser.add_argument("-l", metavar="logs_file_path", default=LOGS, help="path to logs file")
    parser.add_argument("-o", metavar="out_file_path", default=OUT_FILE, help="path to out file")
    parser.add_argument("-e", metavar="out_log_err_path", default=LOG_ERR_FILE, help="path to out log error file")
    parser.add_argument("--debug", action='store_true', help="print debug logs")
    args = parser.parse_args()
    return args.l, args.t, args.o, args.e, args.debug


def read_logs(log_file):
    logs = pd.read_csv(log_file, header=None, names=COLUMNS)
    # remove the delta and convert from 100 ns to seconds (1e7)
    print(logs["tstamp"])
    logs["tstamp"] = logs["tstamp"].apply(lambda x: (x - LDAP_DELTA) / 1e7)
    # fix hex values
    logs["eth.type"] = logs["eth.type"].apply(lambda x: int(str(x), 16))
    logs.fillna("", inplace=True)
    return logs


def read_trace(trace_file):
    trace = rdpcap(trace_file)
    return trace


def trace_find_idx_from_ts(trace, timestamp, direction):
    # add margin to deal with desync
    if direction == OUT:
        # timestamp has to be greater
        for i in range(len(trace)):
            if trace[i].time >= timestamp - MARGIN:
                rootLogger.debug(f"timestamp found! pkt #{i}, time: {trace[i].time}")
                return i
    elif direction == IN:
        # timestamp has to be lower
        for i in range(len(trace)-1):
            if trace[i].time <= timestamp + MARGIN and trace[i+1].time > timestamp + MARGIN:
                rootLogger.debug(f"timestamp found! pkt #{i}, time: {trace[i].time}")
                return i
        # check last
        if trace[-1].time <= timestamp + MARGIN:
            rootLogger.debug(f"timestamp found! pkt #{i+1}, time: {trace[i+1].time}")
            return i+1
    # not found
    return -1


def check_pkt_eq_log(pkt, log, icmp_reply_seq=False):
    # TODO empty fields?
    # TODO all layers and protocols (IPv6?)
    if log["ip.proto"] == IPPROTO_UDP:
        if UDP in pkt:
            return (pkt[UDP].sport == log["srcport"] and
                    pkt[UDP].dport == log["dstport"] and
                    pkt[IP].src == log["ip.src"] and
                    pkt[IP].dst == log["ip.dst"] and
                    pkt[Ether].src == log["eth.src"] and
                    pkt[Ether].dst == log["eth.dst"])
        else:
            return False
    elif log["ip.proto"] == IPPROTO_TCP:
        if TCP in pkt:
            return (pkt[TCP].sport == log["srcport"] and
                    pkt[TCP].dport == log["dstport"] and
                    pkt[IP].src == log["ip.src"] and
                    pkt[IP].dst == log["ip.dst"] and
                    pkt[Ether].src == log["eth.src"] and
                    pkt[Ether].dst == log["eth.dst"])
        else:
            return False
    elif log["ip.proto"] == IPPROTO_ICMP:
        if ICMP in pkt:
            if not icmp_reply_seq:
                return (pkt[ICMP].type == ECHO_REQ and
                        log["srcport"] == ECHO_REQ and
                        pkt[IP].src == log["ip.src"] and
                        pkt[IP].dst == log["ip.dst"] and
                        pkt[Ether].src == log["eth.src"] and
                        pkt[Ether].dst == log["eth.dst"])
            else:
                return (pkt[ICMP].type == ECHO_REP and
                        pkt[ICMP].seq == icmp_reply_seq and
                        pkt[IP].dst == log["ip.src"] and
                        pkt[IP].src == log["ip.dst"] and
                        pkt[Ether].src == log["eth.dst"] and
                        pkt[Ether].dst == log["eth.src"])
        else:
            return False
    else:
        # generic
        if IP in pkt:
            return (pkt[IP].src == log["ip.src"] and
                    pkt[IP].dst == log["ip.dst"] and
                    pkt[Ether].src == log["eth.src"] and
                    pkt[Ether].dst == log["eth.dst"])
        elif Ether in pkt:
            return (pkt[Ether].src == log["eth.src"] and
                    pkt[Ether].dst == log["eth.dst"] and
                    pkt[Ether].type == log["eth.type"])
        else:
            rootLogger.warning("packet is not ethernet")
    

def find_pkt(log, trace):
    # get first packet in trace from timestamp
    # start_idx = trace_find_idx_from_ts(trace, log["tstamp"], log["direction"])
    # if start_idx < 0:
    #     rootLogger.debug("timestamp not found!")


    # start from first packet
    if log["direction"] == OUT:
        start_idx = 0
    elif log["direction"] == IN:
        start_idx = len(trace) - 1



    # if packet is incoming need to loop backwards
    if log["direction"] == OUT:
        rng = range(start_idx, len(trace))
    elif log["direction"] == IN:
        rng = range(start_idx, 0, -1)
    else:
        rootLogger.error(f"direction unknown: {log['direction']}")
        return -1
    # loop over trace
    for idx in rng:
        # end search if delay is greater than MARGIN (100 ms)
        if abs(trace[idx].time - log["tstamp"]) > MARGIN:
            rootLogger.warning(f"delay margin exceeded, log: {log['tstamp']}, cur pkt in trace: {trace[idx].time}")
            return -1
        if check_pkt_eq_log(trace[idx], log):
            return idx
    # end of trace reached
    return -1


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


def compare_tcp_conn_log(log, conn):    
    return (
        (log["ip.src"] == conn["sock1"]["ip"] and
         log["srcport"] == conn["sock1"]["port"] and
         log["ip.dst"] == conn["sock2"]["ip"] and
         log["dstport"] == conn["sock2"]["port"])
        or
        (log["ip.dst"] == conn["sock1"]["ip"] and
         log["dstport"] == conn["sock1"]["port"] and
         log["ip.src"] == conn["sock2"]["ip"] and
         log["srcport"] == conn["sock2"]["port"])
        )


def find_tcp(log, trace):
    '''
    just take everything from a TCP connection
    if something else reopens a connection using the same couple of ports
    there will be an error
    (should not look at MAC addresses?)

    POSSIBLE IMPROVEMENTS:
    - go over every single packet, then complete with missing ACKs
    - check that handshake was completed
    - check if connection is closed (FIN, RST)
    '''
    # first check conn
    conn = {
        "sock1": {"ip": log["ip.src"], "port": log["srcport"]},
        "sock2": {"ip": log["ip.dst"], "port": log["dstport"]}
    }
    conn_rev = {
        "sock1": conn["sock2"],
        "sock2": conn["sock1"]
    }
    # check if the connection has been already processed
    if conn in tcp_conn_list:
        return

    # find first packet
    first_pkt_idx = find_pkt(log, trace)
    if first_pkt_idx < 0:
        # not found
        return
    pkt_idx_list = list()
    for idx in range(first_pkt_idx, len(trace)):
        if compare_tcp_conn(trace[idx], conn):
            rootLogger.debug(f"found: pkt #{idx}")
            pkt_idx_list.append(idx)
            # add to output list
            pkt_list_out.append(trace[idx])
    # start removing from the last one, to not break the index
    for idx in reversed(pkt_idx_list):
        rootLogger.debug(f"elim #{idx}")
        trace.pop(idx)
    
    tcp_conn_list.append(conn)
    tcp_conn_list.append(conn_rev)

def find_tcp_v2(log, trace, logs):
    '''
    just take everything from a TCP connection
    if something else reopens a connection using the same couple of ports
    there will be an error
    (should not look at MAC addresses?)

    v2: save the list of found packets, then also save the list of log lines
    with the same connection and compare length
    if log lines are < TCP_CONN_MARGIN of the trace, discard

    POSSIBLE IMPROVEMENTS:
    - go over every single packet, then complete with missing ACKs
    - check that handshake was completed
    - check if connection is closed (FIN, RST)
    '''
    log_conn_list = list()
    pkt_conn_list = list()
    # first check conn
    conn = {
        "sock1": {"ip": log["ip.src"], "port": log["srcport"]},
        "sock2": {"ip": log["ip.dst"], "port": log["dstport"]}
    }
    conn_rev = {
        "sock1": conn["sock2"],
        "sock2": conn["sock1"]
    }
    # check if the connection has been already processed
    if conn in tcp_conn_list:
        return

    # find first packet
    first_pkt_idx = find_pkt(log, trace)
    if first_pkt_idx < 0:
        # not found
        return
    pkt_idx_list = list()
    for idx in range(first_pkt_idx, len(trace)):
        if compare_tcp_conn(trace[idx], conn):
            rootLogger.debug(f"found: pkt #{idx}")
            pkt_idx_list.append(idx)
            # add to pkt conn list
            pkt_conn_list.append(trace[idx])

    # count packets not considering outgoing ACKs and retransmits
    num_retransmit = 0
    seq_numbers = list()
    for pkt in pkt_conn_list:
        if pkt[TCP].seq not in seq_numbers:
            seq_numbers.append(pkt[TCP].seq)
        else:
            num_retransmit += 1
    #TODO ACKs

    num_pkts = len(pkt_conn_list)

    rootLogger.debug(f"found {num_retransmit} retransmits")
    rootLogger.debug(f"tot number of pkts found: {num_pkts}")
    num_pkts -= num_retransmit
    rootLogger.debug(f"number of pkts found, not counting retransmits: {num_pkts}")

    # find log lines with same connection
    for idx, row in logs.iterrows():
        if compare_tcp_conn_log(row, conn):
            rootLogger.debug(f"found: log #{idx} belonging to conn")
            log_conn_list.append(row)
    rootLogger.debug(f"pkt # in trace: {num_pkts}, pkt # in logs: {len(log_conn_list)}")
    # the packet was "probably" logged by mistake
    if len(log_conn_list) < num_pkts * TCP_CONN_MARGIN:
        rootLogger.info(f"log line with TCP pkt discarded:\n{log}")
        # errLogger.info(f"\n{log}\n")
        errLogger.info(str(log.values).replace(" ", ",").replace("'", "").replace("[", "").replace("]", "").replace("\n", ""))
        return

    # do pkt list out
    pkt_list_out.extend(pkt_conn_list)
    # start removing from the last one, to not break the index
    for idx in reversed(pkt_idx_list):
        rootLogger.debug(f"elim #{idx}")
        trace.pop(idx)
    
    tcp_conn_list.append(conn)
    tcp_conn_list.append(conn_rev)


def find_udp(log, trace):
    idx = find_pkt(log, trace)
    if idx < 0:
        # not found
        return
    rootLogger.debug(f"found, pkt #{idx}")
    # when found, remove from input trace and add to output trace
    pkt_list_out.append(trace.pop(idx))


def find_ip_generic(log, trace):
    idx = find_pkt(log, trace)
    if idx < 0:
        # not found
        return
    rootLogger.debug(f"found, pkt #{idx}")
    # when found, remove from input trace and add to output trace
    pkt_list_out.append(trace.pop(idx))


def find_icmp(log, trace):
    '''
    only the outgoing echo request will be in the logs file
    the reply has to be found in the trace
    (other ICMP types are not considered for now)
    '''
    # echo request appears to have source port 8, like the type
    if log["srcport"] != ECHO_REQ:
        rootLogger.warning(f"This packet does not seem like an echo request, other types are not implemented yet\n{log}")
        return
    echo_req_idx = find_pkt(log, trace)
    if echo_req_idx < 0:
        # not found
        return
    rootLogger.debug(f"found, pkt #{echo_req_idx}")
    icmp_reply_seq = trace[echo_req_idx][ICMP].seq
    # when found, remove from input trace and add to output trace
    pkt_list_out.append(trace.pop(echo_req_idx))
    # find echo reply
    echo_rep_idx_list = list()
    for idx in range(echo_req_idx, len(trace)):
        if check_pkt_eq_log(trace[idx], log, icmp_reply_seq=icmp_reply_seq):
            rootLogger.debug(f"reply found, pkt #{idx}")
            echo_rep_idx_list.append(idx)
            # add to output list
            pkt_list_out.append(trace[idx])

    if len(echo_rep_idx_list) == 0:
        rootLogger.info(f"no reply found for echo request")
        return
    # start removing from the last one, to not break the index
    for idx in reversed(echo_rep_idx_list):
        rootLogger.debug(f"elim #{idx}")
        trace.pop(idx)


def parse_pcap(logs_file, trace_file, out_file, log_err_file, dbg=False):
    global tcp_conn_list, pkt_list_out
    # logger for errors in logs file
    if errLogger.hasHandlers():
        for handler in errLogger.handlers:
            errLogger.removeHandler(handler)
    fileHandler = logging.FileHandler(log_err_file)
    fileHandler.setFormatter(logFormatter)
    errLogger.addHandler(fileHandler)
    errLogger.setLevel(logging.INFO)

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
    for _, log in logs.iterrows():
        if log["eth.type"] == ETH_P_IP:
            if log["ip.proto"] == IPPROTO_TCP:
                rootLogger.debug(f"TCP packet:\n{log}")
                find_tcp_v2(log, trace, logs)
            elif log["ip.proto"] == IPPROTO_UDP:
                rootLogger.debug(f"UDP packet:\n{log}")
                find_udp(log, trace)
            elif log["ip.proto"] == IPPROTO_ICMP:
                rootLogger.debug(f"ICMP packet:\n{log}")
                find_icmp(log, trace)
            else:
                rootLogger.debug(f"generic packet: ip.proto = {log['ip.proto']}")
                find_ip_generic(log, trace)
        else:
            rootLogger.info(f"eth.type = {log['eth.type']}, not implemented yet!")
            # TODO IPv6, ARP?
            continue
    # sort pkt list by timestamp and make scapy pkt list
    trace_out = PacketList(sorted(pkt_list_out, key=lambda x: x.time))
    # write output pcap
    wrpcap(out_file, trace_out)


if __name__ == "__main__":
    logs_file, trace_file, out_file, out_log_err_file, dbg = parse_args()
    parse_pcap(logs_file, trace_file, out_file, out_log_err_file, dbg)
