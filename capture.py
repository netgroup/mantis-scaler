from scapy.all import *
import time

INTERFACE = "ens33"
pendingPackets = []
baseFilename = "capture-"
totalPackets = 0

def handle_packet(packet):
    global pendingPackets, totalPackets
    print(f"processing packet {packet}")
    pendingPackets.append(packet)
    totalPackets += 1

    #if len(pendingPackets) >= 100:
    filename = baseFilename + str(totalPackets) + ".pcap"
    wrpcap(filename, pendingPackets)
    pendingPackets = []

#sniff(iface="ens33", filter="host 1.2.3.4" count=2, prn=handle_packet)
#sniff(iface="ens33", count=2, prn=handle_packet)
t = AsyncSniffer(iface=INTERFACE, count=2, prn=handle_packet)
t.start()
time.sleep(10)
results = t.stop()
