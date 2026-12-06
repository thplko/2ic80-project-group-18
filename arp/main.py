from scapy import *

def liston_arp_request() -> PacketList:
    pkt = sniff(filter="arp", count = 1)
    return pkt

def main():
    print()
    getting_traffic = true
    mac_address = "00:11:22:33:44:55"
    while(getting_traffic):
        pkts = liston_arp_request()
        pkt = pkts[0][ARP]
        pkt.src_mac = mac_address
        newpkt = eval(pkt.command())
        sendp(newpkt)
        getting_traffic = false