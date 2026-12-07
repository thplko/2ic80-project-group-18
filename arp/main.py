from scapy.all import *
from scapy.layers.l2 import ARP

def listen_arp_request() -> PacketList:
    pkt = sniff(filter="arp", count = 1)
    return pkt

def inspect_arp_packet(pkt: Packet):
    pkt[ARP].show()

def create_arp_request(target_ip: str):
    pkt = ARP(op=1, pdst=target_ip)
    return pkt

def transmit_arp_packet(pkt: Packet):
    sendp(pkt)

def main():
    
    print()


    getting_traffic = True
    mac_address = "00:11:22:33:44:55"

    while getting_traffic:

        pkts = listen_arp_request()

        if not pkts:
            continue

        pkt = pkts[0]

        inspect_arp_packet(pkt)

        getting_traffic = False

if __name__ == "__main__":
    main()