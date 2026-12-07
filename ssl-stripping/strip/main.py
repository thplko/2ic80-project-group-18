from dataclasses import dataclass
from typing import Optional

from scapy.all import sniff
from scapy.layers.http import HTTP, RESPONSE_HEADERS, HTTPResponse
from scapy.layers.inet import IP, TCP
from scapy.plist import PacketList
from scapy.sendrecv import send


@dataclass
class SocketData:
    ip: str
    port: int


def listen_for_tcp_port_80(count=1) -> PacketList:
    pkt = sniff(
        filter="tcp port 80 or tcp port 8080",
        count=count,
        timeout=60,
    )

    return pkt

def listen_for_https_redirect(victim_socket: SocketData,
                              server_socket: SocketData) -> Optional[PacketList]:

    for i in range(0, 10):
        # See rules for filter: https://biot.com/capstats/bpf.html
        pkt = sniff(
            filter=f"dst host {victim_socket.ip} and dst port {victim_socket.port} "
                   f"and src host {server_socket.ip} and src port {server_socket.port}",
            count=1,
            timeout=60,
        )

        if not pkt[0].haslayer(HTTPResponse):
            continue

        http_req = pkt[0].getlayer(HTTPResponse)
        status_code = http_req.Status_Code

        print(f"Got HTTP response with status code {status_code}")

        if status_code == b'301' or status_code == b'302':
            print(f"Got a redirect to {http_req.Location}")
            return pkt


    return None

def main():
    print("Capturing HTTP traffic...")

    try:
        packets = listen_for_tcp_port_80()

        pkt = packets[0]
        print(pkt.show())
        victim = SocketData(pkt.getlayer(IP).src, pkt.sport)
        server = SocketData(pkt.getlayer(IP).dst, pkt.dport)

        print(f"Got TCP packet from {victim.ip}:{pkt.sport}")

        # This can be any response currently, not just an HTTPS redirect
        print("Listening for redirect, if there is no expected response, keep requesting the server via http, the script will stop after 10 packets")
        redirect = listen_for_https_redirect(victim, server)
        if redirect is not None:
            print(f"Got a response from the server: {redirect[0].getlayer(IP).src}:{redirect[0].sport}")

        # print(redirect.show())


        # TODO: Fix keyboard interrupts not stopping the program
        # TODO: Actual MitM; pass captured traffic to proper receiver
        # TODO: Have attacker (this) actually act as victim to the server by
        #  sending the HTTPS traffic and sending/receiving HTTP to/from victim
    except KeyboardInterrupt:
        print("Stopping packet capture...")


if __name__ == "__main__":
    main()
