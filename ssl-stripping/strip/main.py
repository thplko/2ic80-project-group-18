from dataclasses import dataclass
from typing import Optional

from scapy.all import sniff
from scapy.layers.http import HTTP, RESPONSE_HEADERS, HTTPResponse
from scapy.layers.inet import IP, TCP
from scapy.packet import Packet
from scapy.plist import PacketList
from scapy.sendrecv import send, AsyncSniffer

import socket

HTTP_PORTS = [80, 8080]
HTTPS_PORTS = [443, 8443]

handling = set()

@dataclass(frozen=True)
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

def is_https_redirect(pkt: Packet) -> bool:
    if not pkt.haslayer(HTTPResponse):
        return False

    http_resp = pkt[HTTPResponse]
    status_code = http_resp.Status_Code

    print(f"Got HTTP response with status code {status_code}")

    if status_code == b'301' or status_code == b'302':
        location = http_resp.Location.decode() # Convert to str as the location is in bytes
        print(f"Got a redirect to {location}")

        if location.startswith("https://") or any(location.endswith(f":{port}") for port in HTTPS_PORTS):
            return True

    return False

def start_ssl_stripping(victim: SocketData, server: SocketData, pkt: Packet) -> None:
    handling.add((victim, server))
    raise NotImplementedError("TODO")

def handle_ssl_stripping(victim: SocketData, server: SocketData, pkt: Packet) -> None:
    raise NotImplementedError("TODO")

def handle_sniffed_packet(pkt: Packet) -> None:
    if not pkt.haslayer(TCP) or not pkt.haslayer(IP):
        send(pkt, verbose=False)

    # Assume destination is server and sender is (potential) victim
    server: SocketData = SocketData(pkt[IP].dst, pkt.dport)
    victim: SocketData = SocketData(pkt[IP].src, pkt.sport)

    # Only care for HTTP(S) traffic
    if not (victim.port in HTTPS_PORTS + HTTP_PORTS or server.port in HTTP_PORTS + HTTPS_PORTS):
        send(pkt, verbose=False)
        return

    if pkt[TCP].sport in [80, 8080]:
        # Swap victim and server if source was an HTTP(S) port
        server, victim = victim, server

    if is_https_redirect(pkt):
        if (victim, server) not in handling:
            start_ssl_stripping(victim, server, pkt)

        # Ignore if it is an HTTPS redirect which we are already stripping, we do not want the victim
        # to learn of the https server's existence
        return

    if (victim, server) in handling:
        handle_ssl_stripping(victim, server, pkt)
        return

    # All other cases are not interesting for our purposes, so send them on their way
    send(pkt)




def main():
    own_ip = socket.gethostbyname(socket.gethostname())
    print(f"{own_ip=}")

    # Only listen for tcp and ignore packets to/from local machine
    sniffer = AsyncSniffer(prn=handle_sniffed_packet, filter=f"tcp and not host {own_ip}")

    try:
        sniffer.start()
        sniffer.join()
    except KeyboardInterrupt:
        print("Stopping...")
        sniffer.stop()

    # try:
    #     packets = listen_for_tcp_port_80()
    #
    #     pkt = packets[0]
    #     print(pkt.show())
    #     victim = SocketData(pkt.getlayer(IP).src, pkt.sport)
    #     server = SocketData(pkt.getlayer(IP).dst, pkt.dport)
    #
    #     print(f"Got TCP packet from {victim.ip}:{pkt.sport}")
    #
    #     # This can be any response currently, not just an HTTPS redirect
    #     print("Listening for redirect, if there is no expected response, keep requesting the server via http, the script will stop after 10 packets")
    #     redirect = listen_for_https_redirect(victim, server)
    #     if redirect is not None:
    #         print(f"Got a response from the server: {redirect[0].getlayer(IP).src}:{redirect[0].sport}")
    #
    #     # print(redirect.show())
    #
    #
    #     # TODO: Fix keyboard interrupts not stopping the program
    #     # TODO: Actual MitM; pass captured traffic to proper receiver
    #     # TODO: Have attacker (this) actually act as victim to the server by
    #     #  sending the HTTPS traffic and sending/receiving HTTP to/from victim
    # except KeyboardInterrupt:
    #     print("Stopping packet capture...")


if __name__ == "__main__":
    main()
