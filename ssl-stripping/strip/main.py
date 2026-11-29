from dataclasses import dataclass

from scapy.all import sniff
from scapy.layers.inet import IP
from scapy.plist import PacketList


@dataclass
class SocketData:
    ip: str
    port: int


def listen_for_http(count=1) -> PacketList:
    pkt = sniff(
        filter="tcp port 80 or tcp port 8080",
        count=count,
        timeout=60,
    )

    return pkt

def listen_for_https_redirect(victim_socket: SocketData,
                              server_socket: SocketData) -> PacketList:

    # See rules for filter: https://biot.com/capstats/bpf.html
    pkt = sniff(
        filter=f"dst host {victim_socket.ip} and dst port {victim_socket.port} "
               f"and src host {server_socket.ip} and src port {server_socket.port}",
        count=1,
        timeout=60,
    )

    return pkt


def main():
    print("Capturing HTTP traffic...")

    try:
        packets = listen_for_http()

        pkt = packets[0]
        victim = SocketData(pkt.getlayer(IP).src, pkt.sport)
        server = SocketData(pkt.getlayer(IP).dst, pkt.dport)

        print(f"Got HTTP packet from {victim.ip}:{pkt.sport}")

        # This can be any response currently, not just an HTTPS redirect
        redirect = listen_for_https_redirect(victim, server)[0]
        print(f"Got a response from the server: {redirect.getlayer(IP).src}:{redirect.sport}")
    except KeyboardInterrupt:
        print("Stopping packet capture...")


if __name__ == "__main__":
    main()
