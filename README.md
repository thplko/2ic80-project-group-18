# 2ic80-project-group-18
2IC80 Lab on Offensive Computer Security Project (Group 18)

## Introduction

This repository contains the implementation by Group 18 according to the outlined default project of the course 2IC80 Lab on Offensive Computer Security, where we first position the attacker machine between a victim and the gateway via ARP poisoning, so that afterwards, DNS sppofing and SSL stripping can operate on the intercepted traffic. The project is built on Scapy and targets an isolated virtual lab environment.

## Requirements
In order to correctly run the project, the following tools are required to be installed:
- Python 3.10+
- Scapy
- A virtual Linux environment (Kali Linux) with root privileges
- IP forwarding is enabled on the attacker machine

## Implementation
### Draft ARP-Poisoning
We have implemented ARP-poisoning for the default project as follows. 
Firstly, we send a broadcast ARP request and return the MAC address of the `target_ip` via the `get_mac()` function. We then create an ARP request packet via the `create_arp_request()` function. Via the `spoof()` function, we send a forged ARP reply to `target_ip` while claiming that the spoofed IP address `spoofed_ip` is at the attacker's MAC address. 

For debugging purposes, we have constructed helper functions which perform specific operations with ARP packets. For instance, we can inspect ARP packets via the `inspect_arp_packet()` function, send ARP packets via the `transmit_arp_packet()` function, and sniff ARP packets via the `listen_arp_request()` function.

To run the project, we take the following steps:
1. Ensure that IP forwarding is enabled on your machine by running `sudo sysctl -w net.ipv4.ip_forward = 1`.
2. Check the ARP table mappings by running `arp -a` on both the victim machine and the gateway machine, so that we can compare the mappings after restoration.
3. Run `sudo python3 main.py <VICTIM-IP> <GATEWAY-IP> -i <ATTACKER-IFACE> --interval TIME`, where VICTIM-IP and GATEWAY-IP can be checked via `ip addr show` on their respective machines, `ATTACKER-IFACE` can be checked by `ip -br link` on the attacker machine, and `TIME` is the frequency in which ARP-poisoned replies are sent. 
4. Check the interface `eth0` via Wireshark (can be started by running `sudo -E wireshark`), where it should show that the gateway's IP is mapped to the attacker's MAC reather than the real gateway MAC. Similarly, on the gateway machine, the victim's IP should be mapped to the attacker's MAC. Equivalently, run `arp -a` on both the victim machine and the gateway machine again.
5. On the victim machine, ping the gateway's IP.
---
### Draft DNS Poisoning
We have currently implemented a simplified DNS poisoning method which is far from perfect yet but it works as follows. It is split into 3 machine the victim and DNS server and the attacker
* The victim runs very simple code and just queries the DNS server for a domain name
* The DNS server is also relatively simplistic and handles any incoming requests by see if it already has an answer or if it must query further, in the case it has to query further it will ask an actual DNS server for the domain name (this is when the DNS poisoning happens).
* The Attaker so far is also relatively simple code which doesn't always work but it first sniffs the network for a DNS query made by someone it then formulates a response for this query with the wrong IP and sends that back to who ever made that DNS query (In this case the DNS server).

To run cd into the `dns_server` and run `python main.py`, and then in another terminal cd into `dns` and run `python dns_poison.py` and in the third and final terminal cd into `dns` again and run `python victim.py`.


---
### Draft SSL-Stripping
Our implementation for SSL-stripping for the default project is currently as follows:
* A simple webserver, running on port 8080 for HTTP and on port 8443 for HTTPS. The HTTP server redirects to the HTTPS server.
* A packet sniffer, listening for HTTP redirects (status codes 301 and 302).

To run the webserver, cd into `ssl-stripping/server` and run `python main.py`.
The script requires a self-signed certificate. Instructions will be printed on how to sign one in case it does not exist in the `ssl-stripping/server`. After creating the certificate, run the above command again.

The packet sniffer can be started by running `python main.py` from the `ssl-stripping/strip` directory. It requires the `scapy` package to be installed in environment. Both the servers and packet listener were tested with Python 3.10 on a Linux docker container.

In some cases on Linux, GRO might cause issues by combining multiple packets into one. This can cause a packet's size to become too large to be sent. GRO can be disabled with `ethtool -K eth0 gro off`.

For testing purposes, it is recommended to manually set the MAC addresses for the victim and server to the attacker on the victim and server devices. 
On the server, set the ARP table entry of the victim to the attacker's MAC address, e.g. with
```shell
ip neigh replace VICTIM_IP lladdr ATTACKER_MAC nud permanent dev eth0
```
and similarly set the ARP table entry of the server on the victim:
```shell
ip neigh replace SERVER_IP lladdr ATTACKER_MAC nud permanent dev eth0
```