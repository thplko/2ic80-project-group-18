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

---
### Draft SSL-Stripping
Our implementation for SSL-stripping for the default project is currently as follows:
* A simple webserver, running on port 8080 for HTTP and on port 8443 for HTTPS. The HTTP server redirects to the HTTPS server.
* A packet sniffer, listening for HTTP redirects (status codes 301 and 302).

To run the webserver, cd into `ssl-stripping/server` and run `python main.py IP_ADDR`, where IP_ADDR is your local IP-address, e.g. `192.165.178.55`.
The script requires a self-signed certificate. Instructions will be printed on how to sign one in case it does not exist in the `ssl-stripping/server`. After creating the certificate, run the above command again.

The packet sniffer can be started by running `python main.py` from the `ssl-stripping/strip` directory. It requires the `scapy` package to be installed in environment. Both the servers and packet listener were tested with Python 3.14.4 on Windows 11.