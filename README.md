# 2ic80-project-group-18
2IC80 Lab on Offensive Computer Security Project (Group 18)

---
### Draft SSL-Stripping
Our implementation for SSL-stripping for the default project is currently as follows:
* A simple webserver, running on port 8080 for HTTP and on port 8443 for HTTPS. The HTTP server redirects to the HTTPS server.
* A packet sniffer, listening for HTTP redirects (status codes 301 and 302).

To run the webserver, cd into `ssl-stripping/server` and run `python main.py IP_ADDR`, where IP_ADDR is your local IP-address, e.g. `192.165.178.55`.
The script requires a self-signed certificate. Instructions will be printed on how to sign one in case it does not exist in the `ssl-stripping/server`. After creating the certificate, run the above command again.

The packet sniffer can be started by running `python main.py` from the `ssl-stripping/strip` directory. It requires the `scapy` package to be installed in environment. Both the servers and packet listener were tested with Python 3.14.4 on Windows 11.