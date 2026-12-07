from dnslib import DNSRecord, QTYPE, RR, A, DNSHeader
import socket
import time
import socketserver

# Get the local IP address
hostname = socket.gethostname()
local_ip = socket.gethostbyname(hostname)

list = {
    "a.nl": local_ip,
}

#very simple dns server which keeps a list of ips and otherwise queries a DNS server
class DNSHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data = self.request[0].strip()
        s = self.request[1]

        dnsQuery = DNSRecord.parse(data)
        domain = str(dnsQuery.q.qname)
        domain = domain[:-1] #remove last one because for some reason there is a dor
        reply = DNSRecord(DNSHeader(id=dnsQuery.header.id, qr=1, aa=1, ra=1), q=dnsQuery.q)

        time.sleep(2) #Wait so packet can be sniffed and reply made
        print("Recieved request for " + domain)
        if (domain in list):
            reply.add_answer(RR(domain, QTYPE.A, rdata=A(list[domain])))
        else:
            ip = socket.gethostbyname(domain)
            reply.add_answer(RR(domain, QTYPE.A, rdata=A(ip)))
            list[domain] = ip
            print(list)

        s.sendto(reply.pack(), self.client_address)

if __name__ == "__main__":
    server = socketserver.UDPServer(("0.0.0.0", 53), DNSHandler)
    print("DNS Server is running...")
    server.serve_forever()