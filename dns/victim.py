from dnslib import DNSRecord
import socket

# Create a DNS query
query = DNSRecord.question("google.com", "A")

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(5)

# Send request to your DNS server
sock.sendto(query.pack(), ("127.0.0.1", 53))

# Receive response
response, address = sock.recvfrom(512)

# Parse DNS response
dns_response = DNSRecord.parse(response)

print("Response:")
print(dns_response)

sock.close()