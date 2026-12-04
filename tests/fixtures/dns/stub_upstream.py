"""Stub resolver on 127.0.0.2:53: every A question gets 142.250.9.9 (TTL 60)."""
import socket
import struct

server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
server.bind(("127.0.0.2", 53))
while True:
    query, client = server.recvfrom(512)
    end = query.index(b"\x00", 12) + 5
    server.sendto(query[:2] + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + query[12:end]
                  + b"\xc0\x0c\x00\x01\x00\x01" + struct.pack(">IH", 60, 4) + socket.inet_aton("142.250.9.9"), client)
