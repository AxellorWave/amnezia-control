"""Ask a public resolver address the way dig does: only its own replies count."""
import json
import socket
import sys

sys.path.insert(0, "/n")
from helper import dns_addresses  # noqa: E402

result = {}
for name in sys.argv[1:]:
    query = b"\x00\x07\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"".join(
        bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\x00\x00\x01\x00\x01"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(3)
        client.connect(("8.8.8.8", 53))
        client.send(query)
        try:
            result[name] = dns_addresses(client.recv(512))
        except OSError:
            result[name] = None
print(json.dumps(result))
