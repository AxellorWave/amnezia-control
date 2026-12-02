"""Bounded HTTPS IP sources, pinned to public DNS answers without redirects."""
import http.client
import ipaddress
import socket
import ssl
from urllib.parse import urlsplit

from .server_routes import MAX_FILE_BYTES


def fetch_ips(url):
    endpoint = urlsplit(url)
    if endpoint.scheme != "https" or not endpoint.hostname or endpoint.username or endpoint.password or endpoint.fragment or endpoint.port not in (None, 443):
        raise ValueError("unsupported source URL")
    addresses = sorted({item[4][0] for item in socket.getaddrinfo(endpoint.hostname, 443, socket.AF_INET, socket.SOCK_STREAM)})
    if not addresses or any(not ipaddress.IPv4Address(address).is_global for address in addresses):
        raise ValueError("source requires public addresses")
    def pinned(address, timeout, source_address=None):
        return socket.create_connection((addresses[0], 443), timeout=timeout)
    connection = http.client.HTTPSConnection(endpoint.hostname, timeout=8, context=ssl.create_default_context())
    connection._create_connection = pinned
    try:
        path = endpoint.path or "/"
        if endpoint.query:
            path += "?" + endpoint.query
        connection.request("GET", path, headers={"Accept": "text/plain", "Accept-Encoding": "identity", "User-Agent": "amnezia-control/1.0"})
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError("source response failed")
        return response.read(MAX_FILE_BYTES + 1)
    finally:
        connection.close()
