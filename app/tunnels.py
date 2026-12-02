"""Independent AmneziaWG service identities; no dependency on Telegram or bot DB."""
import base64
import ipaddress
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey


def _keypair():
    key = X25519PrivateKey.generate()
    private = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                serialization.NoEncryption())
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(private).decode(), base64.b64encode(public).decode()


def create_pair(endpoint, *, subnet="10.252.0.0/30", port=51821, mark=44001):
    endpoint = ipaddress.IPv4Address(endpoint)
    network = ipaddress.IPv4Network(subnet)
    if not endpoint.is_global or endpoint.is_multicast or not network.is_private or network.prefixlen != 30:
        raise ValueError("a public LINK and private /30 service subnet are required")
    if type(port) is not int or not 1 <= port <= 65535 or type(mark) is not int or not 1 <= mark <= 65535:
        raise ValueError("invalid service port or mark")
    ru_private, ru_public = _keypair()
    foreign_private, foreign_public = _keypair()
    psk = base64.b64encode(os.urandom(32)).decode()
    header = base64.b64encode(os.urandom(32)).decode()
    common = (f"ListenPort = {port}\nMTU = 1280\nTable = off\nFwMark = {mark}\n"
              "Jc = 4\nJmin = 10\nJmax = 50\nS1 = 12\nS2 = 12\nS3 = 12\nS4 = 12\n"
              f"H1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\nHeaderProtectionKey = {header}\n"
              "RandomTrailers = on\nDisableCookies = on\n")
    ru_ip, foreign_ip = list(network.hosts())
    ru = (f"[Interface]\nPrivateKey = {ru_private}\nAddress = {ru_ip}/30\n{common}\n"
          f"[Peer]\nPublicKey = {foreign_public}\nPresharedKey = {psk}\nAllowedIPs = 0.0.0.0/0\n"
          f"Endpoint = {endpoint}:{port}\nPersistentKeepalive = 25\n")
    foreign = (f"[Interface]\nPrivateKey = {foreign_private}\nAddress = {foreign_ip}/30\n{common}\n"
               f"[Peer]\nPublicKey = {ru_public}\nPresharedKey = {psk}\nAllowedIPs = {ru_ip}/32\n")
    return {"ru": ru, "foreign": foreign}
