"""Validate legacy restore data before touching installed protocols or the live DB."""
import base64
import configparser
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sqlite3
import stat
import tempfile
import time
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from . import backup


DATA_TABLES = ("users", "devices", "protocols", "sub_devices", "limit_notices", "traffic",
               "route_overrides", "route_prefs", "broadcasts", "bc_items", "bc_queue", "conversations",
               "incidents", "incident_notified", "block_checks", "access_notices", "donations",
               "donation_goal")
MACHINE_FIELDS = {"PreUp", "PostUp", "PreDown", "PostDown", "DNS", "Table", "SaveConfig", "FwMark"}
AWG_FIELDS = {"PrivateKey", "Address", "ListenPort", "MTU", "Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4",
              "H1", "H2", "H3", "H4", "HeaderProtectionKey", "ContentPaddingAddition", "RekeyAfterTime",
              "RekeyTimeout", "RejectAfterTime", "KeepaliveTimeout", "MaxHandshakeAttempts", "RandomTrailers",
              "DisableCookies", "I1", "I2", "I3", "I4", "I5"}
PEER_FIELDS = {"PublicKey", "PresharedKey", "AllowedIPs", "Endpoint", "PersistentKeepalive"}


def _fail():
    # Never include archived values: a malformed field may itself contain a key.
    raise backup.BackupError("Данные копии несовместимы или повреждены; действующая установка не изменена")


def read_file(root, name, *, limit=backup.MAX_TOTAL):
    root = Path(root).absolute()
    path = root / name
    if not backup._safe_name(name) or path.resolve() != path or not path.is_relative_to(root):
        _fail()
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit:
        _fail()
    content = path.read_bytes()
    if len(content) > limit:
        _fail()
    return content


def verified_files(directory):
    try:
        manifest = json.loads(read_file(directory, "manifest.json", limit=backup.MAX_MANIFEST))
        if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), dict):
            _fail()
        files, total = {}, 0
        if len(manifest["files"]) > backup.MAX_MEMBERS:
            _fail()
        for name in manifest["files"]:
            files[name] = read_file(directory, name)
            total += len(files[name])
            if total > backup.MAX_TOTAL:
                _fail()
        backup._check_manifest(manifest, files)
        return manifest, files
    except (OSError, ValueError, TypeError, RecursionError):
        _fail()


def _json(raw):
    try:
        result = json.loads(raw)
        if not isinstance(result, dict):
            _fail()
        return result
    except (ValueError, TypeError, RecursionError):
        _fail()


def _key(value, *, url=False):
    if not isinstance(value, str):
        _fail()
    try:
        raw = base64.b64decode(value + ("=" * (-len(value) % 4) if url else ""),
                               altchars=b"-_" if url else None, validate=True)
        if len(raw) != 32:
            _fail()
        return raw
    except ValueError:
        _fail()


def _public(private):
    return X25519PrivateKey.from_private_bytes(private).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _port(value):
    if type(value) is not int or not 1 <= value <= 65535:
        _fail()
    return value


def _hostname(value):
    if (not isinstance(value, str) or len(value) > 253 or not value
            or any(not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", p) for p in value.split("."))):
        _fail()
    return value


def validated_settings(pid, raw):
    """Keep client identity; rebuild host-local API locations from current config."""
    s = _json(raw)
    from .protocols import xray, hysteria
    repository = xray.IMAGE_REPO if pid == "xray" else "tobyxdd/hysteria"
    default = xray.DEFAULT_IMAGE if pid == "xray" else hysteria.DEFAULT_IMAGE
    image = s.get("image", default)
    if not isinstance(image, str) or not re.fullmatch(re.escape(repository) + r"(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}|@sha256:[0-9a-f]{64})", image):
        _fail()
    s["image"] = image
    _port(s.get("port"))
    for field in ("block_ru", "xhttp") if pid == "xray" else ("block_ru", "self_signed", "obfs"):
        if field in s and type(s[field]) is not bool:
            _fail()
    if pid == "xray":
        if _public(_key(s.get("private_key"), url=True)) != _key(s.get("public_key"), url=True):
            _fail()
        _hostname(s.get("sni"))
        short_ids = s.get("short_ids")
        if (not isinstance(short_ids, list) or not 1 <= len(short_ids) <= 16
                or any(not isinstance(value, str) or not re.fullmatch(r"(?:[0-9a-fA-F]{2}){0,8}", value) for value in short_ids)):
            _fail()
        if s.get("xhttp"):
            _port(s.get("xhttp_port"))
            path = s.get("xhttp_path")
            if not isinstance(path, str) or not path.startswith("/") or len(path) > 1024 or any(ord(c) < 33 for c in path):
                _fail()
        s["api_port"] = xray.API_PORT
    else:
        _hostname(s.get("domain"))
        if s.get("sni"):
            _hostname(s["sni"])
        for field in ("stats_secret", "obfs_password") if s.get("obfs") else ("stats_secret",):
            if not isinstance(s.get(field), str) or not 1 <= len(s[field]) <= 1024:
                _fail()
        if type(s.get("self_signed")) is not bool:
            _fail()
        s["auth_port"] = hysteria.HY2_AUTH_PORT
        s["stats_port"] = hysteria.STATS_PORT
    # No paths supplied by the archive are used by the protocol renderers.
    s["ports"] = [["tcp" if pid == "xray" else "udp", s["port"]]]
    if pid == "xray" and s.get("xhttp"):
        s["ports"].append(["tcp", s["xhttp_port"]])
    return s


def validated_awg(files):
    """Preserve keys/obfuscation, discard explicitly machine-local quick hooks."""
    raw = files.get("awg0.conf", files.get("wg0.conf"))
    if not raw:
        _fail()
    try:
        text = raw.decode("utf-8")
        sections, current, removed = [], None, set()
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line in ("[Interface]", "[Peer]"):
                current = (line, {})
                sections.append(current)
                continue
            if current is None or "=" not in line:
                _fail()
            field, value = (part.strip() for part in line.split("=", 1))
            if field in current[1]:
                _fail()
            if current[0] == "[Interface]" and field in MACHINE_FIELDS:
                removed.add(field)
                continue
            if field not in (AWG_FIELDS if current[0] == "[Interface]" else PEER_FIELDS):
                _fail()
            current[1][field] = value
        if not sections or sections[0][0] != "[Interface]" or any(name != "[Peer]" for name, _ in sections[1:]):
            _fail()
        interface = sections[0][1]
        private = _key(interface.get("PrivateKey"))
        address = ipaddress.IPv4Interface(interface["Address"])
        if not address.ip.is_private or not 16 <= address.network.prefixlen <= 30:
            _fail()
        _port(int(interface["ListenPort"]))
        if "MTU" in interface and not 576 <= int(interface["MTU"]) <= 9000:
            _fail()
        for field, value in interface.items():
            if field in ("PrivateKey", "Address", "ListenPort", "MTU"):
                continue
            if field == "HeaderProtectionKey":
                _key(value)
            elif field.startswith("I") and field[1:] in "12345":
                # Packet signature text is passed to awg, never to a shell hook.
                if not value.isascii() or not value.isprintable() or len(value) > 2048:
                    _fail()
            elif not re.fullmatch(r"[0-9]+(?:-[0-9]+)?|on|off", value):
                _fail()
        peers = {}
        for _, peer in sections[1:]:
            pub = peer.get("PublicKey")
            _key(pub)
            if pub in peers:
                _fail()
            if "PresharedKey" in peer:
                _key(peer["PresharedKey"])
            networks = [ipaddress.ip_network(value.strip(), strict=False) for value in peer["AllowedIPs"].split(",")]
            if not networks or any(net.version != 4 or not net.subnet_of(address.network) for net in networks):
                _fail()
            if "Endpoint" in peer:
                host, port = peer["Endpoint"].rsplit(":", 1)
                ipaddress.IPv4Address(host)
                _port(int(port))
            if "PersistentKeepalive" in peer and not 0 <= int(peer["PersistentKeepalive"]) <= 65535:
                _fail()
            peers[pub] = peer
        for name, expected in (("wireguard_server_private_key.key", private),
                               ("wireguard_server_public_key.key", _public(private))):
            if name in files and _key(files[name].decode().strip()) != expected:
                _fail()
        if "wireguard_psk.key" in files:
            _key(files["wireguard_psk.key"].decode().strip())
        if "clientsTable" in files and not isinstance(json.loads(files["clientsTable"]), list):
            _fail()
        params = _json(files.get("container.json", b"{}"))
        if params.get("port") is not None and _port(params["port"]) != int(interface["ListenPort"]):
            _fail()
        normalized = "\n\n".join(name + "\n" + "\n".join(f"{field} = {value}" for field, value in values.items())
                                   for name, values in sections) + "\n"
        return normalized, peers, sorted(removed)
    except (ValueError, KeyError, UnicodeError, TypeError):
        _fail()


def _certificate_files(files, links, certificate, key):
    def resolve(name):
        seen = set()
        while name in links:
            if name in seen:
                _fail()
            seen.add(name)
            import posixpath
            name = posixpath.normpath(posixpath.join(posixpath.dirname(name), links[name]))
        return files[name]
    try:
        cert = x509.load_pem_x509_certificate(resolve(certificate))
        private = serialization.load_pem_private_key(resolve(key), password=None)
        encoding = serialization.Encoding.DER
        form = serialization.PublicFormat.SubjectPublicKeyInfo
        if cert.public_key().public_bytes(encoding, form) != private.public_key().public_bytes(encoding, form):
            _fail()
        if cert.not_valid_after_utc <= datetime.now(timezone.utc):
            raise backup.BackupError("Сертификат Hysteria из копии истёк; сначала согласуй его обновление")
        return hashlib.sha256(cert.public_bytes(encoding)).hexdigest()
    except (ValueError, KeyError, TypeError):
        _fail()


def validated_certbot(files, domain):
    """Rebuild renewal metadata; archive hooks and absolute paths are not trusted."""
    _hostname(domain)
    try:
        parser = configparser.ConfigParser(interpolation=None, strict=True)
        parser.read_string("[lineage]\n" + files[f"certs/renewal/{domain}.conf"].decode())
        account = parser["renewalparams"]["account"]
        server = parser["renewalparams"]["server"]
        if not re.fullmatch(r"[a-f0-9]{32,64}", account):
            _fail()
        hosts = {"https://acme-v02.api.letsencrypt.org/directory": "acme-v02.api.letsencrypt.org",
                 "https://acme-staging-v02.api.letsencrypt.org/directory": "acme-staging-v02.api.letsencrypt.org"}
        host = hosts[server]
        root = f"certs/accounts/{host}/directory/{account}/"
        result = {}
        for name in ("private_key.json", "regr.json", "meta.json"):
            raw = files[root + name]
            document = _json(raw)
            if name == "regr.json" and not re.fullmatch(re.escape(f"https://{host}/acme/acct/") + r"[0-9]+", document.get("uri", "")):
                _fail()
            result[root + name] = raw
        for name, content in files.items():
            if (re.fullmatch(re.escape(f"certs/archive/{domain}/") + r"(?:cert|chain|fullchain|privkey)[0-9]+\.pem", name)
                    or re.fullmatch(re.escape(f"certs/live/{domain}/") + r"(?:cert|chain|fullchain|privkey)\.pem", name)):
                result[name] = content
        archive = f"/etc/letsencrypt/archive/{domain}"
        live = f"/etc/letsencrypt/live/{domain}"
        lines = ["version = 3.0.1", f"archive_dir = {archive}", f"cert = {live}/cert.pem",
                 f"privkey = {live}/privkey.pem", f"chain = {live}/chain.pem", f"fullchain = {live}/fullchain.pem",
                 "", "[renewalparams]", f"account = {account}", "authenticator = standalone", f"server = {server}",
                 "pref_challs = http-01,"]
        result[f"certs/renewal/{domain}.conf"] = ("\n".join(lines) + "\n").encode()
        return result
    except (KeyError, ValueError, UnicodeError, configparser.Error):
        raise backup.BackupError("Метаданные продления сертификата несовместимы; нужен отдельный план переноса сертификатов") from None


@contextmanager
def trusted_database(snapshot):
    """Copy data into application-owned schema; never execute archived SQL/hooks."""
    from .db import init_db
    with tempfile.TemporaryDirectory() as temporary:
        destination = sqlite3.connect(Path(temporary) / "validated.db")
        destination.row_factory = sqlite3.Row
        source = sqlite3.connect(Path(snapshot).absolute().as_uri() + "?mode=ro&immutable=1", uri=True)
        source.row_factory = sqlite3.Row
        try:
            source.execute("PRAGMA trusted_schema=OFF")
            source.execute("PRAGMA query_only=ON")
            steps = [0]
            def budget():
                steps[0] += 1
                return int(steps[0] > 10000)
            source.set_progress_handler(budget, 1000)
            check = source.execute("PRAGMA integrity_check").fetchall()
            if len(check) != 1 or check[0][0] != "ok":
                _fail()
            init_db(destination)
            known = {row[0] for row in destination.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            tables = {}
            for row in source.execute("SELECT name,type,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"):
                if row[1] == "table":
                    if row[0] not in known or not row[2].lstrip().upper().startswith("CREATE TABLE"):
                        raise backup.BackupError("Копия содержит неподдерживаемые таблицы; нужен отдельный план переноса")
                    tables[row[0]] = row[2]
            if "users" not in tables or "devices" not in tables:
                _fail()
            for name in tables:
                if name.endswith("_migrations"):
                    newest = destination.execute(f'SELECT MAX(version) FROM "{name}"').fetchone()[0]
                    archived = source.execute(f'SELECT MAX(version) FROM "{name}"').fetchone()[0]
                    if archived is not None and (type(archived) is not int or newest is None or archived > newest):
                        raise backup.BackupError("База копии новее приложения; обнови приложение до восстановления")
                elif name == "server_route_settings":
                    settings = source.execute("SELECT singleton,services,manual_foreign,manual_direct,current_version FROM server_route_settings").fetchall()
                    if settings and (len(settings) != 1 or tuple(settings[0]) != (1, "[]", "[]", "[]", None)):
                        raise backup.BackupError("Копия содержит серверную политику; нужен отдельный план переноса")
                elif name not in DATA_TABLES and name not in ("nodes", "node_protocols"):
                    if source.execute(f'SELECT 1 FROM "{name}" LIMIT 1').fetchone():
                        raise backup.BackupError("Копия содержит состояние управления узлами; нужен отдельный план переноса с внешним хранилищем")
            if "nodes" in tables and source.execute("SELECT 1 FROM nodes WHERE id!='local' LIMIT 1").fetchone():
                raise backup.BackupError("Копия содержит дополнительные узлы; нужен отдельный план переноса")
            for name in DATA_TABLES:
                if name not in tables:
                    continue
                columns = {row[1] for row in destination.execute(f'PRAGMA table_info("{name}")')}
                archived = {row[1] for row in source.execute(f'PRAGMA table_info("{name}")')}
                if archived - columns:
                    raise backup.BackupError("В копии есть неизвестные поля; их нельзя потерять при переносе")
                selected = sorted(columns & archived)
                names = ",".join('"' + value + '"' for value in selected)
                placeholders = ",".join("?" for _ in selected)
                destination.executemany(f'INSERT INTO "{name}" ({names}) VALUES ({placeholders})',
                                        source.execute(f'SELECT {names} FROM "{name}"'))
            if source.execute("SELECT 1 FROM sqlite_master WHERE name='sqlite_sequence'").fetchone():
                for name, sequence in source.execute("SELECT name,seq FROM sqlite_sequence"):
                    if name in DATA_TABLES:
                        if type(sequence) is not int or not 0 <= sequence < 2 ** 63:
                            _fail()
                        destination.execute("UPDATE sqlite_sequence SET seq=MAX(seq,?) WHERE name=?", (sequence, name))
            destination.commit()
            if destination.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                _fail()
            yield destination
        except sqlite3.Error:
            _fail()
        finally:
            source.close()
            destination.close()


def inspect_restore(directory, *, kind=None):
    try:
        return _inspect_restore(directory, kind=kind)
    except (ValueError, KeyError, TypeError, UnicodeError, OverflowError):
        _fail()


def installed_identity_matches(protocol, directory, manifest):
    """Recognize a completed Hysteria restore without replacing live services.

    Other protocols remain paused until their own installed-state adoption check
    is available. Being present is never enough to call a restore successful.
    """
    if protocol != 'hy2':
        return False
    try:
        from . import detect, docker_util
        from .protocols import hysteria
        if not detect.running('hy2'):
            return False
        container = docker_util.inspect(hysteria.CONTAINER)
        if (not container or not container.get('State', {}).get('Running')
                or container.get('Config', {}).get('Labels', {}).get('vpnbot.proto') != 'hy2'
                or container.get('HostConfig', {}).get('NetworkMode') != 'host'
                or container.get('Config', {}).get('Cmd') != ['server', '-c', hysteria.MOUNT + '/config.json']):
            return False
        mounts = container.get('Mounts', [])
        if not any(item.get('Source') == hysteria.host_path('hy2') and item.get('Destination') == hysteria.MOUNT
                   and item.get('RW') is False for item in mounts):
            return False
        archived = validated_settings('hy2', read_file(directory, 'hy2/settings.json'))
        live, metadata = backup.COLLECTORS['hy2']()
        current = validated_settings('hy2', live['settings.json'])
        if any(archived.get(key) != current.get(key) for key in ('port', 'domain', 'self_signed', 'sni', 'obfs', 'obfs_password')):
            return False
        expected = hysteria.build_config(current)
        actual = _json(live['files/config.json'])
        if any(actual.get(key) != expected.get(key) for key in ('listen', 'auth', 'tls', 'obfs')):
            return False
        cert, key = (('files/cert.pem', 'files/key.pem') if current['self_signed'] else
                     (f"certs/live/{current['domain']}/fullchain.pem", f"certs/live/{current['domain']}/privkey.pem"))
        pin = _certificate_files(live, metadata.get('links', {}), cert, key)
        if current['self_signed'] and (pin != archived.get('pin_sha256') or pin != current.get('pin_sha256')):
            return False
        if not current['self_signed'] and not any(item.get('Source') == hysteria.host_path('certs')
                and item.get('Destination') == hysteria.CERTS_MOUNT and item.get('RW') is False for item in mounts):
            return False
        return True
    except Exception:
        return False  # Do not log parsing errors which may include secret input.


def apply_legacy_data(prepared, destination):
    """Atomically replace legacy business data, retaining this controller's nodes.

    The deployed CA, SSH references, role history and in-flight management jobs
    belong to the receiving controller and must not be replaced by an old VPS DB.
    Production callers use a separate writer connection to isolate the transaction
    from Telegram's shared connection.
    """
    from .inventory import _transaction
    with _transaction(destination):
        for name in reversed(DATA_TABLES):
            destination.execute(f'DELETE FROM "{name}"')
        for name in DATA_TABLES:
            columns = [row[1] for row in prepared.execute(f'PRAGMA table_info("{name}")')]
            names = ",".join('"' + value + '"' for value in columns)
            placeholders = ",".join("?" for _ in columns)
            destination.executemany(f'INSERT INTO "{name}" ({names}) VALUES ({placeholders})',
                                    prepared.execute(f'SELECT {names} FROM "{name}"'))
        for name, sequence in prepared.execute("SELECT name,seq FROM sqlite_sequence"):
            if name in DATA_TABLES:
                destination.execute("UPDATE sqlite_sequence SET seq=MAX(seq,?) WHERE name=?", (sequence, name))
        # Restoring data is not authorization to send an archived broadcast or to
        # reopen a previous server's incident on a different node.
        destination.execute("""UPDATE broadcasts SET status='draft',scheduled_at=NULL,
            progress_chat=NULL,progress_msg=NULL WHERE status IN ('sending','scheduled')""")
        destination.execute("UPDATE incidents SET closed_at=? WHERE closed_at IS NULL", (time.time(),))


def _inspect_restore(directory, *, kind=None):
    manifest, files = verified_files(directory)
    if kind is not None and manifest["type"] != kind:
        _fail()
    if manifest["type"] == "full":
        metadata = manifest.get("protocols")
        if (not isinstance(metadata, dict) or set(metadata) - set(backup.PROTOCOLS)
                or not all(isinstance(value, dict) for value in metadata.values()) or "bot.db" not in files):
            _fail()
    protocols = backup.protocols_in(manifest)
    warnings, identities, ports = [], {}, set()
    for pid in protocols:
        prefix = pid + "/" if manifest["type"] == "full" else ""
        selected = {name[len(prefix):]: data for name, data in files.items() if name.startswith(prefix)}
        if pid == "awg":
            text, peers, removed = validated_awg(selected)
            if removed:
                warnings.append("AWG: не переносятся привязки старой машины: " + ", ".join(removed))
            # Port is read from the validated first Interface only.
            port = int(text.split("ListenPort = ", 1)[1].splitlines()[0])
            identities[pid] = {"peers": len(peers), "client_identity": "preserved"}
            pairs = [["udp", port]]
        else:
            s = validated_settings(pid, selected["settings.json"])
            pairs = s["ports"]
            identities[pid] = {"client_identity": "preserved", "transports": ["tcp", "xhttp"] if s.get("xhttp") else ["tcp"]} if pid == "xray" else {"client_identity": "preserved"}
            if pid == "hy2":
                cert, key = (("files/cert.pem", "files/key.pem") if s["self_signed"] else
                             (f"certs/live/{s['domain']}/fullchain.pem", f"certs/live/{s['domain']}/privkey.pem"))
                pin = _certificate_files(files, manifest.get("links") or {}, prefix + cert, prefix + key)
                if s["self_signed"] and (not isinstance(s.get("pin_sha256"), str) or s["pin_sha256"].lower() != pin):
                    _fail()
                if not s["self_signed"]:
                    validated_certbot(selected, s["domain"])
                    warnings.append("Hysteria: renewal metadata пересобираются; старые hooks и host paths не переносятся")
        for protocol, port in pairs:
            if (protocol, port) in ports:
                raise backup.BackupError("Порты протоколов в копии конфликтуют; требуется исправить план переноса")
            ports.add((protocol, port))
    if manifest["type"] == "full":
        with trusted_database(Path(directory) / "bot.db") as conn:
            identities["users"] = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            identities["devices"] = conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
            if "awg" in protocols:
                _, peers, _ = validated_awg({name[4:]: data for name, data in files.items() if name.startswith("awg/")})
                for device in conn.execute("SELECT priv,pub,psk,ip FROM devices"):
                    peer = peers.get(device["pub"])
                    if (_public(_key(device["priv"])) != _key(device["pub"]) or not peer
                            or peer.get("PresharedKey") != device["psk"]
                            or not any(ipaddress.ip_address(device["ip"]) in ipaddress.ip_network(n.strip(), strict=False)
                                       for n in peer["AllowedIPs"].split(","))):
                        raise backup.BackupError("AWG-устройства базы не совпадают с конфигом; нужен согласованный новый снимок")
            for user in conn.execute("SELECT uuid,hy2_pass,sub_token FROM users"):
                if user["uuid"]:
                    uuid.UUID(user["uuid"])
        warnings.append(".env не применяется автоматически; текущие BOT_TOKEN, ADMIN_IDS и пути сервера сохраняются")
        warnings.append("Незавершённые рассылки станут черновиками; открытые инциденты старого узла будут закрыты с сохранением истории")
    digest = hashlib.sha256(json.dumps(manifest, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
    return {"version": 1, "confirmation": digest, "protocols": identities, "ports": sorted(ports), "warnings": warnings}
