"""Independent encrypted VLESS service identities and durable migration plans."""
import asyncio
import ipaddress
import json
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .inventory import _transaction
from .inventory import address_mode, link_roles
from .link_setup import _desired, desired_links
from .node_pki import _certificate, _name, _pem
from .remote_node import (ADDRESS_MODE_CAPABILITY, HY2_CAPABILITY, VLESS_PORT, VLESS_LINK_CAPABILITY, VERSION, SERVICE_USER,
                          canonical, vless_address)
from .node_setup import remote_call, SetupError
from .server_inventory import configured_vault
from .ssh import HostTrust, Target, connect, HostKeyChanged, SSHUnavailable
from .vault import SecretUnavailable


def migrate(conn):
    from .link_setup import migrate as migrate_links
    from .link_checks import migrate as migrate_checks
    migrate_links(conn)
    migrate_checks(conn)
    with _transaction(conn):
        conn.execute('''CREATE TABLE IF NOT EXISTS vless_gateways (
            node_id TEXT PRIMARY KEY REFERENCES nodes(id), identity_ref TEXT NOT NULL,
            desired TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('prepared','active','rolled_back')),
            created_at REAL NOT NULL, activated_at REAL)''')
        conn.execute('''CREATE TABLE IF NOT EXISTS vless_link_plans (
            id TEXT PRIMARY KEY, node_id TEXT NOT NULL REFERENCES nodes(id), desired TEXT NOT NULL,
            action TEXT NOT NULL CHECK(action IN ('prepare','connect','activate','rollback')), active TEXT NOT NULL,
            proof TEXT, created_at REAL NOT NULL)''')


def hy2_certificate(identity, days=1825):
    """ECDSA server certificate for Hysteria2 under the link CA: QUIC refuses Ed25519 keys."""
    from cryptography.hazmat.primitives.asymmetric import ec
    ca = x509.load_pem_x509_certificate(identity['ca_certificate'].encode())
    ca_key = serialization.load_pem_private_key(identity['ca_key'].encode(), password=None)
    key = ec.generate_private_key(ec.SECP256R1())
    certificate = _certificate(key, _name(identity['server_name']), ca, ca_key, server=True,
                               names=[x509.DNSName(identity['server_name'])], days=days)
    return dict(identity, hy2_certificate=certificate.public_bytes(serialization.Encoding.PEM).decode(),
                hy2_key=key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()).decode())


def _days_left(pem):
    from datetime import datetime, timezone
    expires = x509.load_pem_x509_certificate(pem.encode()).not_valid_after_utc
    return max(1, (expires - datetime.now(timezone.utc)).days)


def create_identity(node_id):
    node_id = str(uuid.UUID(node_id))
    server_name = 'node-' + node_id + '.amnezia.internal'
    ca_key, server_key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    ca = _certificate(ca_key, _name('service link authority ' + node_id), ca=True, days=3650)
    certificate = _certificate(server_key, _name(server_name), ca, ca_key, server=True,
                               names=[x509.DNSName(server_name)], days=1825)
    return hy2_certificate({'server_name': server_name, 'ca_certificate': ca.public_bytes(serialization.Encoding.PEM).decode(),
                            'certificate': certificate.public_bytes(serialization.Encoding.PEM).decode(), 'key': _pem(server_key),
                            'ca_key': _pem(ca_key), 'link_a': str(uuid.uuid4()), 'link_b': str(uuid.uuid4())})


def role_payload(desired, identity, role, *, local, hy2=False):
    result = {'role': role, 'endpoints': {key: value['address'] for key, value in desired['endpoints'].items()},
              'port': desired['parameters'][role]['port'], 'uuid': identity[role],
              'server_name': identity['server_name'], 'ca_certificate': identity['ca_certificate']}
    if not local:
        result.update(certificate=identity['certificate'], key=identity['key'])
        if hy2 and identity.get('hy2_certificate'):  # only an executor that knows Hysteria2 accepts these
            result.update(hy2_certificate=identity['hy2_certificate'], hy2_key=identity['hy2_key'])
    if desired.get('address_mode', 'three') != 'three':
        # Declared explicitly: the executor accepts one link or a shared EXIT only then.
        result['address_mode'] = desired['address_mode']
    return result


def enqueue_vless(store, vault, node_id, *, action, active='link_a', request_id, port=VLESS_PORT):
    migrate(store.conn)
    node_id, request_id = str(uuid.UUID(node_id)), str(uuid.UUID(request_id))
    roles = link_roles(address_mode(store.conn, node_id))
    if action not in ('prepare', 'connect', 'activate', 'rollback') or active not in roles or type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('invalid service migration')
    if action == 'rollback' and roles != ('link_a', 'link_b'):
        raise ValueError('legacy AWG links exist only with three addresses')
    parameters = {role: {'port': port} for role in roles}
    desired = _desired(store.conn, node_id, parameters)
    identifier = str(uuid.uuid5(uuid.UUID(request_id), 'vless-' + action))
    with store._write():
        previous = store.conn.execute('SELECT desired,action,active FROM vless_link_plans WHERE id=?', (identifier,)).fetchone()
        if previous and tuple(previous) != (json.dumps(desired, sort_keys=True), action, active):
            raise ValueError('service migration request changed')
        gateway = store.conn.execute('SELECT * FROM vless_gateways WHERE node_id=?', (node_id,)).fetchone()
        if not gateway:
            if action not in ('prepare', 'connect'):
                raise ValueError('prepare VLESS before activating')
            reference = vault.put(node_id, 'vless_links', create_identity(node_id), ttl=None)
            store.conn.execute("INSERT INTO vless_gateways VALUES (?,?,?,'prepared',?,NULL)",
                               (node_id, reference, json.dumps(desired, sort_keys=True), store.clock()))
        elif action not in ('prepare', 'connect') and json.loads(gateway['desired']) != desired:
            raise ValueError('service endpoints changed; prepare before activating')
        store.conn.execute('INSERT OR IGNORE INTO vless_link_plans VALUES (?,?,?,?,?,NULL,?)',
                           (identifier, node_id, json.dumps(desired, sort_keys=True), action, active, store.clock()))
        return store.enqueue(node_id, 'configure_links', request_id=request_id, parameters={'plan_ref': identifier})


def active_transport(conn, node_id):
    exists = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='vless_gateways'").fetchone()
    row = conn.execute('SELECT state FROM vless_gateways WHERE node_id=?', (node_id,)).fetchone() if exists else None
    return 'vless' if row and row[0] == 'active' else 'awg'


async def perform(store, job, vault_factory):
    identifier = json.loads(job['parameters'])['plan_ref']
    plan = store.conn.execute('SELECT * FROM vless_link_plans WHERE id=? AND node_id=?', (identifier, job['node_id'])).fetchone()
    if not plan:
        raise ValueError('unknown VLESS plan')
    desired = json.loads(plan['desired'])
    if desired != _desired(store.conn, job['node_id'], desired['parameters']):
        raise ValueError('service targets changed')
    gateway = store.conn.execute('SELECT * FROM vless_gateways WHERE node_id=?', (job['node_id'],)).fetchone()
    vault = vault_factory()
    identity = vault.get(gateway['identity_ref'], node_id=job['node_id'], purpose='vless_links')
    if not identity.get('hy2_certificate'):
        # Links set up before Hysteria2: add its certificate under the same CA, keep everything else.
        identity = hy2_certificate(identity, days=min(1825, _days_left(identity['certificate'])))
        reference = vault.put(job['node_id'], 'vless_links', identity, ttl=None)
        with store._write():
            store._owned(job['id'], job['lease_token'], store.clock())
            store.conn.execute('UPDATE vless_gateways SET identity_ref=? WHERE node_id=?', (reference, job['node_id']))
        vault.delete(gateway['identity_ref'])
    stage = ['inspect_vless_links', 10]
    def tick():
        store.checkpoint(job['id'], job['lease_token'], step=stage[0], progress=stage[1])
    async def call(logical, operation, payload, *, mutation=False, key=''):
        tick()
        host = HostTrust(store.conn).get(logical)
        service = store.conn.execute("SELECT credential_ref FROM node_services WHERE node_id=? AND state='ready'", (logical,)).fetchone()
        if not host or host['revision'] != desired['hosts'][logical] or not service:
            raise ValueError('service executor changed')
        secret = vault.get(service[0], node_id=logical, purpose='ssh_service')
        request = {'version': VERSION, 'node_id': logical,
                   'operation_id': str(uuid.uuid5(uuid.UUID(job['id']), logical + operation + key + str(job['attempts']))),
                   'fence': max(1, job['fence']), 'operation': 'status', 'payload': {}}
        async with connect(Target(host['address'], host['port'], SERVICE_USER), host['trusted_key'], secret) as connection:
            status = await remote_call(connection, request, tick=tick)
            if status.get('node_id') != logical or status.get('version') != VERSION or VLESS_LINK_CAPABILITY not in status.get('capabilities', []):
                raise SetupError('node_update_required')
            if 'address_mode' in desired and ADDRESS_MODE_CAPABILITY not in status.get('capabilities', []):
                raise SetupError('node_update_required')  # An older executor would refuse one link.
            if operation == 'status':
                return status
            if mutation:
                with store._write():
                    store._owned(job['id'], job['lease_token'], store.clock())
                    previous = store.conn.execute('SELECT value FROM node_fences WHERE node_id=?', (logical,)).fetchone()
                    fence = max(status['fence'], previous[0] if previous else 0) + 1
                    store.conn.execute('INSERT INTO node_fences VALUES (?,?) ON CONFLICT(node_id) DO UPDATE SET value=excluded.value', (logical, fence))
                    request['fence'] = fence
            return await remote_call(connection, dict(request, operation=operation, payload=payload), tick=tick)
    proof = {}
    if plan['action'] in ('prepare', 'connect'):
        statuses = {logical: await call(logical, 'status', {}) for logical in (job['node_id'], 'local')}
        hy2 = HY2_CAPABILITY in statuses[job['node_id']].get('capabilities', [])
        roles = desired_links(desired)
        for side, logical in enumerate((job['node_id'], 'local')):
            for index, role in enumerate(roles):
                stage[:] = ['configure_vless_links', 20 + side * 25 + index * 10]
                await call(logical, 'configure_vless_link', role_payload(desired, identity, role, local=logical == 'local', hy2=hy2), mutation=True, key=role)
        stage[:] = ['verify_vless_links', 80]
        for role in roles:
            for attempt in range(5):
                result = await call('local', 'probe_vless_link', {'role': role}, key=role)
                if result.get('healthy') is True:
                    proof[role] = result
                    break
                await asyncio.sleep(1)
            else:
                raise SetupError('vless_path_unavailable')
        with store._write():
            store._owned(job['id'], job['lease_token'], store.clock())
            store.conn.execute('UPDATE vless_gateways SET desired=? WHERE node_id=?', (json.dumps(desired, sort_keys=True), job['node_id']))
            for role in roles:
                # A replaced (retired) node may still own the role row; the new node takes it over.
                store.conn.execute("""INSERT INTO gateway_links VALUES (?,?,?,?,'configured',NULL)
                    ON CONFLICT(role) DO UPDATE SET node_id=excluded.node_id,subnet=excluded.subnet,
                    port=excluded.port,state='configured',checked_at=NULL WHERE gateway_links.node_id<>excluded.node_id""",
                                   (role, job['node_id'], str(ipaddress.IPv4Interface(vless_address(role)).network),
                                    desired['parameters'][role]['port']))
            store.conn.execute("UPDATE gateway_links SET state='transport_verified',checked_at=? WHERE node_id=?", (store.clock(), job['node_id']))
            store.conn.execute('INSERT OR REPLACE INTO link_check_results VALUES (?,?,?,?,?)',
                               (job['id'], job['node_id'], json.dumps({role: True for role in proof}), 'unknown', store.clock()))
    if plan['action'] != 'prepare':
        previous = store.conn.execute('''SELECT desired FROM bot_egress_plans WHERE node_id=? AND checked_at IS NOT NULL
            ORDER BY checked_at DESC LIMIT 1''', (job['node_id'],)).fetchone()
        previous_active = json.loads(previous[0])['active'] if previous else 'link_a'
        previous_mode = gateway['state'] == 'active'
        if plan['action'] == 'rollback':
            legacy = store.conn.execute('SELECT identity_ref FROM gateway_state WHERE singleton=1 AND node_id=?', (job['node_id'],)).fetchone()
            if not legacy:
                raise ValueError('legacy service links are not configured')
            credentials = vault.get(legacy[0], node_id=job['node_id'], purpose='awg_links')
            stage[:] = ['restore_legacy_links', 20]
            for logical, side in ((job['node_id'], 'foreign'), ('local', 'ru')):
                for role in ('link_a', 'link_b'):
                    await call(logical, 'configure_awg', {'role': role, 'config': credentials[role + '_' + side]}, mutation=True, key=role)
        stage[:] = ['activate_vless_links', 60]
        enabled = plan['action'] in ('activate', 'connect')
        expected_exit = desired['endpoints']['exit']['address']
        paths = {}
        for role in desired_links(desired):
            probe = await call('local', 'probe_vless_link' if enabled else 'probe_awg_link', {'role': role}, key=role)
            paths[role] = probe.get('healthy') is True
        if not paths[plan['active']]:
            raise SetupError('vless_path_unavailable')
        await call('local', 'activate_vless_links', {'enabled': enabled, 'active': plan['active'], 'expected_exit': expected_exit}, mutation=True)
        stage[:] = ['verify_bot_egress', 85]
        try:
            proof = await call('local', 'probe_bot_egress', {})
            if proof.get('address') != expected_exit:
                raise SetupError('verification_failed')
        except Exception:
            # Keep the old traffic path when a migration cannot prove EXIT.
            if previous:
                await call('local', 'activate_vless_links', {'enabled': previous_mode, 'active': previous_active,
                           'expected_exit': expected_exit}, mutation=True, key='restore-previous')
            raise
        with store._write():
            store._owned(job['id'], job['lease_token'], store.clock())
            store.conn.execute('UPDATE vless_gateways SET state=?,activated_at=? WHERE node_id=?',
                               ('active' if enabled else 'rolled_back', store.clock(), job['node_id']))
            store.conn.execute('INSERT OR REPLACE INTO link_check_results VALUES (?,?,?,?,?)',
                               (job['id'], job['node_id'], json.dumps(paths), 'verified', store.clock()))
            snapshot = dict(desired, active=plan['active'])
            from .remote_node import digest
            confirmation = digest(canonical(snapshot))[:16]
            store.conn.execute('INSERT INTO bot_egress_plans VALUES (?,?,?,?,?)',
                               (str(uuid.uuid4()), job['node_id'], json.dumps(snapshot, sort_keys=True), confirmation, store.clock()))
    with store._write():
        store._owned(job['id'], job['lease_token'], store.clock())
        store.conn.execute('UPDATE vless_link_plans SET proof=? WHERE id=?', (json.dumps(proof), identifier))


def links_dispatch(vault_factory=configured_vault):
    from .link_setup import links_handler
    legacy = links_handler(vault_factory)
    def handle(store, job):
        migrate(store.conn)
        identifier = json.loads(job['parameters']).get('plan_ref')
        if not store.conn.execute('SELECT 1 FROM vless_link_plans WHERE id=?', (identifier,)).fetchone():
            return legacy(store, job)
        try:
            asyncio.run(perform(store, job, vault_factory))
        except HostKeyChanged:
            store.finish(job['id'], job['lease_token'], error_code='host_key_changed')
        except SecretUnavailable:
            store.finish(job['id'], job['lease_token'], error_code='credential_unavailable')
        except SSHUnavailable:
            store.finish(job['id'], job['lease_token'], error_code='ssh_unavailable', retry=True)
        except SetupError as error:
            code = str(error) if str(error) in ('node_update_required', 'verification_failed', 'vless_path_unavailable') else 'vless_setup_failed'
            store.finish(job['id'], job['lease_token'], error_code=code)
        except (ValueError, KeyError, TypeError):
            store.finish(job['id'], job['lease_token'], error_code='validation_failed')
    return handle
