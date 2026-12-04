"""Durable target-only setup. A standby never changes the foreign server."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import time
import tempfile
import threading
import uuid

from .inventory import _transaction
from .node_setup import remote_call, SetupError
from .remote_node import VERSION, SERVICE_USER, VLESS_LINK_CAPABILITY, canonical, digest, write_private
from .server_inventory import configured_vault
from .ssh import HostTrust, Target, connect, HostKeyChanged, SSHUnavailable
from .vless_links import role_payload


class MigrationConflict(ValueError):
    pass


def migrate(conn):
    with _transaction(conn):
        conn.execute('''CREATE TABLE IF NOT EXISTS controller_transfer_jobs (
            id TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN ('network','protocols')),
            desired TEXT NOT NULL, completed TEXT NOT NULL DEFAULT '[]', created_at REAL NOT NULL)''')


def marker_path(conn):
    database = next(row[2] for row in conn.execute('PRAGMA database_list') if row[1] == 'main')
    if not database:
        raise ValueError('migration requires a persistent database')
    return Path(database).absolute().parent / 'controller-migration.json'


def _marker(conn):
    marker = json.loads(marker_path(conn).read_text())
    if marker.get('version') != 1 or marker.get('phase') != 'standby' or marker.get('incomplete'):
        raise ValueError('a verified offline standby is required')
    return marker


def _desired_network(conn):
    from .link_setup import _desired
    rows = conn.execute("SELECT node_id,desired FROM vless_gateways WHERE state='active'").fetchall()
    if len(rows) != 1:
        raise ValueError('one active VLESS gateway is required')
    foreign, original = rows[0][0], json.loads(rows[0][1])
    desired = _desired(conn, foreign, original['parameters'])
    policy = conn.execute('''SELECT v.policy,v.digest FROM server_route_settings s
        JOIN server_route_versions v ON v.id=s.current_version WHERE s.singleton=1''').fetchone()
    if policy:
        desired['policy'], desired['policy_digest'] = json.loads(policy[0]), policy[1]
    else:
        desired['policy'] = {'foreign': [], 'direct': [], 'mode': 'selected_foreign', 'ipv6': 'blocked'}
        desired['policy_digest'] = digest(canonical(desired['policy']))
    proof = conn.execute('SELECT desired FROM bot_egress_plans WHERE node_id=? AND checked_at IS NOT NULL ORDER BY checked_at DESC LIMIT 1', (foreign,)).fetchone()
    desired['active'] = json.loads(proof[0])['active'] if proof else 'link_a'
    return desired


def enqueue_target(store, kind, *, request_id):
    migrate(store.conn)
    marker = _marker(store.conn)
    if marker.get('final_data') or marker.get('finalizing'):
        raise ValueError('final handoff is already pending; local setup is locked')
    if kind == 'network':
        desired = _desired_network(store.conn)
    elif kind == 'protocols':
        if not marker.get('network_ready'):
            raise ValueError('prepare guarded local network first')
        archive = marker_path(store.conn).parent / 'controller-transfer/full.tar.gz'
        desired = {'archive_hash': hashlib.sha256(archive.read_bytes()).hexdigest(),
                   'network': marker['network_ready']}
    else:
        raise ValueError('unknown target stage')
    desired['migration_id'] = marker['id']
    identifier = str(uuid.uuid5(uuid.UUID(request_id), 'migration-' + kind))
    with store._write():
        store.conn.execute('INSERT OR IGNORE INTO controller_transfer_jobs (id,kind,desired,created_at) VALUES (?,?,?,?)',
                           (identifier, kind, json.dumps(desired, sort_keys=True), store.clock()))
        previous = store.conn.execute('SELECT desired FROM controller_transfer_jobs WHERE id=?', (identifier,)).fetchone()
        if previous[0] != json.dumps(desired, sort_keys=True):
            raise ValueError('target plan changed')
    return store.enqueue('local', 'configure_links' if kind == 'network' else 'adopt', request_id=request_id,
                         parameters={'plan_ref': identifier})


async def setup_network(store, job, plan, vault):
    desired = json.loads(plan['desired'])
    frozen = dict(desired)
    frozen.pop('migration_id')
    if frozen != _desired_network(store.conn):
        raise ValueError('local host, policy or endpoints changed')
    foreign = desired['node_id']
    gateway = store.conn.execute('SELECT identity_ref FROM vless_gateways WHERE node_id=?', (foreign,)).fetchone()
    identity = vault.get(gateway[0], node_id=foreign, purpose='vless_links')
    host = HostTrust(store.conn).get('local')
    reference = store.conn.execute("SELECT credential_ref FROM node_services WHERE node_id='local' AND state='ready'").fetchone()
    secret = vault.get(reference[0], node_id='local', purpose='ssh_service')
    progress = ['migration_network', 10]
    def tick():
        store.checkpoint(job['id'], job['lease_token'], step=progress[0], progress=progress[1])
    async with connect(Target(host['address'], host['port'], SERVICE_USER), host['trusted_key'], secret) as connection:
        async def call(operation, payload, *, mutation=False, key=''):
            tick()
            request = {'version': VERSION, 'node_id': 'local', 'operation_id': str(uuid.uuid5(uuid.UUID(job['id']), operation + key + str(job['attempts']))),
                       'fence': max(1, job['fence']), 'operation': 'status', 'payload': {}}
            status = await remote_call(connection, request, tick=tick)
            if status.get('node_id') != 'local' or VLESS_LINK_CAPABILITY not in status.get('capabilities', []):
                raise SetupError('node_update_required')
            if mutation:
                with store._write():
                    store._owned(job['id'], job['lease_token'], store.clock())
                    previous = store.conn.execute("SELECT value FROM node_fences WHERE node_id='local'").fetchone()
                    request['fence'] = max(status['fence'], previous[0] if previous else 0) + 1
                    store.conn.execute("INSERT INTO node_fences VALUES ('local',?) ON CONFLICT(node_id) DO UPDATE SET value=excluded.value", (request['fence'],))
            return await remote_call(connection, dict(request, operation=operation, payload=payload), tick=tick)
        from .link_setup import desired_links
        roles = desired_links(desired)
        for index, role in enumerate(roles):
            progress[:] = ['migration_network', 20 + index * 15]
            await call('configure_vless_link', role_payload(desired, identity, role, local=True), mutation=True, key=role)
        for role in roles:
            for attempt in range(5):
                proof = await call('probe_vless_link', {'role': role}, key=role)
                if proof.get('healthy') is True:
                    break
                await asyncio.sleep(1)
            else:
                raise SetupError('vless_path_unavailable')
        progress[:] = ['migration_network', 60]
        expected = desired['endpoints']['exit']['address']
        await call('activate_vless_links', {'enabled': True, 'active': desired['active'], 'expected_exit': expected}, mutation=True)
        await call('apply_user_policy', {'policy': desired['policy'], 'digest': desired['policy_digest'],
                                        'expected_previous': None, 'expected_exit': expected}, mutation=True)
        progress[:] = ['migration_network', 85]
        if (await call('probe_bot_egress', {})).get('address') != expected:
            raise SetupError('verification_failed')
    with store._write():
        store._owned(job['id'], job['lease_token'], store.clock())
        # Record new host revisions without altering German identities or roles.
        snapshot = {key: value for key, value in desired.items() if key not in ('migration_id', 'policy', 'policy_digest')}
        store.conn.execute('UPDATE vless_gateways SET desired=? WHERE node_id=?', (json.dumps({key: value for key, value in snapshot.items() if key != 'active'}, sort_keys=True), foreign))
        store.conn.execute('INSERT INTO bot_egress_plans VALUES (?,?,?,?,?)',
                           (str(uuid.uuid4()), foreign, json.dumps(snapshot, sort_keys=True), digest(canonical(snapshot))[:16], store.clock()))
        marker = _marker(store.conn)
        marker['network_ready'] = {'host_revision': host['revision'], 'policy_digest': desired['policy_digest'], 'job_id': job['id']}
        write_private(marker_path(store.conn), canonical(marker))


def _identity(protocol, files, links):
    from .restore_validation import validated_awg, validated_settings, _certificate_files
    if protocol == 'awg':
        normalized, _, _ = validated_awg(files)
        sections = []
        for line in normalized.splitlines():
            if line.startswith('['):
                sections.append({})
            elif '=' in line:
                key, value = line.split('=', 1)
                sections[-1][key.strip()] = value.strip()
        return digest(canonical([sections[0], sorted(sections[1:], key=lambda peer: peer['PublicKey'])]))
    settings = validated_settings(protocol, files['settings.json'])
    if protocol == 'hy2':
        certificate, key = (('files/cert.pem', 'files/key.pem') if settings['self_signed'] else
                            (f"certs/live/{settings['domain']}/fullchain.pem", f"certs/live/{settings['domain']}/privkey.pem"))
        settings['certificate_digest'] = _certificate_files(files, links, certificate, key)
    return digest(canonical(settings))


def _restore_subscription(directory, manifest):
    from . import backup
    from .config import DATA_DIR, SUB_HOST
    from .restore_validation import validated_certbot
    prefix = 'hy2/'
    files = {name[len(prefix):]: (directory / name).read_bytes() for name in manifest['files'] if name.startswith(prefix + 'certs/')}
    if f'certs/renewal/{SUB_HOST}.conf' in files:
        selected = validated_certbot(files, SUB_HOST)
        for name, value in selected.items():
            write_private(Path(DATA_DIR) / name, value)
        links = {name: value for name, value in manifest.get('links', {}).items()
                 if name.startswith(prefix + f'certs/live/{SUB_HOST}/')}
        backup._restore_certs_links(links, prefix)
        return True
    pair = Path(DATA_DIR) / 'controller-transfer/subscription'
    if (pair / 'cert.pem').exists():
        # A non-certbot source still retains its current TLS identity; renewal
        # must be explicitly resolved before activation by the handoff checker.
        target = Path(DATA_DIR) / 'certs/live' / SUB_HOST
        write_private(target / 'fullchain.pem', (pair / 'cert.pem').read_bytes())
        write_private(target / 'privkey.pem', (pair / 'key.pem').read_bytes())
        return False
    return True


def setup_protocols(store, job, plan):
    from . import backup, detect
    desired = json.loads(plan['desired'])
    marker = _marker(store.conn)
    if marker.get('network_ready') != desired['network']:
        raise ValueError('guarded local network changed')
    current = _desired_network(store.conn)
    if (current['policy_digest'] != desired['network']['policy_digest']
            or current['hosts']['local'] != desired['network']['host_revision']):
        raise ValueError('host or server policy changed')
    archive = marker_path(store.conn).parent / 'controller-transfer/full.tar.gz'
    if hashlib.sha256(archive.read_bytes()).hexdigest() != desired['archive_hash']:
        raise ValueError('protocol snapshot changed')
    completed = set(json.loads(plan['completed']))
    with tempfile.TemporaryDirectory(prefix='amnezia-local-restore-') as temporary:
        directory = Path(temporary)
        manifest = backup.safe_extract(str(archive), str(directory))
        if manifest['type'] != 'full':
            raise ValueError('full snapshot required')
        protocols = backup.protocols_in(manifest)
        for index, protocol in enumerate(protocols):
            prefix = protocol + '/'
            selected = {name[len(prefix):]: (directory / name).read_bytes() for name in manifest['files'] if name.startswith(prefix)}
            links = {name[len(prefix):]: value for name, value in manifest.get('links', {}).items() if name.startswith(prefix)}
            expected = _identity(protocol, selected, links)
            detect.refresh()
            if detect.installed(protocol):
                previous = marker.get('protocols_ready', {})
                owned = protocol in completed or (previous.get('archive_hash') == desired['archive_hash']
                                                   and protocol in previous.get('protocols', []))
                if not owned:
                    raise MigrationConflict('existing or interrupted installation requires explicit inventory and adoption')
                live, meta = backup.COLLECTORS[protocol]()
                if _identity(protocol, live, meta.get('links', {})) != expected:
                    raise MigrationConflict('existing protocol has another identity; explicit adoption is required')
            else:
                # Do not silently remove containers belonging to another setup.
                from .docker_util import docker
                names = {'awg': ('amnezia-awg2', 'amnezia-awg'), 'xray': ('vpnbot-xray',), 'hy2': ('vpnbot-hysteria',)}[protocol]
                for name in names:
                    if docker('ps', '-aq', '--filter', 'name=^/' + name + '$', timeout=15).strip():
                        raise MigrationConflict('occupied protocol container name')
                meta = dict(manifest.get('protocols', {}).get(protocol) or {}, links=manifest.get('links', {}), _prefix=prefix)
                continuation = threading.Event()
                continuation.set()
                def progress(_):
                    if not continuation.is_set():
                        from .jobs import LeaseLost
                        raise LeaseLost('restore ownership lost')
                with ThreadPoolExecutor(max_workers=1) as executor:
                    future = executor.submit(backup.restore_protocol, protocol, str(directory / protocol), progress, meta)
                    try:
                        while not future.done():
                            store.checkpoint(job['id'], job['lease_token'], step='migration_restore_' + protocol,
                                             progress=10 + index * 25)
                            time.sleep(.5)
                        future.result()
                    finally:
                        continuation.clear()
                live, meta = backup.COLLECTORS[protocol]()
                if _identity(protocol, live, meta.get('links', {})) != expected:
                    raise ValueError('restored identity mismatch')
            completed.add(protocol)
            with store._write():
                store._owned(job['id'], job['lease_token'], store.clock())
                store.conn.execute('UPDATE controller_transfer_jobs SET completed=? WHERE id=?', (json.dumps(sorted(completed)), plan['id']))
        renewal_ready = _restore_subscription(directory, manifest)
    marker = _marker(store.conn)
    marker['protocols_ready'] = {'archive_hash': desired['archive_hash'], 'protocols': sorted(completed),
                                 'subscription_renewal_ready': renewal_ready, 'job_id': job['id']}
    write_private(marker_path(store.conn), canonical(marker))


def dispatch(legacy, vault_factory=configured_vault):
    def handle(store, job):
        migrate(store.conn)
        identifier = json.loads(job['parameters']).get('plan_ref')
        plan = store.conn.execute('SELECT * FROM controller_transfer_jobs WHERE id=?', (identifier,)).fetchone()
        if not plan:
            return legacy(store, job)
        marker = _marker(store.conn)
        desired = json.loads(plan['desired'])
        if job['node_id'] != 'local' or marker['id'] != desired['migration_id']:
            raise ValueError('target migration identity changed')
        try:
            if plan['kind'] == 'network':
                return asyncio.run(setup_network(store, job, plan, vault_factory()))
            return setup_protocols(store, job, plan)
        except MigrationConflict:
            store.finish(job['id'], job['lease_token'], error_code='migration_conflict')
        except HostKeyChanged:
            store.finish(job['id'], job['lease_token'], error_code='host_key_changed')
        except SSHUnavailable:
            store.finish(job['id'], job['lease_token'], error_code='ssh_unavailable', retry=True)
        except SetupError as error:
            code = str(error) if str(error) in ('node_update_required', 'vless_path_unavailable', 'verification_failed') else 'migration_setup_failed'
            store.finish(job['id'], job['lease_token'], error_code=code)
    return handle
