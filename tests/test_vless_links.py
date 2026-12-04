import json
import os
from pathlib import Path
import subprocess
import uuid

import pytest
from cryptography import x509

from app.remote_node import VLESS_IMAGE, VLESS_MARK, Node, NodeError, vless_config, validate_vless_payload, tcp_listener_conflict
from app.vless_links import create_identity, role_payload


def material():
    node = str(uuid.uuid4())
    desired = {'node_id': node, 'endpoints': {key: {'address': value} for key, value in
               (('exit', '8.8.8.8'), ('link_a', '8.8.4.4'), ('link_b', '1.1.1.1'))},
               'parameters': {'link_a': {'port': 443}, 'link_b': {'port': 443}}}
    return desired, create_identity(node)


def test_distinct_listener_addresses_can_share_a_port():
    assert not tcp_listener_conflict('LISTEN 0 4096 8.8.4.4:443 0.0.0.0:*', '1.1.1.1')
    assert tcp_listener_conflict('LISTEN 0 4096 1.1.1.1:443 0.0.0.0:*', '1.1.1.1')
    for address in ('0.0.0.0', '[::]', '*'):
        assert tcp_listener_conflict('LISTEN 0 4096 ' + address + ':443 *:*', '1.1.1.1')
    with pytest.raises(NodeError):
        tcp_listener_conflict('unrecognized format', '1.1.1.1')


def test_service_configuration_separates_roles_and_has_no_direct_fallback():
    desired, identity = material()
    assert identity['link_a'] != identity['link_b']
    leaf = x509.load_pem_x509_certificate(identity['certificate'].encode())
    assert identity['server_name'] in leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    for role in ('link_a', 'link_b'):
        payload = role_payload(desired, identity, role, local=True)
        assert 'key' not in payload and 'ca_key' not in payload
        config = vless_config(payload, local=True)
        outbound = config['outbounds'][0]
        assert outbound['server'] == desired['endpoints'][role]['address']
        assert outbound['routing_mark'] == VLESS_MARK
        assert outbound['tls']['insecure'] is False
        assert not any(item['type'] == 'direct' for item in config['outbounds'])
        assert config['route']['rules'][-1] == {'action': 'reject'}
        server = vless_config(role_payload(desired, identity, role, local=False), local=False)
        assert server['inbounds'][0]['listen'] != desired['endpoints']['exit']['address']
        assert server['outbounds'][0]['inet4_bind_address'] == desired['endpoints']['exit']['address']
        assert config['inbounds'][0]['auto_route'] is False


def test_service_payload_rejects_shared_roles_shell_fields_and_invalid_endpoints():
    desired, identity = material()
    payload = role_payload(desired, identity, 'link_a', local=True)
    for changed in (dict(payload, command='anything'), dict(payload, port=0), dict(payload, uuid='invalid'),
                    dict(payload, role='exit'), dict(payload, server_name='bad;name'),
                    dict(payload, endpoints={'exit': '8.8.8.8', 'link_a': '8.8.8.8', 'link_b': '1.1.1.1'})):
        with pytest.raises((NodeError, ValueError)):
            validate_vless_payload(changed, True)


def test_owned_provisioning_is_idempotent_and_rejects_foreign_containers(tmp_path):
    desired, identity = material()
    class Runner:
        def __init__(self):
            self.container = None
            self.calls = []
        def run(self, args, **kwargs):
            self.calls.append(args)
            if args[:3] == ['docker', 'inspect', '--type']:
                return json.dumps([self.container]) if self.container else None
            if args[:3] == ['ip', 'link', 'show']:
                return 'present' if self.container else None
            if args[0] == 'ss':
                return ''
            if args[:3] == ['docker', 'run', '-d']:
                labels = dict(args[index + 1].split('=', 1) for index, value in enumerate(args) if value == '--label')
                self.container = {'Config': {'Labels': labels, 'Image': VLESS_IMAGE,
                                            'Cmd': ['run', '-c', '/etc/sing-box/config.json']},
                                  'State': {'Running': True}, 'HostConfig': {'NetworkMode': 'host'},
                                  'Mounts': [{'Source': str(tmp_path / 'var/lib/amnezia-control/node/vless/link_a'),
                                              'Destination': '/etc/sing-box', 'RW': False}]}
            return 'ok'
    runner = Runner()
    executor = Node(prefix=tmp_path, runner=runner)
    executor.state.mkdir(parents=True)
    payload = role_payload(desired, identity, 'link_a', local=True)
    executor.configure_vless_link('local', payload)
    assert sum(args[:3] == ['docker', 'run', '-d'] for args in runner.calls) == 1
    executor.configure_vless_link('local', payload)
    assert sum(args[:3] == ['docker', 'run', '-d'] for args in runner.calls) == 1
    config = executor.state / 'vless/link_a/config.json'
    assert config.stat().st_mode & 0o777 == 0o600
    assert config.parent.stat().st_mode & 0o777 == 0o700
    before = config.read_bytes()
    with pytest.raises(NodeError, match='protected_service_identity'):
        executor.configure_vless_link('local', dict(payload, uuid=str(uuid.uuid4())))
    runner.container['Config']['Labels']['amnezia-control.node'] = 'another-node'
    with pytest.raises(NodeError, match='foreign_vless_container'):
        executor.configure_vless_link('local', payload)
    assert config.read_bytes() == before
    assert not any(args[:2] == ['docker', 'rm'] for args in runner.calls)


@pytest.mark.skipif(os.getenv('RUN_NETWORK_TESTS') != '1', reason='real service engine check is opt-in')
def test_pinned_engine_accepts_generated_client_and_server_configuration(tmp_path):
    desired, identity = material()
    os.chmod(tmp_path, 0o700)
    for name, value in (('ca.crt', identity['ca_certificate']), ('server.crt', identity['certificate']), ('server.key', identity['key'])):
        target = tmp_path / name
        target.write_text(value)
        target.chmod(0o600)
    for local in (True, False):
        config = vless_config(role_payload(desired, identity, 'link_a', local=local), local=local)
        (tmp_path / 'config.json').write_text(json.dumps(config))
        (tmp_path / 'config.json').chmod(0o600)
        checked = subprocess.run(['docker', 'run', '--rm', '-v', str(tmp_path)+':/etc/sing-box:ro', VLESS_IMAGE,
                                  'check', '-c', '/etc/sing-box/config.json'], capture_output=True, text=True, timeout=60)
        assert checked.returncode == 0, 'pinned engine rejected generated configuration'


def test_udp_goes_through_selector_and_tcp_stays_on_vless():
    from app.remote_node import hy2_probe_port, udp_control_port
    desired, identity = material()
    payload = role_payload(desired, identity, 'link_b', local=True)
    config = vless_config(payload, local=True)
    outbounds = {item['tag']: item for item in config['outbounds']}
    hy2 = outbounds['hy2-out']
    assert hy2['type'] == 'hysteria2' and hy2['server'] == desired['endpoints']['link_b']['address']
    assert hy2['routing_mark'] == VLESS_MARK and hy2['tls']['insecure'] is False
    assert hy2['obfs'] == {'type': 'salamander', 'password': payload['uuid']}
    assert outbounds['udp-path']['outbounds'] == ['service-out', 'hy2-out']
    assert outbounds['udp-path']['default'] == 'service-out'  # Hysteria2 only after it passed checks
    rules = {(tuple(rule['inbound']), tuple(rule['network'])): rule['outbound'] for rule in config['route']['rules'] if 'inbound' in rule}
    assert rules[(('service-tun',), ('tcp',))] == 'service-out'
    assert rules[(('service-tun',), ('udp',))] == 'udp-path'
    assert rules[(('service-probe',), ('tcp', 'udp'))] == 'service-out'  # link health stays on VLESS
    assert rules[(('hy2-probe',), ('udp',))] == 'hy2-out'
    assert config['experimental']['clash_api']['external_controller'] == '127.0.0.1:' + str(udp_control_port('link_b'))
    assert {item.get('listen_port') for item in config['inbounds']} >= {hy2_probe_port('link_b')}
    assert 'hy2_key' not in role_payload(desired, identity, 'link_b', local=False)  # older executors refuse it
    server_payload = role_payload(desired, identity, 'link_b', local=False, hy2=True)
    server = vless_config(server_payload, local=False)
    inbound = server['inbounds'][1]
    assert inbound['type'] == 'hysteria2' and inbound['listen'] == desired['endpoints']['link_b']['address']
    assert inbound['listen_port'] == server_payload['port'] and inbound['tls']['key_path'] == '/etc/sing-box/hy2.key'
    hy2_leaf = x509.load_pem_x509_certificate(server_payload['hy2_certificate'].encode())
    assert hy2_leaf.public_key().curve.name == 'secp256r1'
    hy2_leaf.verify_directly_issued_by(x509.load_pem_x509_certificate(identity['ca_certificate'].encode()))
    assert server['route']['rules'][0]['inbound'] == ['service-in', 'service-hy2']
    assert [item['type'] for item in vless_config(server_payload, local=False, hy2=False)['inbounds']] == ['vless']


def test_foreign_udp_listener_keeps_udp_inside_vless(tmp_path, monkeypatch):
    desired, identity = material()
    class Runner:
        container = None
        def run(self, args, **kwargs):
            if args[:3] == ['docker', 'inspect', '--type']:
                return None
            if args[:3] == ['ip', '-j', 'address']:
                return json.dumps([{'addr_info': [{'family': 'inet', 'local': value['address']}
                                                  for value in desired['endpoints'].values()]}])
            if args[:2] == ['ss', '-H'] and args[2] == '-lnu':
                return 'UNCONN 0 0 0.0.0.0:443 0.0.0.0:*'
            if args[0] == 'ss':
                return ''
            if args[:3] == ['docker', 'run', '-d']:
                raise NodeError('stop_here')  # configuration is written before the container starts
            return 'ok'
    executor = Node(prefix=tmp_path, runner=Runner())
    executor.state.mkdir(parents=True)
    monkeypatch.setattr(executor, '_vless_health_service', lambda node_id: None)
    monkeypatch.setattr('app.remote_node.ssl.SSLContext.load_cert_chain', lambda *args: None)
    payload = role_payload(desired, identity, 'link_a', local=False, hy2=True)
    with pytest.raises(NodeError, match='stop_here'):
        executor.configure_vless_link(desired['node_id'], payload)
    written = json.loads((executor.state / 'vless/link_a/config.json').read_text())
    assert [item['type'] for item in written['inbounds']] == ['vless']
