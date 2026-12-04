"""Encrypted TCP/UDP service paths in private container namespaces only."""
import json
import os
from pathlib import Path
import subprocess
import time
import uuid

import pytest

from app.remote_node import STATE, VLESS_IMAGE, canonical, vless_config
from app.tunnels import create_pair
from app.vless_links import create_identity, role_payload


@pytest.mark.skipif(os.getenv('RUN_NETWORK_TESTS') != '1', reason='isolated service network test is opt-in')
def test_vless_tun_tcp_udp_exit_direct_switch_and_failure(tmp_path):
    def docker(*args, check=True):
        value = subprocess.run(['docker', *args], capture_output=True, text=True, timeout=180)
        if check:
            assert value.returncode == 0, value.stderr
        return value.stdout.strip() if check else value
    fixture = 'ac-egress-fixture:test'
    docker('build', '-t', fixture, str(Path(__file__).parent / 'fixtures/egress'))
    tag = 'ac-vless-check-' + uuid.uuid4().hex[:8]
    ru, de, client = (tag + suffix for suffix in ('-ru', '-de', '-client'))
    engines = [tag + '-' + side + role for side in ('ru', 'de') for role in ('a', 'b')]
    network = tag + '-public'
    names = [ru, de, client, *engines, tag + '-wrong-name']
    node_id = str(uuid.uuid4())
    identity = create_identity(node_id)
    endpoints = {'exit': '8.8.8.8', 'link_a': '8.8.4.4', 'link_b': '1.1.1.1'}
    policy = dict(endpoints, active='link_a')
    desired = {'node_id': node_id, 'endpoints': {key: {'address': value} for key, value in endpoints.items()},
               'parameters': {'link_a': {'port': 443}, 'link_b': {'port': 443}}}
    try:
        docker('network', 'create', '--opt', 'com.docker.network.bridge.enable_ip_masquerade=false', network)
        docker('run', '-d', '--name', de, '--network', network, '--privileged', fixture)
        docker('run', '-d', '--name', client, '--network', 'none', '--privileged', fixture)
        pid = json.loads(docker('inspect', client))[0]['State']['Pid']
        docker('run', '-d', '--name', ru, '--network', network, '--privileged', '-v', f'/proc/{pid}/ns/net:/run/netns/client:ro', fixture)
        public = {name: json.loads(docker('inspect', name))[0]['NetworkSettings']['Networks'][network]['IPAddress'] for name in (ru, de)}
        docker('exec', ru, 'ip', 'link', 'add', 'user-in', 'type', 'veth', 'peer', 'name', 'user-out')
        docker('exec', ru, 'ip', 'link', 'set', 'user-out', 'netns', 'client')
        for name, interface, address in ((ru, 'user-in', '10.9.0.1/24'), (client, 'user-out', '10.9.0.2/24')):
            docker('exec', name, 'ip', 'address', 'add', address, 'dev', interface)
            docker('exec', name, 'ip', 'link', 'set', interface, 'up')
        docker('exec', client, 'ip', 'route', 'add', 'default', 'via', '10.9.0.1')
        docker('exec', ru, 'sysctl', '-w', 'net.ipv4.ip_forward=1')
        docker('exec', ru, 'iptables', '-t', 'nat', '-A', 'POSTROUTING', '-s', '10.9.0.0/24', '-o', 'eth0', '-j', 'MASQUERADE')
        for address in endpoints.values():
            docker('exec', de, 'ip', 'address', 'add', address + '/32', 'dev', 'eth0')
        for role in ('link_a', 'link_b'):
            docker('exec', ru, 'ip', 'route', 'add', endpoints[role] + '/32', 'via', public[de])
        helper = str(Path(__file__).parents[1] / 'app/remote_node.py')
        for name in (ru, de):
            docker('cp', helper, name + ':/tmp/helper.py')
        docker('exec', '-d', de, 'python3', '/tmp/helper.py', '--vless-health', node_id)
        receiver = '''import http.server,socket,json,threading
class Echo(http.server.BaseHTTPRequestHandler):
 def do_GET(self):
  b=json.dumps({'source':self.client_address[0]}).encode(); self.send_response(200); self.send_header('Content-Length',str(len(b))); self.end_headers();self.wfile.write(b)
 def log_message(self,*a):pass
s=http.server.ThreadingHTTPServer(('0.0.0.0',19080),Echo);threading.Thread(target=s.serve_forever,daemon=True).start()
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as u:
 u.bind(('0.0.0.0',19080))
 while True:
  b,a=u.recvfrom(1024);u.sendto(json.dumps({'source':a[0],'data':b.hex()}).encode(),a)
'''
        docker('exec', '-d', de, 'python3', '-c', receiver)
        for local, side, namespace in ((False, 'de', de), (True, 'ru', ru)):
            for role in ('link_a', 'link_b'):
                directory = tmp_path / (side + role)
                directory.mkdir(mode=0o700)
                for filename, body in (('ca.crt', identity['ca_certificate']), ('server.crt', identity['certificate']), ('server.key', identity['key']),
                                       ('hy2.crt', identity['hy2_certificate']), ('hy2.key', identity['hy2_key'])):
                    (directory / filename).write_text(body)
                    (directory / filename).chmod(0o600)
                config = vless_config(role_payload(desired, identity, role, local=local, hy2=True), local=local)
                config['log']['level'] = 'debug'
                (directory / 'config.json').write_bytes(canonical(config))
                (directory / 'config.json').chmod(0o600)
                args = ['run', '-d', '--name', tag + '-' + side + role[-1], '--network', 'container:' + namespace,
                        '-v', str(directory) + ':/etc/sing-box:ro']
                if local:
                    args += ['--cap-add', 'NET_ADMIN', '--cap-add', 'NET_RAW', '--device', '/dev/net/tun:/dev/net/tun']
                docker(*args, VLESS_IMAGE, 'run', '-c', '/etc/sing-box/config.json')
        for interface in ('ac-vless-a', 'ac-vless-b'):
            for _ in range(30):
                if docker('exec', ru, 'ip', 'link', 'show', interface, check=False).returncode == 0:
                    break
                time.sleep(0.1)
            else:
                pytest.fail('service TUN did not start')
        # A SOCKS receiver proves each encrypted endpoint independently before
        # any user routing changes. The health receiver also checks UDP egress.
        socks_probe = '''import sys,json,http.client,socket
sys.path.insert(0,'/tmp');from helper import socks_open,VLESS_HEALTH_PORT
p=int(sys.argv[1]);password=sys.argv[2];c=http.client.HTTPConnection('127.0.0.1',VLESS_HEALTH_PORT,timeout=3);c._create_connection=lambda *a,**k:socks_open(p,1,password=password)[0]
c.request('GET','/health');print(c.getresponse().read().decode());c.close()
s,b=socks_open(p,3,password=password)
with s,socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as u:
 u.settimeout(3);n=b'0123456789abcdef';u.sendto(b'\\x00\\x00\\x00\\x01'+socket.inet_aton('127.0.0.1')+VLESS_HEALTH_PORT.to_bytes(2,'big')+n,b);v,_=u.recvfrom(2048);print(v[10:].decode())
'''
        for port, role in ((10901, 'link_a'), (10902, 'link_b')):
            values = [json.loads(value) for value in docker('exec', ru, 'python3', '-c', socks_probe, str(port), identity[role]).splitlines()]
            assert all(value['node_id'] == node_id and value['source'] == endpoints['exit'] for value in values)
        # UDP of each link also passes over its Hysteria2 path, to the same EXIT.
        udp_probe = """import sys
sys.path.insert(0,'/tmp');from helper import udp_exchange
print(udp_exchange(int(sys.argv[1]),sys.argv[2],sys.argv[3],sys.argv[4]))
"""
        for port, role in ((10911, 'link_a'), (10912, 'link_b')):
            assert docker('exec', ru, 'python3', '-c', udp_probe, str(port), identity[role], node_id, endpoints['exit']) == 'True'
        # A trusted CA alone must not accept a mismatched server identity.
        bad = tmp_path / 'wrong-name'
        bad.mkdir(mode=0o700)
        (bad / 'ca.crt').write_text(identity['ca_certificate'])
        wrong = vless_config(role_payload(desired, identity, 'link_a', local=True), local=True)
        wrong['inbounds'] = [dict(wrong['inbounds'][1], listen_port=11999)]
        wrong['route']['rules'][0]['inbound'] = ['service-probe']
        wrong['outbounds'][0]['tls']['server_name'] = 'node-' + str(uuid.uuid4()) + '.amnezia.internal'
        (bad / 'config.json').write_bytes(canonical(wrong))
        (bad / 'config.json').chmod(0o600)
        docker('run', '-d', '--name', tag + '-wrong-name', '--network', 'container:' + ru,
               '--cap-add', 'NET_ADMIN', '-v', str(bad) + ':/etc/sing-box:ro', VLESS_IMAGE,
               'run', '-c', '/etc/sing-box/config.json')
        for _ in range(30):
            if '11999' in docker('exec', ru, 'ss', '-lnt'):
                break
            time.sleep(0.1)
        assert docker('exec', ru, 'python3', '-c', socks_probe, '11999', identity['link_a'], check=False).returncode != 0
        assert docker('exec', ru, 'python3', '-c', socks_probe, '10901', 'incorrect', check=False).returncode != 0
        docker('exec', ru, 'mkdir', '-p', STATE + '/vless')
        for role in ('link_a', 'link_b'):
            metadata = tmp_path / (role + '.json')
            metadata.write_bytes(canonical({'endpoints': endpoints}))
            docker('cp', str(metadata), ru + ':' + STATE + '/vless/' + role + '.json')
        for filename, value in (('bot-egress.json', {'node_id': 'local', 'policy': policy}), ('vless-gateway.json', {'enabled': True})):
            path = tmp_path / filename
            path.write_bytes(canonical(value))
            docker('cp', str(path), ru + ':' + STATE + '/' + filename)
        docker('exec', ru, 'python3', '/tmp/helper.py', '--egress-routes', 'local')
        user_policy = {'foreign': [endpoints['link_a'] + '/32'], 'direct': [], 'mode': 'selected_foreign', 'ipv6': 'blocked'}
        install = "import sys,json;sys.path.insert(0,'/tmp');from helper import Node,canonical,digest;p=json.loads(sys.argv[1]);Node().apply_user_policy('local',{'policy':p,'digest':digest(canonical(p)),'expected_previous':None,'expected_exit':'8.8.8.8'})"
        docker('exec', ru, 'python3', '-c', install, json.dumps(user_policy))
        request = '''import socket,http.client,json,sys
a=sys.argv[1];c=http.client.HTTPConnection(a,19080,timeout=3);c.request('GET','/');print(c.getresponse().read().decode());c.close()
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
 s.settimeout(3);s.sendto(b'probe',(a,19080));print(s.recvfrom(1024)[0].decode())
'''
        def verify(name, address, source):
            values = [json.loads(value) for value in docker('exec', name, 'python3', '-c', request, address).splitlines()]
            assert len(values) == 2 and all(value['source'] == source for value in values)
        for name in (ru, client):
            verify(name, endpoints['link_a'], endpoints['exit'])
            verify(name, public[de], public[ru])
        # A network-manager cleanup must not require Telegram to restore policy.
        repair = "import sys;sys.path.insert(0,'/tmp');from helper import Node;print(Node().reconcile_routing())"
        for priority in ('1050', '1051'):
            docker('exec', ru, 'ip', 'rule', 'del', 'priority', priority)
        assert docker('exec', client, 'python3', '-c', request, endpoints['link_a'], check=False).returncode != 0
        assert docker('exec', ru, 'python3', '-c', repair).strip() == 'repaired'
        verify(client, endpoints['link_a'], endpoints['exit'])
        docker('exec', ru, 'ip', 'route', 'del', 'default', 'dev', 'ac-vless-a', 'metric', '10', 'table', '44050')
        docker('exec', ru, 'ip', 'route', 'del', 'unreachable', 'default', 'metric', '32760', 'table', '44050')
        assert docker('exec', ru, 'python3', '-c', repair).strip() == 'repaired'
        assert docker('exec', ru, 'python3', '-c', repair).strip() == 'healthy'
        verify(ru, endpoints['link_a'], endpoints['exit'])
        docker('exec', ru, 'ip', 'route', 'replace', 'default', 'dev', 'ac-vless-b', 'src', '10.253.240.5', 'metric', '10', 'table', '44050')
        verify(client, endpoints['link_a'], endpoints['exit'])
        # Even a more specific public route cannot bypass the foreign guard.
        docker('exec', ru, 'ip', 'route', 'add', endpoints['link_a'] + '/32', 'via', public[de], 'table', '44050')
        forced = docker('exec', ru, 'python3', '-c', request, endpoints['link_a'], check=False)
        if forced.returncode == 0:
            # A surviving transparent session can keep its existing safe path;
            # it must still prove EXIT, never the ordinary controller source.
            assert all(json.loads(value)['source'] == endpoints['exit'] for value in forced.stdout.splitlines())
        docker('exec', ru, 'ip', 'route', 'del', endpoints['link_a'] + '/32', 'table', '44050')
        for suffix in ('rua', 'rub'):
            docker('stop', tag + '-' + suffix)
        for name in (ru, client):
            assert docker('exec', name, 'python3', '-c', request, endpoints['link_a'], check=False).returncode != 0
            verify(name, public[de], public[ru])
    except BaseException:
        for name in engines:
            print(name, docker('logs', '--tail', '16', name, check=False).stderr)
        print('routes', docker('exec', ru, 'ip', 'route', 'show', 'table', '44050', check=False).stdout)
        print('interfaces', docker('exec', ru, 'ip', '-brief', 'address', check=False).stdout)
        print('TUN packets', docker('exec', ru, 'ip', '-s', 'link', 'show', 'ac-vless-a', check=False).stdout)
        print('rules', docker('exec', ru, 'ip', 'rule', 'show', check=False).stdout)
        print('firewall', docker('exec', ru, 'iptables', '-S', check=False).stdout)
        raise
    finally:
        for name in reversed(names):
            docker('rm', '-f', name, check=False)
        docker('network', 'rm', network, check=False)
