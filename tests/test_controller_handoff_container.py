"""Exercise handoff ownership against real Docker mounts, without VPN or polling."""
import json
import os
from pathlib import Path
import subprocess
import uuid

import pytest


pytestmark = pytest.mark.skipif(
    os.getenv('RUN_SSH_NODE_TESTS') != '1',
    reason='isolated controller Docker test is opt-in',
)


def test_real_handoff_inventory_ignores_only_its_own_oneoff(tmp_path):
    prefix = 'ac-handoff-' + uuid.uuid4().hex[:12]
    image = prefix + ':test'
    services = ('bot', 'worker', 'node-controller')
    names = {service: prefix + '-' + service for service in services}
    oneoff = prefix + '-inspection'
    data = tmp_path / 'controller-data'
    data.mkdir(mode=0o700)

    def docker(*args, check=True, timeout=60):
        result = subprocess.run(['docker', *args], capture_output=True, text=True, timeout=timeout)
        if check:
            assert result.returncode == 0, result.stderr or result.stdout
            return result.stdout.strip()
        return result

    environment = (
        '--env', 'BOT_TOKEN=1:test', '--env', 'ADMIN_IDS=1',
        '--env', 'VPN_HOST=vpn.example.com', '--env', 'DB_PATH=/data/bot.db',
        '--env', 'BOT_CONTAINER=' + names['bot'],
    )
    mounts = (
        '--mount', f'type=bind,source={data},target=/data',
        '--mount', 'type=bind,source=/var/run/docker.sock,target=/var/run/docker.sock',
    )
    # No app.main, published ports, network access or real credentials are used.
    probe = '''
import json
from app import controller_handoff, docker_util
result = {'self_id': docker_util._self_container_id()}
try:
    result['services'] = controller_handoff.service_inventory(stopped=True)
except controller_handoff.MigrationError as error:
    result['error'] = str(error)
print(json.dumps(result, ensure_ascii=False))
'''

    def inspect():
        result = json.loads(docker(
            'run', '--rm', '--name', oneoff, '--network', 'none',
            '--label', 'com.docker.compose.project=' + prefix,
            '--label', 'com.docker.compose.service=worker',
            '--label', 'com.docker.compose.oneoff=True',
            *environment, *mounts, image, 'python', '-c', probe,
        ))
        assert result['self_id'], 'The handoff oneoff cannot identify itself from real Docker mountinfo'
        return result

    try:
        docker('build', '--label', 'amnezia.test=' + prefix, '-t', image,
               str(Path(__file__).resolve().parents[1]), timeout=600)
        help_text = docker('run', '--rm', '--name', oneoff, '--network', 'none',
                           image, 'python', '-m', 'app.migrate_controller', '--help')
        assert 'prepare-handoff' in help_text and 'apply-final' in help_text
        for service, name in names.items():
            docker('run', '-d', '--name', name, '--network', 'none',
                   '--label', 'com.docker.compose.project=' + prefix,
                   '--label', 'com.docker.compose.service=' + service,
                   '--label', 'com.docker.compose.oneoff=False',
                   '--mount', f'type=bind,source={data},target=/data',
                   image, 'python', '-c', 'import time; time.sleep(600)')
        running = inspect()
        assert 'останови' in running.get('error', '')
        assert 'services' not in running
        docker('stop', '--time', '1', *names.values(), timeout=30)
        stopped = inspect()
        assert 'error' not in stopped
        assert {entry['service'] for entry in stopped['services']} == set(services)
        assert len(stopped['services']) == 3
        assert all(entry['running'] is False for entry in stopped['services'])
        assert {entry['id'] for entry in stopped['services']} == {
            docker('inspect', '--format', '{{.Id}}', name) for name in names.values()
        }
    finally:
        # Never prune shared Docker state or remove anything without our names.
        docker('rm', '-f', oneoff, *names.values(), check=False, timeout=30)
        docker('image', 'rm', image, check=False, timeout=30)
