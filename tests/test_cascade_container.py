"""Fresh bootstrap in real isolated Docker mounts, without VPN or Telegram."""
import json
import os
from pathlib import Path
import subprocess
import uuid

import pytest


pytestmark = pytest.mark.skipif(
    os.getenv('RUN_SSH_NODE_TESTS') != '1',
    reason='isolated fresh cascade Docker test is opt-in',
)


def test_fresh_cascade_initializes_offline_and_keeps_fail_closed_ownership(tmp_path):
    prefix = 'ac-cascade-' + uuid.uuid4().hex[:12]
    image = prefix + ':test'
    container = prefix + '-inspection'
    data = tmp_path / 'controller-data'
    private = tmp_path / 'private-parent'
    data.mkdir(mode=0o700)
    private.mkdir(mode=0o700)
    environment = (
        '--env', 'BOT_TOKEN=1:test', '--env', 'ADMIN_IDS=1',
        '--env', 'VPN_HOST=vpn.example.com', '--env', 'DB_PATH=/data/bot.db',
        '--env', 'SERVER_VAULT_DIR=/bootstrap-private/controller/credentials',
        '--env', 'SERVER_VAULT_KEY_FILE=/bootstrap-private/controller/key/master.key',
        '--env', 'SERVER_TLS_DIR=/bootstrap-private/controller/tls',
        '--env', 'SERVER_TLS_PASSWORD_FILE=/bootstrap-private/controller/tls-password/key-password',
    )
    mounts = (
        '--mount', f'type=bind,source={data},target=/data',
        '--mount', f'type=bind,source={private},target=/bootstrap-private',
    )

    def docker(*args, check=True, timeout=60, stdin=None):
        result = subprocess.run(['docker', *args], input=stdin, capture_output=True,
                                text=True, timeout=timeout)
        if check:
            assert result.returncode == 0, result.stderr or result.stdout
            return result.stdout.strip()
        return result

    def run(*command, check=True, stdin=None):
        # No Docker socket, host namespace, capabilities, published ports or
        # network are exposed to the application under test.
        return docker('run', '--rm', '--name', container, '--network', 'none',
                      '--label', 'amnezia.test=' + prefix, *environment, *mounts,
                      image, *command, check=check, stdin=stdin)

    def probe(code):
        return json.loads(run('python', '-c', code))

    init = ('python', '-m', 'app.cascade_wizard', 'init',
            '--private-root', '/bootstrap-private/controller',
            '--controller-hostname', 'vpn.example.com')
    identities = '''
import hashlib,json
from pathlib import Path
root=Path('/bootstrap-private/controller')
files=('key/master.key','tls/ca.crt','tls/server.key','tls-password/key-password')
print(json.dumps({name:hashlib.sha256((root/name).read_bytes()).hexdigest() for name in files}))
'''
    blocked = '''
import json,sqlite3
from app import cascade_bootstrap,controller_migration
with sqlite3.connect('/data/bot.db') as conn:
    jobs=conn.execute('SELECT state FROM server_jobs ORDER BY created_at').fetchall()
    print(json.dumps({'bootstrap_blocked':cascade_bootstrap.blocked(),
                     'polling_blocked':controller_migration.standby(),
                     'authorized_jobs':cascade_bootstrap.worker_job_ids(conn),
                     'jobs':[row[0] for row in jobs]}))
'''
    try:
        docker('build', '--label', 'amnezia.test=' + prefix, '-t', image,
               str(Path(__file__).resolve().parents[1]), timeout=600)
        run('python', '-c', '''
import os
from pathlib import Path
for directory in ('/data','/bootstrap-private'):
    assert not any(Path(directory).iterdir())
    os.chown(directory,os.geteuid(),os.getegid())
''')
        first = json.loads(run(*init))
        assert first == {'initialized': True, 'phase': 'configuring'}
        original = probe(identities)
        assert json.loads(run(*init)) == first
        assert probe(identities) == original, 'Reentry regenerated controller identities'
        status = json.loads(run('python', '-m', 'app.cascade_wizard', 'status'))
        assert status == {'phase': 'configuring', 'jobs': []}
        configure = run('python', '-m', 'app.cascade_wizard', 'configure', check=False, stdin='')
        assert configure.returncode != 0
        assert '1:test' not in configure.stdout + configure.stderr
        assert 'PRIVATE KEY' not in configure.stdout + configure.stderr
        assert probe(identities) == original

        # An unrelated queued job is never authorized just because it points at
        # the local node. This also proves --once needs no Docker socket here.
        run('python', '-c', '''
import uuid
from app.jobs import JobStore
store=JobStore('/data/bot.db')
store.enqueue('local','inventory',request_id=str(uuid.uuid4()))
store.close()
''')
        run('python', '-m', 'app.worker', '--once')
        assert probe(blocked) == {'bootstrap_blocked':True, 'polling_blocked':True,
                                  'authorized_jobs':[], 'jobs':['queued']}

        # Neither malformed ownership nor a lost marker permits the worker to
        # fall back to ordinary unrestricted processing after a restart.
        run('python', '-c', '''
from app.remote_node import write_private
from pathlib import Path
write_private(Path('/data/cascade-bootstrap.json'),b'{"phase":"active"}')
''')
        run('python', '-m', 'app.worker', '--once')
        assert probe(blocked) == {'bootstrap_blocked':True, 'polling_blocked':True,
                                  'authorized_jobs':[], 'jobs':['queued']}
        refused = run(*init, check=False)
        assert refused.returncode != 0
        assert probe(identities) == original
        run('python', '-c', '''
import sqlite3
from app.cascade_bootstrap import _publish
with sqlite3.connect('/data/bot.db') as conn:
    _publish(conn)
''')

        # Partial TLS is a repair case, never an invitation to rotate the CA or
        # service keys. Reentry refuses it and leaves existing identities intact.
        run('python', '-c', "from pathlib import Path; Path('/bootstrap-private/controller/tls/server.crt').unlink()")
        refused = run(*init, check=False)
        assert refused.returncode != 0
        assert probe(identities) == original
        assert probe(blocked)['polling_blocked'] is True
        run('python', '-c', "from pathlib import Path; Path('/data/cascade-bootstrap.json').unlink()")
        run('python', '-m', 'app.worker', '--once')
        assert probe(blocked) == {'bootstrap_blocked':True, 'polling_blocked':True,
                                  'authorized_jobs':[], 'jobs':['queued']}
        refused = run(*init, check=False)
        assert refused.returncode != 0
        assert probe(identities) == original
    finally:
        docker('rm', '-f', container, check=False, timeout=30)
        # The isolated application creates root-owned private files in these
        # two test-only mounts. Remove only their children before pytest cleanup.
        run('python', '-c', '''
from pathlib import Path
import shutil
for directory in ('/data','/bootstrap-private'):
    for path in Path(directory).iterdir():
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)
        else:
            path.unlink()
'''+f'\nimport os\nfor directory in ("/data","/bootstrap-private"):\n    os.chown(directory,{os.geteuid()},{os.getegid()})\n', check=False)
        docker('rm', '-f', container, check=False, timeout=30)
        docker('image', 'rm', image, check=False, timeout=30)
