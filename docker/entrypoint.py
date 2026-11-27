#!/usr/bin/python3 -I
"""Identity database verification and Litestream startup; one database writer.

The default command requires an existing database or a recoverable replica.
`init` is a one-shot fresh-install operation; `serve` is Litestream's child.
Python replaces itself with Litestream/PocketContext once preparation is done.
Before serving, `serve` starts the signing supervisor (which keeps a persistent
KMS signer daemon running) with only the signing settings, waits for it to be
ready, and removes those settings from the server's environment.
"""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import signal
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time

APP = Path('/app')
# Must match the database path in /etc/litestream.yml.
DATA = Path('/storage/pb_data')
SERVER = '/usr/local/bin/pocketcontext'
LITESTREAM = '/usr/local/bin/litestream'
SELF = '/usr/local/bin/identitycontext-entrypoint.py'
CONFIG = '/etc/litestream.yml'
SOCKET = '/run/litestream.sock'
SIGNER = str(APP / 'docker' / 'signer.py')
# The signer becomes ready without network access (SDK import and client setup).
SIGNER_READY_SECONDS = 30
SIGNING_PREFIXES = ('IDENTITYCONTEXT_OCI_', 'IDENTITYCONTEXT_KMS_')
SIGNER_ENV = ('PATH', 'HOME', 'LANG', 'LC_ALL', 'TZ', 'SSL_CERT_FILE', 'REQUESTS_CA_BUNDLE',
              'IDENTITYCONTEXT_SIGNER_SOCKET')



class StartupError(Exception):
    """Only fixed, non-secret messages may be included."""


def log(message):
    print('entrypoint: ' + message, flush=True)


def sync_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def validate_config():
    if os.environ.get('IDENTITYCONTEXT_DATA_DIR', '/storage/pb_data') != '/storage/pb_data':
        raise StartupError('IDENTITYCONTEXT_DATA_DIR must be /storage/pb_data to match Litestream')
    if os.environ.get('LITESTREAM_DISABLED'):
        raise StartupError('LITESTREAM_DISABLED is unsupported; replication is required')
    for left, right in (('IDENTITYCONTEXT_GOOGLE_CLIENT_ID', 'IDENTITYCONTEXT_GOOGLE_CLIENT_SECRET'),
                        ('IDENTITYCONTEXT_SUPERUSER_EMAIL', 'IDENTITYCONTEXT_SUPERUSER_PASSWORD')):
        if bool(os.environ.get(left)) != bool(os.environ.get(right)):
            raise StartupError(left + ' and ' + right + ' must be set together')
    for name in ('BUCKET', 'PATH', 'ACCESS_KEY_ID', 'SECRET_ACCESS_KEY'):
        if not os.environ.get('LITESTREAM_' + name, '').strip():
            raise StartupError('missing required replica configuration')
    for key, default in (('LITESTREAM_REGION', ''), ('LITESTREAM_ENDPOINT', ''),
                         ('LITESTREAM_SYNC_INTERVAL', '10s')):
        os.environ.setdefault(key, default)


def maintenance_state(data):
    marker = data / 'maintenance.json'
    try:
        info = marker.lstat()
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_size > 4096:
        raise StartupError('invalid maintenance state; startup stopped')
    try:
        state = json.loads(marker.read_text())
    except (ValueError, OSError):
        raise StartupError('invalid maintenance state; startup stopped') from None
    if (not isinstance(state, dict) or set(state) != {'readOnly', 'generation'}
            or type(state.get('readOnly')) is not bool
            or type(state.get('generation')) is not int
            or not 0 <= state['generation'] <= 18446744073709551615):
        raise StartupError('invalid maintenance state; startup stopped')
    return state['readOnly']


def database_connection(data):
    db = data / 'data.db'
    if db.is_symlink() or not db.is_file():
        raise StartupError('a regular database file is required')
    return sqlite3.connect(db.resolve().as_uri() + '?mode=ro', uri=True)


def verify(data):
    with closing(database_connection(data)) as conn:
        if conn.execute('PRAGMA quick_check').fetchone() != ('ok',):
            raise StartupError('database integrity check failed')
        names = {row[0] for row in conn.execute('SELECT name FROM _collections')}
        if not {'users','identity_requests','identity_sessions','identity_info'} <= names:
            raise StartupError('database is missing identity schema')
        for name, fields in conn.execute('SELECT name,fields FROM _collections'):
            if name.startswith('_'):
                continue
            if any(field.get('type') == 'file' for field in json.loads(fields)):
                raise StartupError('identity recovery does not permit application file fields')
    if maintenance_state(data):
        auxiliary=data/'auxiliary.db'
        if auxiliary.is_symlink() or not auxiliary.is_file():
            raise StartupError('frozen startup requires existing auxiliary database')
        with closing(sqlite3.connect(auxiliary.resolve().as_uri()+'?mode=ro',uri=True)) as conn:
            if conn.execute('PRAGMA quick_check').fetchone()!=('ok',):
                raise StartupError('auxiliary database integrity check failed')


def app_flags(data):
    return ['--dir=' + str(data), '--migrationsDir=' + str(APP / 'pb_migrations'),
            '--hooksDir=' + str(APP / 'pb_hooks'), '--contextConfig=' + str(APP / 'pocketcontext.json')]


def run_command(args, env=None, timeout=None):
    """Forward termination during preparation; never expose child output/secrets."""
    child = subprocess.Popen(args, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             start_new_session=True)
    def interrupted(signum, frame):
        if child.poll() is None:
            os.killpg(child.pid, signum)
        raise SystemExit(128 + signum)
    previous = {sig: signal.signal(sig, interrupted) for sig in (signal.SIGTERM, signal.SIGINT)}
    try:
        if child.wait(timeout=timeout) != 0:
            raise StartupError('startup command failed; refusing to serve')
    finally:
        try:
            if child.poll() is None:
                os.killpg(child.pid, signal.SIGTERM)
                try:
                    child.wait(timeout=45)
                except subprocess.TimeoutExpired:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait()
        finally:
            for sig, handler in previous.items():
                signal.signal(sig, handler)


def restore_database(data, initialize=False):
    db = data / 'data.db'
    if db.exists() or db.is_symlink():
        if initialize:
            raise StartupError('init requires an empty database directory')
        if not db.is_file() or db.is_symlink():
            raise StartupError('a regular database file is required')
        log('database exists in the volume: no restore')
        return
    if any(data.iterdir()):
        raise StartupError('database missing but local state remains; operator recovery required')
    # A killed/failed restore cannot leave a database that a later start trusts.
    with tempfile.TemporaryDirectory(prefix='.identitycontext-restore-', dir=data.parent) as temp:
        staged = Path(temp)
        command = [LITESTREAM, 'restore', '-config', CONFIG, '-o', str(staged / 'data.db'),
                   '-integrity-check', 'quick']
        if initialize:
            command.append('-if-replica-exists')
        command.append(str(db))
        try:
            run_command(command)
        except StartupError:
            raise StartupError('Litestream restore failed; check replica configuration and availability') from None
        if initialize:
            if (staged / 'data.db').exists():
                raise StartupError('init refused: replica already exists; use normal startup to restore it')
            return
        verify(staged)
        with (staged / 'data.db').open('rb') as restored:
            os.fsync(restored.fileno())
        # Mark before adoption: interrupted recovery must still revoke stale sessions.
        marker=data/'identity-recovery.pending'
        with marker.open('w') as pending:
            pending.write('Recovered identity database requires fail-closed account reset.\n')
            pending.flush();os.fsync(pending.fileno())
        os.replace(staged / 'data.db', db)
        sync_directory(data)
        log('database restored; restored accounts require explicit operator reactivation')
        return True


def prepare(data, initialize=False):
    validate_config()
    frozen = maintenance_state(data)
    pending = data / 'initialization.pending'
    if pending.exists() or pending.is_symlink():
        raise StartupError('incomplete initialization; preserve this directory and recover into a fresh volume')
    if frozen and (initialize or not (data / 'data.db').is_file()):
        raise StartupError('frozen startup requires the existing database; initialization is forbidden')
    data.mkdir(parents=True, exist_ok=True)
    if initialize and any(data.iterdir()):
        raise StartupError('init requires an empty database directory')
    restored = False
    if not frozen:
        restored = restore_database(data, initialize)
    if initialize:
        # A failed/interrupted migrate or provisioning command must not turn into
        # an apparently healthy database on the next default startup.
        with pending.open('x') as marker:
            marker.write('Initialization must complete before normal startup.\n')
            marker.flush()
            os.fsync(marker.fileno())
        sync_directory(data)
        run_command([SERVER, 'migrate', 'up', *app_flags(data)])
    if not restored:
        verify(data)
    if restored:
        # Application record hooks revoke every recovered session and account.
        run_command([SERVER, 'migrate', 'up', *app_flags(data)], timeout=30)
    if frozen:
        log('read-only maintenance state: skipping superuser provisioning')
    elif os.environ.get('IDENTITYCONTEXT_SUPERUSER_EMAIL'):
        run_command([SERVER, 'superuser', 'upsert', *app_flags(data), '--',
                     os.environ['IDENTITYCONTEXT_SUPERUSER_EMAIL'], os.environ['IDENTITYCONTEXT_SUPERUSER_PASSWORD']])
    if initialize:
        pending.unlink()
        sync_directory(data)
        log('database initialized; run normal startup on this volume to begin replication')


def signer_environment(source):
    """Only the signing supervisor/daemon receives the OCI and KMS settings."""
    return {key: value for key, value in source.items()
            if key in SIGNER_ENV or key.startswith(SIGNING_PREFIXES)}


def server_environment(source):
    env = dict(source)
    for key in ('LITESTREAM_ACCESS_KEY_ID', 'LITESTREAM_SECRET_ACCESS_KEY',
                'AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN',
                'IDENTITYCONTEXT_SUPERUSER_PASSWORD'):
        env.pop(key, None)
    for key in list(env):
        if key.startswith(SIGNING_PREFIXES):
            del env[key]
    return env


def start_signer():
    """The supervisor stays a child of this PID after exec and restarts the daemon."""
    return subprocess.Popen(['python3', '-I', SIGNER, 'supervise'], env=signer_environment(os.environ),
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, close_fds=True)


def wait_for_signer(supervisor, deadline, run=subprocess.run, clock=time.monotonic, pause=time.sleep):
    env = {key: value for key, value in os.environ.items() if key in SIGNER_ENV}
    while True:
        if supervisor.poll() is not None:
            raise StartupError('identity signer supervisor exited; refusing to serve')
        try:
            if run(['python3', '-I', '-S', SIGNER, 'client', 'ping'], env=env, stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10).returncode == 0:
                return
        except subprocess.TimeoutExpired:
            pass
        if clock() >= deadline:
            raise StartupError('identity signer did not become ready; refusing to serve')
        pause(0.5)


def stop_signer(supervisor):
    if supervisor.poll() is None:
        supervisor.terminate()
        try:
            supervisor.wait(timeout=10)
        except subprocess.TimeoutExpired:
            supervisor.kill()
            supervisor.wait()


def serve():
    validate_config()
    clock = time.monotonic
    # Start first so SDK import and client setup overlap the initial replica sync.
    ready_by = clock() + SIGNER_READY_SECONDS
    supervisor = start_signer()
    try:
        try:
            run_command([LITESTREAM, 'sync', '-wait', '-timeout', '60', '-socket', SOCKET,
                         str(DATA / 'data.db')], timeout=65)
        except (StartupError, subprocess.TimeoutExpired):
            raise StartupError('initial replica synchronization failed; refusing to serve') from None
        log('initial replica synchronization complete')
        wait_for_signer(supervisor, max(ready_by, clock() + 5))
        log('identity signer ready')
    except BaseException:
        stop_signer(supervisor)
        raise
    env = server_environment(os.environ)
    args = [SERVER, 'serve', '--http=0.0.0.0:80', *app_flags(DATA)]
    origin = env.get('BASE_URL', '').rstrip('/')
    if origin:
        args.append('--origins=' + origin)
    else:
        log('warning: BASE_URL is not set; email links and browser origins are not restricted to the public origin')
    log('starting server on port 80')
    os.execve(SERVER, args, env)


def main(argv=None):
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('start', 'init', 'serve', 'verify'), nargs='?', default='start')
    args = parser.parse_args(argv)
    try:
        validate_config()
        os.chdir(APP)
        if args.mode == 'serve':
            serve()
        elif args.mode == 'verify':
            validate_config()
            verify(DATA)
            log('identity database recovery verified')
        else:
            prepare(DATA, initialize=args.mode == 'init')
            if args.mode == 'start':
                log('starting Litestream, which starts and supervises the server')
                os.execve(LITESTREAM, [LITESTREAM, 'replicate', '-config', CONFIG,
                                      '-exec', SELF + ' serve'], dict(os.environ))
        return 0
    except StartupError as error:
        print('entrypoint: error: ' + str(error), file=sys.stderr)
    except Exception as error:
        # SDK/subprocess errors may contain credentials, URLs or application data.
        print('entrypoint: startup failed (' + type(error).__name__ + '); operator recovery required', file=sys.stderr)
    return 1


if __name__ == '__main__':
    sys.exit(main())
