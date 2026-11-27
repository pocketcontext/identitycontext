#!/usr/bin/env python3
"""OCI HSM signing boundary with a persistent daemon; fixed error messages only.

Modes:
  supervise          start the daemon and restart it if it exits (container entrypoint)
  daemon             import the OCI SDK once, keep KMS clients and connections alive,
                     and serve a private Unix-domain socket
  client sign|jwks|ping
                     standard-library client used by the PocketBase hooks; it never
                     imports the OCI SDK and needs no signing credentials

Claim validation happens inside the daemon, immediately before every HSM call.
The module imports only the standard library at top level so the client stays fast.
"""
import base64
import hashlib
import json
import os
import queue
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time

PREFIX = 'IDENTITYCONTEXT_'
SOCKET = '/run/identitycontext-signer/signer.sock'
MAX_REQUEST = 8192
MAX_RESPONSE = 65536
# Concurrent HSM calls; each uses its own KMS client and kept-alive connection.
KMS_CONCURRENCY = 3
# A request waits at most this long for a free KMS client before failing closed.
QUEUE_WAIT = 4.0
# Accepted connections in flight, including queued ones; excess are closed at once.
MAX_CONNECTIONS = 16
REQUEST_READ_TIMEOUT = 2.0
# Client deadline for one complete operation, including connecting and queueing.
CLIENT_DEADLINE = 20.0
# Clients retry connecting this long so a supervised daemon restart is tolerated.
CONNECT_WAIT = 3.0
# A KMS call running longer than this means the SDK bound failed; the daemon exits
# and the supervisor restarts it. Requests still fail closed at CLIENT_DEADLINE.
OPERATION_LIMIT = 25.0
# A failed first KMS call is retried once only when it failed this quickly, which
# covers a kept-alive connection closed by the server, never a slow outage.
STALE_RETRY_WINDOW = 2.0
RESTART_BACKOFF = 1.0
RESTART_BACKOFF_MAX = 10.0
OK, FAIL = b'\x00', b'\x01'
JWT_CHARS = frozenset('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.')


def env(name):
    value = os.environ.get(PREFIX + name, '')
    if not value:
        raise ValueError('incomplete signing configuration')
    return value


def socket_path():
    return os.environ.get(PREFIX + 'SIGNER_SOCKET', '') or SOCKET


def log(message):
    try:
        print('signer: ' + message, file=sys.stderr, flush=True)
    except Exception:
        pass


def b64(value):
    return base64.urlsafe_b64encode(value).decode().rstrip('=')


def integer(value):
    return b64(value.to_bytes((value.bit_length() + 7) // 8, 'big'))


class RetryStale:
    """Retry one fast transport failure on a reused connection; never a KMS answer."""

    def __init__(self, client, service_error):
        self.client, self.service_error = client, service_error

    def sign(self, details):
        started = time.monotonic()
        try:
            return self.client.sign(details)
        except self.service_error:
            raise
        except Exception:
            if time.monotonic() - started > STALE_RETRY_WINDOW:
                raise
        return self.client.sign(details)


def clients():
    import oci
    config = {'tenancy': env('OCI_TENANCY_ID'), 'user': env('OCI_USER_ID'),
              'fingerprint': env('OCI_FINGERPRINT'), 'region': env('OCI_REGION'),
              'key_content': env('OCI_PRIVATE_KEY')}
    kwargs = {'timeout': (5, 10), 'retry_strategy': oci.retry.NoneRetryStrategy()}
    from urllib.parse import urlsplit
    for key in ('KMS_CRYPTO_ENDPOINT', 'KMS_MANAGEMENT_ENDPOINT'):
        url = urlsplit(env(key))
        if url.scheme != 'https' or not url.hostname or not url.hostname.endswith('.oraclecloud.com') or url.username or url.password or url.query or url.fragment:
            raise ValueError('invalid KMS endpoint')
    env('KMS_KEY_ID')
    env('KMS_KEY_VERSION_ID')
    crypto = [RetryStale(oci.key_management.KmsCryptoClient(config, service_endpoint=env('KMS_CRYPTO_ENDPOINT'), **kwargs),
                         oci.exceptions.ServiceError) for _ in range(KMS_CONCURRENCY)]
    return crypto, oci.key_management.KmsManagementClient(config, service_endpoint=env('KMS_MANAGEMENT_ENDPOINT'), **kwargs)


def jwks(management):
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
    versions = [env('KMS_KEY_VERSION_ID')]
    versions.extend(x for x in os.environ.get(PREFIX + 'KMS_PREVIOUS_KEY_VERSION_IDS', '').split(',') if x)
    if len(set(versions)) != len(versions) or len(versions) > 5:
        raise ValueError('invalid key versions')
    keys = []
    for version in versions:
        public = management.get_key_version(env('KMS_KEY_ID'), version).data.public_key
        key = load_pem_public_key(public.encode())
        if not isinstance(key, RSAPublicKey) or key.key_size < 3072:
            raise ValueError('invalid verification key')
        numbers = key.public_numbers()
        keys.append({'kty': 'RSA', 'use': 'sig', 'alg': 'RS256', 'kid': version,
                     'n': integer(numbers.n), 'e': integer(numbers.e)})
    return {'keys': keys}


def sign(claims, crypto):
    import oci
    expected = {'iss', 'sub', 'email', 'email_verified', 'hd', 'aud', 'iat', 'nbf', 'exp', 'jti'}
    if (not isinstance(claims, dict) or set(claims) != expected or claims['iss'] != 'https://id.pocketcontext.com'
            or claims['aud'] not in ('https://wiki.pocketcontext.com', 'https://notify.pocketcontext.com',
                 'https://tasks.pocketcontext.com', 'https://crm.pocketcontext.com', 'https://vault.pocketcontext.com')
            or claims['email_verified'] is not True or claims['hd'] != 'pocketcontext.com'
            or not isinstance(claims['email'], str) or not claims['email'].endswith('@pocketcontext.com')
            or any(type(claims[k]) is not int for k in ('iat', 'nbf', 'exp'))
            or not 0 < claims['exp'] - claims['iat'] <= 60 or abs(time.time() - claims['iat']) > 10
            or claims['nbf'] != claims['iat']):
        raise ValueError('invalid signing payload')
    header = {'alg': 'RS256', 'typ': 'JWT', 'kid': env('KMS_KEY_VERSION_ID')}
    message = (b64(json.dumps(header, separators=(',', ':')).encode()) + '.' +
               b64(json.dumps(claims, separators=(',', ':')).encode())).encode()
    response = crypto.sign(oci.key_management.models.SignDataDetails(
        key_id=env('KMS_KEY_ID'), key_version_id=env('KMS_KEY_VERSION_ID'),
        signing_algorithm='SHA_256_RSA_PKCS1_V1_5', message_type='DIGEST',
        message=base64.b64encode(hashlib.sha256(message).digest()).decode())).data
    if response.key_version_id != env('KMS_KEY_VERSION_ID'):
        raise ValueError('unexpected signing key version')
    signature = base64.b64decode(response.signature, validate=True)
    if len(signature) != 384:
        raise ValueError('unexpected signature length')
    return message.decode() + '.' + b64(signature)


def private_directory(path, create=False):
    """The socket directory must be a real 0700 directory owned by this user."""
    directory = os.path.dirname(path)
    if create:
        os.makedirs(directory, mode=0o700, exist_ok=True)
    info = os.lstat(directory)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError('unsafe signer socket directory')


def receive(connection, size, deadline=None):
    data = b''
    while len(data) < size:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError()
            connection.settimeout(remaining)
        chunk = connection.recv(size - len(data))
        if not chunk:
            raise ConnectionError()
        data += chunk
    return data


def peer_allowed(connection):
    option = getattr(socket, 'SO_PEERCRED', None)
    if option is None:
        # Not Linux (local development): the 0700 directory and 0600 socket still apply.
        return True
    _, uid, _ = struct.unpack('3i', connection.getsockopt(socket.SOL_SOCKET, option, struct.calcsize('3i')))
    return uid == os.getuid()


class Daemon:
    def __init__(self, path, crypto, management):
        self.path = path
        self.pool = queue.Queue()
        for client in crypto:
            self.pool.put(client)
        self.management = management
        self.management_lock = threading.Lock()
        self.connections = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self.inflight = {}
        self.inflight_lock = threading.Lock()
        self.listener = None
        self.closed = threading.Event()

    def abort(self):
        os._exit(70)

    def bind(self):
        private_directory(self.path, create=True)
        try:
            info = os.lstat(self.path)
        except FileNotFoundError:
            pass
        else:
            if not stat.S_ISSOCK(info.st_mode):
                raise ValueError('unexpected file at signer socket path')
            os.unlink(self.path)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        previous = os.umask(0o177)
        try:
            listener.bind(self.path)
        finally:
            os.umask(previous)
        os.chmod(self.path, 0o600)
        listener.listen(MAX_CONNECTIONS)
        self.listener = listener

    def watchdog(self):
        while not self.closed.wait(1):
            with self.inflight_lock:
                oldest = min(self.inflight.values(), default=None)
            if oldest is not None and time.monotonic() - oldest > OPERATION_LIMIT:
                log('KMS operation exceeded its bound; restarting signer')
                self.abort()

    def track(self, operation):
        token = object()
        with self.inflight_lock:
            self.inflight[token] = time.monotonic()
        try:
            return operation()
        finally:
            with self.inflight_lock:
                del self.inflight[token]

    def operate(self, op, body):
        if op == b'P' and not body:
            return b'ready'
        if op == b'S':
            claims = json.loads(body)
            try:
                crypto = self.pool.get(timeout=QUEUE_WAIT)
            except queue.Empty:
                raise ValueError('signing capacity exceeded') from None
            try:
                return self.track(lambda: sign(claims, crypto)).encode()
            finally:
                self.pool.put(crypto)
        if op == b'J' and not body:
            if not self.management_lock.acquire(timeout=QUEUE_WAIT):
                raise ValueError('signing capacity exceeded')
            try:
                return json.dumps(self.track(lambda: jwks(self.management))).encode()
            finally:
                self.management_lock.release()
        raise ValueError('unsupported operation')

    def handle(self, connection):
        try:
            with connection:
                connection.settimeout(REQUEST_READ_TIMEOUT)
                if not peer_allowed(connection):
                    return
                status, body = FAIL, b''
                try:
                    deadline = time.monotonic() + REQUEST_READ_TIMEOUT
                    op, size = struct.unpack('>cI', receive(connection, 5, deadline))
                    if size > MAX_REQUEST:
                        raise ValueError('oversized request')
                    body = self.operate(op, receive(connection, size, deadline))
                    if len(body) > MAX_RESPONSE:
                        raise ValueError('oversized response')
                    status = OK
                except Exception:
                    body = b''
                    log('operation failed')
                connection.settimeout(REQUEST_READ_TIMEOUT)
                connection.sendall(status + struct.pack('>I', len(body)) + body)
        except Exception:
            pass
        finally:
            self.connections.release()

    def serve(self):
        threading.Thread(target=self.watchdog, daemon=True).start()
        while not self.closed.is_set():
            try:
                connection, _ = self.listener.accept()
            except OSError:
                if self.closed.is_set():
                    return
                time.sleep(0.05)
                continue
            if not self.connections.acquire(blocking=False):
                connection.close()
                continue
            try:
                threading.Thread(target=self.handle, args=(connection,), daemon=True).start()
            except Exception:
                connection.close()
                self.connections.release()

    def close(self):
        self.closed.set()
        if self.listener is not None:
            try:
                self.listener.close()
            finally:
                try:
                    os.unlink(self.path)
                except OSError:
                    pass


def quiet():
    # SDK log records, warnings and thread tracebacks may contain request details.
    import logging
    import warnings
    logging.disable(logging.CRITICAL)
    warnings.simplefilter('ignore')
    threading.excepthook = lambda args: None


def run_daemon():
    quiet()
    crypto, management = clients()
    daemon = Daemon(socket_path(), crypto, management)

    def stop(*_):
        daemon.close()
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    daemon.bind()
    log('ready')
    daemon.serve()
    return 0


def request(op, body=b'', path=None, deadline=None):
    """Send one bounded request; return the response body or raise."""
    path = path or socket_path()
    end = time.monotonic() + (CLIENT_DEADLINE if deadline is None else deadline)
    connect_end = min(end, time.monotonic() + CONNECT_WAIT)
    if len(body) > MAX_REQUEST:
        raise ValueError('oversized request')
    while True:
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            private_directory(path)
            if not stat.S_ISSOCK(os.lstat(path).st_mode):
                raise ValueError('unexpected signer socket')
            connection.settimeout(max(0.01, end - time.monotonic()))
            connection.connect(path)
            break
        except (FileNotFoundError, ConnectionRefusedError):
            connection.close()
            if time.monotonic() + 0.1 >= connect_end:
                raise
            time.sleep(0.1)
        except BaseException:
            connection.close()
            raise
    with connection:
        connection.settimeout(max(0.01, end - time.monotonic()))
        connection.sendall(struct.pack('>cI', op, len(body)) + body)
        status, size = struct.unpack('>cI', receive(connection, 5, end))
        if status != OK or size > MAX_RESPONSE:
            raise ValueError('signing operation failed')
        return receive(connection, size, end)


def run_client(operation):
    def timeout(*_):
        raise TimeoutError()
    signal.signal(signal.SIGALRM, timeout)
    signal.alarm(int(CLIENT_DEADLINE) + 1)
    try:
        if operation == 'sign':
            data = sys.stdin.buffer.read(MAX_REQUEST + 1)
            if len(data) > MAX_REQUEST:
                raise ValueError()
            result = request(b'S', data).decode('ascii')
            if result.count('.') != 2 or not set(result) <= JWT_CHARS:
                raise ValueError()
        elif operation == 'jwks':
            result = request(b'J').decode()
            if not isinstance(json.loads(result).get('keys'), list):
                raise ValueError()
        elif operation == 'ping':
            if request(b'P', deadline=CONNECT_WAIT + REQUEST_READ_TIMEOUT) != b'ready':
                raise ValueError()
            result = 'ready'
        else:
            raise ValueError()
        print(result)
        return 0
    finally:
        signal.alarm(0)


def supervise(command=None, stop=None):
    """Run the daemon and restart it with bounded backoff; exit with the parent."""
    command = command or [sys.executable, '-I', os.path.abspath(sys.argv[0]), 'daemon']
    parent = os.getppid()
    stopping = threading.Event()
    if stop is None:
        def handler(*_):
            stopping.set()
        signal.signal(signal.SIGTERM, handler)
        signal.signal(signal.SIGINT, handler)
        stop = stopping.is_set

    def done():
        return stop() or os.getppid() != parent
    backoff = RESTART_BACKOFF
    while not done():
        started = time.monotonic()
        child = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        try:
            while child.poll() is None and not done():
                try:
                    child.wait(timeout=0.5)
                except subprocess.TimeoutExpired:
                    pass
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
        if done():
            break
        if time.monotonic() - started > 60:
            backoff = RESTART_BACKOFF
        log('daemon exited; restarting')
        wake = time.monotonic() + backoff
        while time.monotonic() < wake and not done():
            time.sleep(min(0.2, backoff))
        backoff = min(backoff * 2, RESTART_BACKOFF_MAX)
    return 0


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    try:
        if argv == ['daemon']:
            return run_daemon()
        if argv == ['supervise']:
            return supervise()
        if len(argv) == 2 and argv[0] == 'client':
            return run_client(argv[1])
        raise ValueError()
    except Exception:
        print('Identity signing operation failed.', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
