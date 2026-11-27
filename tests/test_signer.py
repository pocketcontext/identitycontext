import base64
import concurrent.futures
import contextlib
import hashlib
import io
import importlib.util
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock,patch
from cryptography.hazmat.primitives.asymmetric import rsa,padding,utils
from cryptography.hazmat.primitives import hashes,serialization

SIGNER=Path(__file__).resolve().parents[1]/'docker/signer.py'
spec=importlib.util.spec_from_file_location('signer',SIGNER);signer=importlib.util.module_from_spec(spec);spec.loader.exec_module(signer)


class Signing(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.key=rsa.generate_private_key(public_exponent=65537,key_size=3072)
    def setUp(self):
        self.env=patch.dict(os.environ,{'IDENTITYCONTEXT_KMS_KEY_VERSION_ID':'version1','IDENTITYCONTEXT_KMS_KEY_ID':'key1','IDENTITYCONTEXT_KMS_PREVIOUS_KEY_VERSION_IDS':''});self.env.start();self.addCleanup(self.env.stop)
        self.claims={'iss':'https://id.pocketcontext.com','sub':'synthetic','email':'synthetic@pocketcontext.com','email_verified':True,'hd':'pocketcontext.com','aud':'https://wiki.pocketcontext.com','iat':int(time.time()),'nbf':int(time.time()),'exp':int(time.time())+60,'jti':'r'*32}
        self.oci=SimpleNamespace(key_management=SimpleNamespace(models=SimpleNamespace(SignDataDetails=lambda **kwargs:SimpleNamespace(**kwargs))))
    def test_rsa_digest_contract_round_trip(self):
        def sign(details):
            self.assertEqual(details.signing_algorithm,'SHA_256_RSA_PKCS1_V1_5');self.assertEqual(details.message_type,'DIGEST')
            signature=self.key.sign(base64.b64decode(details.message),padding.PKCS1v15(),utils.Prehashed(hashes.SHA256()))
            return SimpleNamespace(data=SimpleNamespace(key_version_id='version1',signature=base64.b64encode(signature).decode()))
        with patch.dict(sys.modules,{'oci':self.oci}):
            for audience in ('https://wiki.pocketcontext.com','https://notify.pocketcontext.com','https://tasks.pocketcontext.com','https://crm.pocketcontext.com','https://vault.pocketcontext.com'):
                jwt=signer.sign({**self.claims,'aud':audience},SimpleNamespace(sign=sign))
                header,payload,signature=jwt.split('.')
                self.key.public_key().verify(base64.urlsafe_b64decode(signature+'='*(-len(signature)%4)),(header+'.'+payload).encode(),padding.PKCS1v15(),hashes.SHA256())
                self.assertEqual(json.loads(base64.urlsafe_b64decode(payload+'='*(-len(payload)%4)))['aud'],audience)
        header,payload,signature=jwt.split('.')
        self.key.public_key().verify(base64.urlsafe_b64decode(signature+'='*(-len(signature)%4)),(header+'.'+payload).encode(),padding.PKCS1v15(),hashes.SHA256())
        self.assertEqual(json.loads(base64.urlsafe_b64decode(header+'='*(-len(header)%4)))['kid'],'version1')
    def test_rejects_bad_claims_before_signing(self):
        crypto=Mock()
        for changes in ({'aud':'https://evil.example'},{'email_verified':'true'},{'exp':self.claims['iat']+61},{'iat':self.claims['iat']-100},{'hd':'evil.example'}):
            with patch.dict(sys.modules,{'oci':self.oci}),self.assertRaises(ValueError):signer.sign({**self.claims,**changes},crypto)
        crypto.sign.assert_not_called()
    def test_rotation_publishes_only_configured_public_keys(self):
        pem=self.key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        management=Mock();management.get_key_version.return_value=SimpleNamespace(data=SimpleNamespace(public_key=pem))
        with patch.dict(os.environ,{'IDENTITYCONTEXT_KMS_PREVIOUS_KEY_VERSION_IDS':'version0'}):result=signer.jwks(management)
        self.assertEqual([key['kid'] for key in result['keys']],['version1','version0'])
        self.assertEqual(int.from_bytes(base64.urlsafe_b64decode(result['keys'][0]['e']+'=='),'big'),65537)
        self.assertNotIn('PRIVATE',json.dumps(result))
    def test_wrong_key_version_fails_closed(self):
        crypto=Mock();crypto.sign.return_value=SimpleNamespace(data=SimpleNamespace(key_version_id='wrong',signature='bad'))
        with patch.dict(sys.modules,{'oci':self.oci}),self.assertRaises(ValueError):signer.sign(self.claims,crypto)


class Daemon(unittest.TestCase):
    """The persistent daemon over its real Unix socket, with only OCI mocked."""
    @classmethod
    def setUpClass(cls):cls.key=rsa.generate_private_key(public_exponent=65537,key_size=3072)
    def setUp(self):
        self.env=patch.dict(os.environ,{'IDENTITYCONTEXT_KMS_KEY_VERSION_ID':'version1','IDENTITYCONTEXT_KMS_KEY_ID':'key1'});self.env.start();self.addCleanup(self.env.stop)
        self.modules=patch.dict(sys.modules,{'oci':SimpleNamespace(key_management=SimpleNamespace(models=SimpleNamespace(SignDataDetails=lambda **kwargs:SimpleNamespace(**kwargs))))});self.modules.start();self.addCleanup(self.modules.stop)
        self.directory=tempfile.mkdtemp(prefix='idsg-',dir='/tmp' if os.path.isdir('/tmp') else None);self.addCleanup(shutil.rmtree,self.directory,True)
        self.path=os.path.join(self.directory,'run','signer.sock')
        quiet=patch.object(signer,'log');quiet.start();self.addCleanup(quiet.stop)
        now=int(time.time())
        self.claims={'iss':'https://id.pocketcontext.com','sub':'synthetic','email':'synthetic@pocketcontext.com','email_verified':True,'hd':'pocketcontext.com','aud':'https://notify.pocketcontext.com','iat':now,'nbf':now,'exp':now+60,'jti':'r'*32}
    def crypto(self,gate=None):
        calls=[]
        def sign(details):
            calls.append(details)
            if gate is not None:gate.wait(10)
            signature=self.key.sign(base64.b64decode(details.message),padding.PKCS1v15(),utils.Prehashed(hashes.SHA256()))
            return SimpleNamespace(data=SimpleNamespace(key_version_id='version1',signature=base64.b64encode(signature).decode()))
        return SimpleNamespace(sign=sign,calls=calls)
    def start(self,crypto,management=None,abort=None):
        daemon=signer.Daemon(self.path,crypto,management or Mock())
        if abort:daemon.abort=abort
        daemon.bind();thread=threading.Thread(target=daemon.serve,daemon=True);thread.start()
        self.addCleanup(daemon.close)
        return daemon
    def sign(self,claims=None,deadline=None):
        return signer.request(b'S',json.dumps(claims or self.claims).encode(),self.path,deadline)
    def test_clients_are_built_once_and_reused_across_requests(self):
        pool=[self.crypto(),self.crypto()];factory=Mock(return_value=(pool,Mock()))
        with patch.object(signer,'clients',factory),patch.object(signer.Daemon,'serve'),patch.object(signer.Daemon,'bind'),patch.object(signer,'quiet'),patch.object(signer.signal,'signal'):
            signer.run_daemon()
        factory.assert_called_once_with()
        self.start(pool)
        for _ in range(6):
            header,payload,signature=self.sign().decode().split('.')
            self.key.public_key().verify(base64.urlsafe_b64decode(signature+'='*(-len(signature)%4)),(header+'.'+payload).encode(),padding.PKCS1v15(),hashes.SHA256())
        self.assertEqual(sum(len(client.calls) for client in pool),6)
    def test_socket_is_private(self):
        self.start([self.crypto()])
        self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(self.path)).st_mode),0o700)
        self.assertEqual(stat.S_IMODE(os.lstat(self.path).st_mode),0o600)
        self.assertTrue(stat.S_ISSOCK(os.lstat(self.path).st_mode))
        self.assertEqual(signer.request(b'P',b'',self.path),b'ready')
    def test_unsafe_socket_directory_is_refused(self):
        os.makedirs(os.path.dirname(self.path),mode=0o755);os.chmod(os.path.dirname(self.path),0o755)
        with self.assertRaises(ValueError):signer.Daemon(self.path,[],Mock()).bind()
        with self.assertRaises(ValueError):signer.request(b'P',b'',self.path)
    def test_daemon_validation_rejects_bad_claims(self):
        crypto=self.crypto();self.start([crypto])
        for changes in ({'aud':'https://evil.example'},{'email':'x@evil.example'},{'iss':'https://evil.example'},{'exp':self.claims['iat']+61},{'iat':self.claims['iat']-100},{'nbf':self.claims['iat']+1},{'email_verified':1},{'extra':True}):
            with self.assertRaises(ValueError):self.sign({**self.claims,**changes})
        with self.assertRaises(ValueError):signer.request(b'S',b'not json',self.path)
        with self.assertRaises(ValueError):signer.request(b'X',b'',self.path)
        self.assertEqual(crypto.calls,[])
        self.assertEqual(self.sign().count(b'.'),2)
    def test_oversized_request_is_rejected(self):
        self.start([self.crypto()])
        with self.assertRaises(ValueError):signer.request(b'S',b'x'*(signer.MAX_REQUEST+1),self.path)
        with socket.socket(socket.AF_UNIX) as raw:
            raw.connect(self.path);raw.sendall(struct.pack('>cI',b'S',signer.MAX_REQUEST+1))
            self.assertEqual(raw.recv(5),signer.FAIL+struct.pack('>I',0))
    def test_bounded_concurrency_queues_then_fails_closed(self):
        gate=threading.Event();pool=[self.crypto(gate),self.crypto(gate)]
        self.start(pool)
        with patch.object(signer,'QUEUE_WAIT',0.3),concurrent.futures.ThreadPoolExecutor(4) as executor:
            busy=[executor.submit(self.sign) for _ in range(2)]
            while sum(len(client.calls) for client in pool)<2:time.sleep(.01)
            began=time.monotonic()
            with self.assertRaises(ValueError):self.sign()
            self.assertLess(time.monotonic()-began,2)
            queued=executor.submit(self.sign);time.sleep(.1);gate.set()
            for future in busy+[queued]:self.assertEqual(future.result(5).count(b'.'),2)
        self.assertEqual(sum(len(client.calls) for client in pool),3)
    def test_excess_connections_are_closed_immediately(self):
        gate=threading.Event();self.addCleanup(gate.set)
        with patch.object(signer,'MAX_CONNECTIONS',1):
            self.start([self.crypto(gate)])
            with concurrent.futures.ThreadPoolExecutor(1) as executor:
                busy=executor.submit(self.sign)
                time.sleep(.2)
                with self.assertRaises((ValueError,ConnectionError,OSError)):self.sign(deadline=2)
                gate.set();self.assertEqual(busy.result(5).count(b'.'),2)
    def test_client_deadline_bounds_a_hung_kms_call_and_watchdog_restarts(self):
        gate=threading.Event();self.addCleanup(gate.set);aborted=threading.Event()
        with patch.object(signer,'OPERATION_LIMIT',0.5):
            self.start([self.crypto(gate)],abort=aborted.set)
            began=time.monotonic()
            with self.assertRaises((TimeoutError,OSError)):self.sign(deadline=0.6)
            self.assertLess(time.monotonic()-began,1.5)
            self.assertTrue(aborted.wait(3))
    def test_client_fails_closed_without_daemon(self):
        with patch.object(signer,'CONNECT_WAIT',0.3):
            os.makedirs(os.path.dirname(self.path),mode=0o700)
            began=time.monotonic()
            with self.assertRaises(OSError):signer.request(b'P',b'',self.path)
            self.assertLess(time.monotonic()-began,2)
            with patch.object(signer.sys,'stdin',SimpleNamespace(buffer=io.BytesIO(json.dumps(self.claims).encode()))),patch.dict(os.environ,{'IDENTITYCONTEXT_SIGNER_SOCKET':self.path}),contextlib.redirect_stderr(io.StringIO()) as stderr,contextlib.redirect_stdout(io.StringIO()) as stdout:
                self.assertEqual(signer.main(['client','sign']),1)
            self.assertEqual(stderr.getvalue(),'Identity signing operation failed.\n');self.assertEqual(stdout.getvalue(),'')
    def test_client_does_not_import_oci(self):
        trap=os.path.join(self.directory,'trap');os.mkdir(trap)
        Path(trap,'oci.py').write_text('raise SystemExit("oci imported")\n')
        result=subprocess.run([sys.executable,'-I','-S','-c','import runpy,sys;sys.path.insert(0,sys.argv[2]);sys.argv=[sys.argv[1],"client","ping"];runpy.run_path(sys.argv[0],run_name="__main__")',str(SIGNER),trap],env={'IDENTITYCONTEXT_SIGNER_SOCKET':self.path,'PATH':os.environ.get('PATH','')},capture_output=True,text=True,timeout=30)
        self.assertEqual((result.returncode,result.stderr),(1,'Identity signing operation failed.\n'))
    def test_daemon_jwks_over_socket(self):
        pem=self.key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        management=Mock();management.get_key_version.return_value=SimpleNamespace(data=SimpleNamespace(public_key=pem))
        self.start([self.crypto()],management)
        self.assertEqual([key['kid'] for key in json.loads(signer.request(b'J',b'',self.path))['keys']],['version1'])
    def test_supervisor_restarts_a_crashed_daemon_with_backoff(self):
        marker=os.path.join(self.directory,'starts');stop=threading.Event()
        command=[sys.executable,'-I','-c','import sys;open(sys.argv[1],"a").write("x")',marker]
        with patch.object(signer,'RESTART_BACKOFF',0.05),patch.object(signer,'log'):
            thread=threading.Thread(target=signer.supervise,args=(command,stop.is_set));thread.start()
            deadline=time.monotonic()+10
            while time.monotonic()<deadline and (not os.path.exists(marker) or len(Path(marker).read_text())<3):time.sleep(.05)
            stop.set();thread.join(10)
        self.assertFalse(thread.is_alive());self.assertGreaterEqual(len(Path(marker).read_text()),3)
    def test_supervisor_stops_its_daemon(self):
        stop=threading.Event();command=[sys.executable,'-I','-c','import time;time.sleep(60)']
        processes=[];original=subprocess.Popen
        def spawn(*args,**kwargs):processes.append(original(*args,**kwargs));return processes[-1]
        with patch.object(signer.subprocess,'Popen',spawn):
            thread=threading.Thread(target=signer.supervise,args=(command,stop.is_set));thread.start()
            while not processes:time.sleep(.05)
            stop.set();thread.join(10)
        self.assertIsNotNone(processes[0].poll())
    def test_stale_connection_retry_is_single_and_fast_only(self):
        class ServiceError(Exception):pass
        client=Mock();client.sign.side_effect=[ConnectionError(),'signed']
        self.assertEqual(signer.RetryStale(client,ServiceError).sign('details'),'signed')
        client=Mock();client.sign.side_effect=ServiceError()
        with self.assertRaises(ServiceError):signer.RetryStale(client,ServiceError).sign('details')
        self.assertEqual(client.sign.call_count,1)
        client=Mock();client.sign.side_effect=[ConnectionError(),ConnectionError()]
        with self.assertRaises(ConnectionError):signer.RetryStale(client,ServiceError).sign('details')
        self.assertEqual(client.sign.call_count,2)
        clock=iter([0,signer.STALE_RETRY_WINDOW+1])
        client=Mock();client.sign.side_effect=TimeoutError()
        with patch.object(signer.time,'monotonic',lambda:next(clock)),self.assertRaises(TimeoutError):signer.RetryStale(client,ServiceError).sign('details')
        self.assertEqual(client.sign.call_count,1)

if __name__=='__main__':unittest.main()
