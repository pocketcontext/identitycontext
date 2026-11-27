import importlib.util
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock,patch
spec=importlib.util.spec_from_file_location('entrypoint',Path(__file__).resolve().parents[1]/'docker/entrypoint.py');entry=importlib.util.module_from_spec(spec);spec.loader.exec_module(entry)

class Entrypoint(unittest.TestCase):
    def test_no_empty_replica_implicit_initialization(self):
        with tempfile.TemporaryDirectory() as temp:
            data=Path(temp)/'pb_data';data.mkdir()
            with patch.object(entry,'run_command') as run,patch.object(entry,'verify',side_effect=entry.StartupError('missing database')):
                with self.assertRaises(entry.StartupError):entry.restore_database(data)
            args=run.call_args.args[0]
            self.assertNotIn('-if-replica-exists',args)
            self.assertFalse((data/'data.db').exists())
    def test_partial_state_blocks_automatic_restore(self):
        with tempfile.TemporaryDirectory() as temp:
            data=Path(temp);(data/'identity-recovery.pending').write_text('pending')
            with patch.object(entry,'run_command') as run,self.assertRaises(entry.StartupError):entry.restore_database(data)
            run.assert_not_called()
    def test_init_refuses_an_existing_replica(self):
        with tempfile.TemporaryDirectory() as temp:
            data=Path(temp)/'pb_data';data.mkdir()
            def restore(args):Path(args[args.index('-o')+1]).write_bytes(b'synthetic')
            with patch.object(entry,'run_command',side_effect=restore),self.assertRaises(entry.StartupError):entry.restore_database(data,initialize=True)
            self.assertFalse((data/'data.db').exists())
    def test_recovery_marker_precedes_restored_database_adoption(self):
        with tempfile.TemporaryDirectory() as temp:
            data=Path(temp)/'pb_data';data.mkdir()
            def restore(args):Path(args[args.index('-o')+1]).write_bytes(b'synthetic')
            with patch.object(entry,'run_command',side_effect=restore),patch.object(entry,'verify'):
                self.assertTrue(entry.restore_database(data))
            self.assertTrue((data/'identity-recovery.pending').is_file())
            self.assertEqual((data/'data.db').read_bytes(),b'synthetic')
    def test_signing_credentials_reach_only_the_signer(self):
        source={'PATH':'/opt/identity/bin:/usr/bin','BASE_URL':'https://id.pocketcontext.com','IDENTITYCONTEXT_OCI_PRIVATE_KEY':'synthetic','IDENTITYCONTEXT_KMS_KEY_ID':'synthetic','IDENTITYCONTEXT_GOOGLE_CLIENT_SECRET':'synthetic','LITESTREAM_SECRET_ACCESS_KEY':'synthetic','IDENTITYCONTEXT_SUPERUSER_PASSWORD':'synthetic','IDENTITYCONTEXT_SIGNER_SOCKET':'/run/x/s.sock'}
        signer=entry.signer_environment(source);server=entry.server_environment(source)
        self.assertEqual(set(signer),{'PATH','IDENTITYCONTEXT_OCI_PRIVATE_KEY','IDENTITYCONTEXT_KMS_KEY_ID','IDENTITYCONTEXT_SIGNER_SOCKET'})
        self.assertFalse({key for key in server if key.startswith(('IDENTITYCONTEXT_OCI_','IDENTITYCONTEXT_KMS_','LITESTREAM_SECRET'))})
        self.assertNotIn('IDENTITYCONTEXT_SUPERUSER_PASSWORD',server)
        self.assertEqual(server['IDENTITYCONTEXT_GOOGLE_CLIENT_SECRET'],'synthetic')
        self.assertEqual(server['IDENTITYCONTEXT_SIGNER_SOCKET'],'/run/x/s.sock')
    def test_signer_readiness_is_bounded_and_fails_closed(self):
        running=SimpleNamespace(poll=lambda:None)
        ready=Mock(side_effect=[SimpleNamespace(returncode=1),SimpleNamespace(returncode=0)])
        entry.wait_for_signer(running,deadline=10,run=ready,clock=lambda:0,pause=lambda _:None)
        self.assertEqual(ready.call_count,2)
        self.assertEqual(ready.call_args.args[0][-2:],['client','ping'])
        clock=iter(range(100))
        with self.assertRaises(entry.StartupError):
            entry.wait_for_signer(running,deadline=5,run=Mock(return_value=SimpleNamespace(returncode=1)),clock=lambda:next(clock),pause=lambda _:None)
        with self.assertRaises(entry.StartupError):
            entry.wait_for_signer(SimpleNamespace(poll=lambda:1),deadline=5,run=Mock(),clock=lambda:0,pause=lambda _:None)
    def test_signer_starts_before_sync_and_stops_on_failure(self):
        supervisor=Mock();supervisor.poll.return_value=None
        order=[]
        with patch.object(entry,'validate_config'),patch.object(entry,'start_signer',side_effect=lambda:order.append('signer') or supervisor),\
             patch.object(entry,'run_command',side_effect=lambda *a,**k:order.append('sync') or (_ for _ in ()).throw(entry.StartupError('x'))),\
             patch.object(entry.os,'execve') as execve,self.assertRaises(entry.StartupError):
            entry.serve()
        self.assertEqual(order,['signer','sync']);supervisor.terminate.assert_called_once_with();execve.assert_not_called()
    def test_server_starts_after_signer_ready_without_signing_credentials(self):
        supervisor=Mock();supervisor.poll.return_value=None
        with patch.dict(entry.os.environ,{'IDENTITYCONTEXT_OCI_PRIVATE_KEY':'synthetic','BASE_URL':'https://id.pocketcontext.com'}),\
             patch.object(entry,'validate_config'),patch.object(entry,'start_signer',return_value=supervisor),patch.object(entry,'run_command'),\
             patch.object(entry,'wait_for_signer') as wait,patch.object(entry,'log'),patch.object(entry.os,'execve') as execve:
            entry.serve()
        wait.assert_called_once();self.assertNotIn('IDENTITYCONTEXT_OCI_PRIVATE_KEY',execve.call_args.args[2])
        supervisor.terminate.assert_not_called()

if __name__=='__main__':unittest.main()
