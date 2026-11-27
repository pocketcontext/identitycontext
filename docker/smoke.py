#!/usr/bin/env python3
"""Synthetic isolated container startup, one-writer persistence and recovery gates."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import time
import urllib.error
import urllib.request

ROOT=Path(__file__).resolve().parents[1]
PROBE='''import json,os
found={}
for pid in filter(str.isdigit,os.listdir('/proc')):
    try:
        cmd=open('/proc/'+pid+'/cmdline','rb').read().rstrip(b'\\0').split(b'\\0');keys={line.split(b'=',1)[0] for line in open('/proc/'+pid+'/environ','rb').read().split(b'\\0') if line}
    except OSError:continue
    role='server' if cmd[0].endswith(b'pocketcontext') and b'serve' in cmd else 'signer' if cmd[-1]==b'daemon' and cmd[-2].endswith(b'signer.py') else None
    if role:
        found[role]=True;found[role+'_signing']=b'IDENTITYCONTEXT_OCI_PRIVATE_KEY' in keys
        if role=='signer':found['signer_replica']=b'LITESTREAM_SECRET_ACCESS_KEY' in keys
print(json.dumps(found))'''


def command(*args,env=None,check=True,timeout=180):
    result=subprocess.run(['docker',*args],env={**os.environ,**(env or {})},capture_output=True,text=True,timeout=timeout)
    if check and result.returncode:
        raise RuntimeError('Docker '+args[0]+' failed; synthetic fixture output withheld')
    return result


def http(url,path,body=None,token=None,method=None,expected=200):
    req=urllib.request.Request(url+path,data=None if body is None else json.dumps(body).encode(),headers={'Content-Type':'application/json',**({'Authorization':token} if token else {})},method=method)
    try:response=urllib.request.urlopen(req,timeout=15)
    except urllib.error.HTTPError as error:response=error
    if response.status!=expected:raise AssertionError('Unexpected HTTP status for '+path+': '+str(response.status))
    raw=response.read()
    try:return json.loads(raw)
    except ValueError:return raw.decode()


def url(name,port):
    value=command('port',name,str(port)).stdout.strip().splitlines()[0]
    return 'http://'+value


def ready(name,port=80,path='/up'):
    address=url(name,port)
    for _ in range(120):
        try:
            http(address,path);return address
        except (OSError,AssertionError):time.sleep(1)
    raise RuntimeError('Synthetic container did not become ready within120 seconds')


def main():
    parser=argparse.ArgumentParser();parser.add_argument('mode',choices=['config','smoke','restore']);parser.add_argument('--image',required=True);parser.add_argument('--minio-image',default='identitycontext-minio-fixture:9e49d5e-7394ce0');args=parser.parse_args()
    if args.mode=='config':
        result=command('run','--rm',args.image,check=False)
        assert result.returncode!=0 and 'missing required replica configuration' in result.stderr
        print('PASS: missing replica configuration fails closed');return
    if command('image','inspect',args.minio_image,'--format','{{.Id}}',check=False).returncode:
        command('build','-f',str(ROOT/'docker/minio.Dockerfile'),'-t',args.minio_image,str(ROOT/'docker'),timeout=1200)
    prefix='idtest-'+secrets.token_hex(5);network=prefix+'-net';s3=prefix+'-s3';app=prefix+'-app';volume=prefix+'-db'
    password=secrets.token_urlsafe(24)
    env={'MINIO_ROOT_USER':'synthetic','MINIO_ROOT_PASSWORD':password,
         'LITESTREAM_BUCKET':'replica','LITESTREAM_PATH':'identity','LITESTREAM_REGION':'us-east-1','LITESTREAM_ENDPOINT':'http://s3:9000','LITESTREAM_SYNC_INTERVAL':'1s','LITESTREAM_ACCESS_KEY_ID':'synthetic','LITESTREAM_SECRET_ACCESS_KEY':password,
         'IDENTITYCONTEXT_SUPERUSER_EMAIL':'admin@example.test','IDENTITYCONTEXT_SUPERUSER_PASSWORD':password,'IDENTITYCONTEXT_RATE_LIMITS':'false','BASE_URL':'https://id.pocketcontext.com',
         'IDENTITYCONTEXT_OCI_PRIVATE_KEY':'synthetic-not-a-key'}
    flags=[item for name in env for item in ('-e',name)]
    try:
        command('network','create',network)
        command('run','-d','--name',s3,'--network',network,'--network-alias','s3','-p','127.0.0.1::9000','-e','MINIO_ROOT_USER','-e','MINIO_ROOT_PASSWORD',args.minio_image,'server','/data',env=env)
        ready(s3,9000,'/minio/health/live')
        command('run','--rm','--network',network,'-e','MC_HOST_fixture','--entrypoint','mc',args.minio_image,'mb','fixture/replica',env={'MC_HOST_fixture':'http://synthetic:'+password+'@s3:9000'})
        command('volume','create',volume)
        # Replace only OCI: the image's supervisor, daemon, socket client and claim
        # validation run with the repository signer beside the synthetic fixture.
        mount=['--mount','type=bind,src='+str(ROOT/'tests/signer_fixture.py')+',dst=/app/docker/signer.py,readonly',
               '--mount','type=bind,src='+str(ROOT/'docker/signer.py')+',dst=/app/docker/signer_impl.py,readonly']
        common=['--network',network,'-v',volume+':/storage',*mount,*flags]
        command('run','--rm',*common,args.image,'init',env=env)
        def start():
            command('run','-d','--name',app,'-p','127.0.0.1::80',*common,args.image,env=env)
            address = ready(app)
            output = command('logs', app)
            lines = (output.stdout + output.stderr).splitlines()
            assert any('starting L0 retention monitor' in line and 'interval=5m0s' in line
                       for line in lines), 'Litestream L0 cleanup interval must be five minutes'
            assert 'entrypoint: identity signer ready' in lines, 'signer daemon must be ready before serving'
            return address
        address=start()
        def admin_token():return http(address,'/api/collections/_superusers/auth-with-password',{'identity':'admin@example.test','password':password})['token']
        admin=admin_token()
        user=http(address,'/api/collections/users/records',{'email':'synthetic@pocketcontext.com','name':'Synthetic User','verified':True,'password':password,'passwordConfirm':password},admin)
        browser=http(address,'/api/collections/users/impersonate/'+user['id'],{'duration':300},admin)['token']
        verifier='v'*64;challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
        request=http(address,'/api/identity/login/start',{'email':'synthetic@pocketcontext.com','challenge':challenge})['request']
        code=http(address,'/api/identity/login/approve',{'request':request},browser)['code']
        session=http(address,'/api/identity/login/redeem',{'request':request,'code':code,'verifier':verifier})['token']
        http(address,'/api/identity/session',{},'Bearer '+session)
        signed=http(address,'/api/identity/assertion',{'audience':'https://wiki.pocketcontext.com'},'Bearer '+session)['assertion']
        assert signed.count('.')==2
        # Only booleans leave the container; the probed values are synthetic.
        probe=json.loads(command('exec',app,'python3','-I','-S','-c',PROBE).stdout)
        assert probe=={'server':True,'server_signing':False,'signer':True,'signer_signing':True,'signer_replica':False},probe
        command('stop','-t','60',app);command('rm',app)
        if args.mode=='restore':
            command('volume','rm',volume);command('volume','create',volume)
        address=start();admin=admin_token()
        restored=http(address,'/api/collections/users/records/'+user['id'],token=admin)
        assert restored['disabled']==(args.mode=='restore')
        http(address,'/api/identity/session',{},'Bearer '+session,expected=401 if args.mode=='restore' else 200)
        if args.mode=='restore':
            http(address,'/api/collections/users/records/'+user['id'],{'disabled':False},admin,method='PATCH')
            http(address,'/api/identity/session',{},'Bearer '+session,expected=401)
        command('stop','-t','60',app)
        print('PASS: synthetic container '+args.mode+' and shared-session recovery boundary')
    finally:
        for name in (app,s3):command('rm','-f',name,check=False)
        command('volume','rm',volume,check=False);command('network','rm',network,check=False)

if __name__=='__main__':main()
