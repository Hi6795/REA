import hashlib
import io
from pathlib import Path
import sys
from types import SimpleNamespace

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'private_runner'))
import analysis as a

SHA=hashlib.sha256(b'abc').hexdigest()
ID='12345678-1234-4234-9234-123456789abc'

class Fake:
    def __init__(self,data,typ='application/octet-stream'):
        self.bytes=io.BytesIO(data);self.headers={'Content-Type':typ}
    def read(self,n):return self.bytes.read(n)
    def __enter__(self):return self
    def __exit__(self,*args):pass


def test_validation():
    a.validate_inputs(ID,'example.elf',SHA,'1',3,'Hi6795/REA-Private-Jobs')
    for case in [('bad','example.elf',SHA,'1',3,'Hi6795/REA-Private-Jobs'),
                 (ID,'../evil.elf',SHA,'1',3,'Hi6795/REA-Private-Jobs'),
                 (ID,'example.elf',SHA,'1',0,'Hi6795/REA-Private-Jobs'),
                 (ID,'example.elf',SHA,'1',a.MAX_SIZE+1,'Hi6795/REA-Private-Jobs'),
                 (ID,'example.elf',SHA,'1',3,'https://api.github.com/foo')]:
        try:a.validate_inputs(*case)
        except ValueError:pass
        else:raise AssertionError('Unexpected accepted input: '+str(case))


def test_private_binary_stream_validation(tmp_path):
    req=[]
    def fake(request,timeout):req.append(request);return Fake(b'abc')
    target=tmp_path/'example.elf'
    assert a.download_private_asset('Hi6795/REA-Private-Jobs','42',target,SHA,3,'dummy',fake)==3
    assert target.read_bytes()==b'abc'
    assert 'api.github.com/repos/Hi6795/REA-Private-Jobs/releases/assets/42' in req[0].full_url
    assert req[0].get_header('Authorization')=='Bearer dummy'
    for wrong_size,bad_sha,typ in [(4,SHA,'application/octet-stream'),(3,'0'*64,'application/octet-stream'),(3,SHA,'application/json')]:
        try:a.download_private_asset('Hi6795/REA-Private-Jobs','42',target,bad_sha,wrong_size,'dummy',lambda request,timeout:Fake(b'abc',typ))
        except ValueError:pass
        else:raise AssertionError('Validation skipped')


def test_unsupported_format_does_not_run_pipeline(tmp_path,monkeypatch):
    monkeypatch.setattr(a.tempfile,'TemporaryDirectory',lambda prefix:TmpContext(tmp_path))
    def fake(request,timeout):return Fake(b'abc')
    args=SimpleNamespace(job_id=ID,filename='sample.elf',sha256=SHA,asset_id=4,size=3,repository='Hi6795/REA-Private-Jobs',ghidra='')
    result=a.run_job(args,'dummy',opener=fake)
    assert result['status']=='unsupported_format'
    assert result['python']=='not_run'
    assert result['behavioral_equivalence']=='UNVERIFIED'

class TmpContext:
    def __init__(self,p):self.p=p
    def __enter__(self):return str(self.p)
    def __exit__(self,*a):pass


def test_private_workflow_isolation():
    workflow=(ROOT/'private_runner/workflow.yml').read_text()
    assert 'permissions:\n  contents: read' in workflow
    assert 'persist-credentials: false' in workflow
    assert 'needs: [analyze]' in workflow
    assert 'contents: write' in workflow
    assert 'r.get("draft") is True' in workflow
    assert 'actions/upload-artifact@v4' in workflow
    assert 'gh api -X DELETE' in workflow
    assert 'inputs.sample_b64' not in workflow