#!/usr/bin/env python3
"""Publish a *redacted* public cloud job summary. No source bytes or secrets."""
from __future__ import annotations
import base64
import json
import os
from pathlib import Path
import re
import urllib.request
import urllib.error
import sys

id_value=os.environ.get('REA_CLOUD_JOB_ID','')
if not re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',id_value):
    raise SystemExit('Bad job id')
report=json.loads(Path(sys.argv[1]).read_text())
if report.get('job_id')!=id_value or report.get('schema')!='rea_cloud_public_sample_v1':
    raise SystemExit('Report identity mismatch')
allowed={'schema','job_id','status','reason','file_name','sha256','bytes','format','scope','python','sqlite','ghidra',
         'cpp_reconstructed','ghidra_switch_repair_tested','ps4_execution_verified','behavioral_equivalence'}
report={k:v for k,v in report.items() if k in allowed}
payload={'message':'Publish redacted REA public sample '+id_value,
         'content':base64.b64encode((json.dumps(report,indent=2,sort_keys=True)+'\n').encode()).decode(),
         'branch':'main'}
request=urllib.request.Request(
 'https://api.github.com/repos/Hi6795/REA/contents/cloud-results/'+id_value+'.json',
 data=json.dumps(payload).encode(),method='PUT',headers={
 'Accept':'application/vnd.github+json','Content-Type':'application/json',
 'Authorization':'Bearer '+os.environ['GH_TOKEN'],'X-GitHub-Api-Version':'2022-11-28',
 'User-Agent':'rea-public-ci'})
with urllib.request.urlopen(request,timeout=30) as res:
    if res.status not in (200,201):raise RuntimeError('GitHub Contents API failed: '+str(res.status))
print('Published redacted result '+id_value)