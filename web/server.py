"""REA no-login personal workspace; SQLite-backed evidence and bounded jobs.

By default, run on loopback or behind a private network. There is NO account or
authentication boundary: anyone who can reach the server can use all APIs.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
import uuid
import zipfile
from contextlib import asynccontextmanager, contextmanager, closing
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlsplit

from fastapi import FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

ROOT = Path(os.environ.get('RF_PROJECT_ROOT', Path(__file__).resolve().parent.parent)).resolve()
ENGINE = ROOT / 'engine'
DATA = Path(os.environ.get('RF_DATA_DIR', ROOT / 'web' / 'runtime')).resolve()
ARCHIVE = Path(os.environ['RF_SOURCE_ARCHIVE']).resolve() if os.environ.get('RF_SOURCE_ARCHIVE') else None
MAX_UPLOAD_BYTES = int(os.environ.get('RF_MAX_UPLOAD_MB', '768')) * 1024 * 1024
MAX_JOBS = 30
DB_PATH = DATA / 'web.sqlite'
ALLOWED_SUFFIXES = {'.bin', '.elf', '.prx', '.sprx', '.self', '.fself', '.zip', '.exe', '.dll', '.so', '.dylib', '.macho', '.o', '.dat'}
PROJECT_ID = 'legacy-v022'

DATA.mkdir(parents=True, exist_ok=True)
(DATA / 'uploads').mkdir(exist_ok=True)
(DATA / 'projects').mkdir(exist_ok=True)
(DATA / 'exports').mkdir(exist_ok=True)
(DATA / 'logs').mkdir(exist_ok=True)


def now():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


@contextmanager
def connect_web():
    c = sqlite3.connect(DB_PATH, timeout=20)
    c.row_factory = sqlite3.Row
    c.execute('PRAGMA busy_timeout=20000')
    try:
        yield c
        c.commit()
    except BaseException:
        c.rollback()
        raise
    finally:
        c.close()


def create_web_db():
    with connect_web() as c:
        c.executescript('''
          PRAGMA journal_mode=WAL;
          CREATE TABLE IF NOT EXISTS projects(
            id TEXT PRIMARY KEY, name TEXT NOT NULL, location TEXT NOT NULL,
            created_at TEXT NOT NULL, base INTEGER NOT NULL DEFAULT 0
          );
          CREATE TABLE IF NOT EXISTS uploads(
            id TEXT PRIMARY KEY, original_name TEXT NOT NULL, storage_path TEXT NOT NULL,
            sha256 TEXT NOT NULL, size INTEGER NOT NULL, kind TEXT NOT NULL,
            format TEXT NOT NULL, linked_project TEXT, created_at TEXT NOT NULL
          );
          CREATE TABLE IF NOT EXISTS jobs(
            id TEXT PRIMARY KEY, project_id TEXT NOT NULL, kind TEXT NOT NULL,
            upload_id TEXT, parameters TEXT NOT NULL, status TEXT NOT NULL,
            return_code INTEGER, error TEXT, artifact_path TEXT,
            created_at TEXT NOT NULL, started_at TEXT, ended_at TEXT
          );
          CREATE INDEX IF NOT EXISTS jobs_date ON jobs(created_at DESC);
          CREATE TABLE IF NOT EXISTS download_tickets(
            token_hash TEXT PRIMARY KEY, job_id TEXT NOT NULL, expiry REAL NOT NULL
          );
        ''')
        c.execute('''INSERT OR IGNORE INTO projects(id,name,location,created_at,base)
            VALUES (?,?,?,?,?)''', (PROJECT_ID, 'Legacy PS4 · eboot.bin', str(ROOT), now(), 1))
        # Process crashes cannot be reported as success.
        c.execute("UPDATE jobs SET status='interrupted', ended_at=? WHERE status='running'", (now(),))

create_web_db()


def get_project(project_id):
    with connect_web() as c:
        row = c.execute('SELECT * FROM projects WHERE id=?', (project_id,)).fetchone()
    if row is None:
        raise HTTPException(404, 'Project not found')
    path = Path(row['location']).resolve()
    if path != ROOT and DATA / 'projects' not in path.parents:
        raise HTTPException(400, 'Invalid project location')
    return dict(row), path


def connect_evidence(path):
    db = path / 'analysis' / 'functions.sqlite'
    if not db.is_file():
        raise HTTPException(503, 'Reconstruction database not restored on the server. Run the archive restoration during deployment.')
    c = sqlite3.connect(f'file:{quote(str(db), safe="/")}?mode=ro', uri=True, timeout=8)
    c.row_factory = sqlite3.Row
    c.execute('PRAGMA query_only=ON')
    return c


@contextmanager
def evidence(project_id):
    _, path = get_project(project_id)
    conn = connect_evidence(path)
    try:
        yield conn, path
    finally:
        conn.close()


def parse_json(value):
    if value is None: return None
    try: return json.loads(value)
    except (ValueError, TypeError): return value


def safe_source(project: Path, rel: str):
    if not rel or '\x00' in rel:
        return None
    rel_posix = rel.replace('\\', '/')
    source = (project / rel_posix).resolve()
    if project.resolve() in source.parents and rel_posix.startswith('reconstructed/') and source.suffix in {'.c','.cpp','.h','.hpp'} and source.is_file() and source.stat().st_size <= 3 * 1024 * 1024:
        return source.read_text(encoding='utf-8', errors='replace')
    # In the compact development working directory source files might still be in ZIP.
    if ARCHIVE and ARCHIVE.is_file() and project == ROOT:
        if '..' not in Path(rel_posix).parts:
            try:
                with zipfile.ZipFile(ARCHIVE) as z:
                    for root_name in ('REA_RECONSTRUCTION/', 'REVERSE_FORGE_RECONSTRUCTION/'):
                        try:
                            info = z.getinfo(root_name + rel_posix)
                        except KeyError:
                            continue
                        if info.file_size <= 3 * 1024 * 1024:
                            return z.read(info).decode('utf-8', errors='replace')
            except (OSError, ValueError, zipfile.BadZipFile):
                pass
    return None


@asynccontextmanager
async def lifespan(app):
    print('REA no-login mode: secure the network before remote exposure.', flush=True)
    worker = threading.Thread(target=job_worker, daemon=True, name='rea-job-worker')
    worker.start()
    yield

INLINE_SCRIPT_SHA256 = __import__('base64').b64encode(hashlib.sha256((Path(__file__).parent / 'static' / 'app.js').read_bytes()).digest()).decode('ascii')

app = FastAPI(title='REA', version='0.3.5-no-login', lifespan=lifespan, docs_url=None, redoc_url=None)
app.mount('/static', StaticFiles(directory=str(Path(__file__).parent / 'static')), name='static')

@app.middleware('http')
async def harden_responses(request: Request, call_next):
    # Even without a login, deny cross-origin browser mutations. This is not
    # authentication: clients with direct network access can still use the API.
    if request.method in ('POST', 'PUT', 'PATCH', 'DELETE'):
        origin = request.headers.get('origin')
        site = request.headers.get('sec-fetch-site')
        host = request.headers.get('host', '')
        if (origin and urlsplit(origin).netloc != host) or (site and site not in ('same-origin', 'none')):
            return JSONResponse({'detail': 'Cross-origin request rejected'}, status_code=403)
    response = await call_next(request)
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Referrer-Policy'] = 'no-referrer'
    response.headers['X-Robots-Tag'] = 'noindex, nofollow, noarchive'
    response.headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()'
    response.headers['Content-Security-Policy'] = "default-src 'self'; script-src 'self' 'sha256-" + INLINE_SCRIPT_SHA256 + "'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    if request.url.scheme == 'https':
        response.headers['Strict-Transport-Security'] = 'max-age=31536000'
    if request.url.path.startswith('/api/') or request.url.path == '/':
        response.headers['Cache-Control'] = 'no-store'
    return response

@app.get('/healthz')
def public_healthz():
    # Liveness is independent of whether an optional legacy analysis database
    # was bundled. New projects can be initialized by uploading their binaries.
    return {'ready': True, 'service': 'rea'}

@app.get('/', response_class=HTMLResponse)
def home():
    return (Path(__file__).parent / 'static' / 'index.html').read_text(encoding='utf-8')

@app.get('/api/health')
def health(request: Request):
    return {'service': 'REA', 'version': '0.3.5-no-login', 'project_database_ready': (ROOT/'analysis/functions.sqlite').is_file(),
            'backend': 'FastAPI / SQLite', 'reconstruction_equivalence': 'unverified'}

@app.get('/api/formats')
def formats():
    return {'accepted_extensions': sorted(ALLOWED_SUFFIXES),
            'reconstruction_supported': ['decoded ELF64 little-endian x86-64'],
            'import_only': ['raw BIN without ELF header','PE/EXE/DLL','Mach-O','protected SELF','non-x86-64 ELF'],
            'note': 'Importing a binary does not imply that a corresponding decompiler is available.'}

@app.get('/api/projects')
def projects(request: Request):
    with connect_web() as c:
        rows = [dict(r) for r in c.execute('SELECT id,name,created_at,base FROM projects ORDER BY base DESC, created_at DESC')]
    for r in rows:
        _, p = get_project(r['id'])
        r['database_ready'] = (p/'analysis/functions.sqlite').exists()
    return {'projects': rows}

@app.get('/api/overview')
def overview(request: Request, project_id: str = PROJECT_ID):
    with evidence(project_id) as (c,p):
        count = lambda table: c.execute('SELECT COUNT(*) FROM ' + table).fetchone()[0]
        functions = count('functions'); ins = count('instructions'); edges = count('edges')
        states = {r['state']:r['n'] for r in c.execute('SELECT state,COUNT(*) n FROM functions GROUP BY state')}
        source_count = count('source_artifacts')
        advanced_count = count('advanced_source_artifacts') if table_exists(c, 'advanced_source_artifacts') else 0
        issues = count('advanced_issues') if table_exists(c, 'advanced_issues') else 0
        summary = {'functions': functions, 'instructions': ins, 'edges': edges, 'source_bodies': source_count+advanced_count,
                   'source_legacy':source_count,'source_cfg':advanced_count,'issues':issues,'states':states,
                   'advanced_ir':count('advanced_ir') if table_exists(c,'advanced_ir') else 0,
                   'switch_tables':count('advanced_switch_tables') if table_exists(c,'advanced_switch_tables') else 0,
                   'dynamic_symbols':count('ps4_dynamic_symbols') if table_exists(c,'ps4_dynamic_symbols') else 0}
        row = c.execute('SELECT id,sha256,size,format FROM modules ORDER BY id LIMIT 1').fetchone()
        summary['module'] = dict(row) if row else None
        summary['flags'] = {'ps4_execution':'unverified','ghidra_database_persisted':'unverified',
                            'complete_original_game_cpp':False}
        summary['validation'] = {}
        for name in ['coverage_report','final_acceptance','v022_release_manifest']:
            q=p/'validation'/f'{name}.json'
            if q.is_file():
                try: summary['validation'][name] = json.loads(q.read_text())
                except (ValueError,OSError): pass
        return summary


def table_exists(c, name):
    return bool(c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone())


@app.get('/api/functions')
def list_functions(request: Request, project_id: str = PROJECT_ID,
                   q: str = Query('', max_length=120), state: str = Query('', max_length=100),
                   source_only: bool = False, page: int = Query(1, ge=1, le=10000),
                   limit: int = Query(30, ge=1, le=100)):
    with evidence(project_id) as (c,p):
        where = ['f.module=?']; args = ['eboot.bin']
        if state:
            if state not in ('fully_decoded','partially_decoded','unwind_range'):
                raise HTTPException(400, 'Unsupported function state')
            where.append('f.state=?');args.append(state)
        if source_only:
            where.append('(s.path IS NOT NULL OR a.path IS NOT NULL)')
        if q:
            normalized = q.lower().strip().removeprefix('sub_').removeprefix('0x')
            if re.fullmatch('[0-9a-f]{1,16}', normalized):
                # Exact RVA or textual prefix matching, no table-wide string scan.
                where.append('f.rva=?');args.append(int(normalized,16))
            else:
                where.append('(s.signature LIKE ? OR a.signature LIKE ?)')
                term = '%' + q[:80] + '%'
                args.extend([term,term])
        advanced_join = ('LEFT JOIN advanced_source_artifacts a ON a.module=f.module AND a.function_rva=f.rva'
                         if table_exists(c, 'advanced_source_artifacts')
                         else 'LEFT JOIN (SELECT NULL AS module, NULL AS function_rva, NULL AS path, NULL AS signature) a ON 1=0')
        sql_from = '''FROM functions f
           LEFT JOIN source_artifacts s ON s.module=f.module AND s.function_rva=f.rva
           ''' + advanced_join
        clauses = ' WHERE ' + ' AND '.join(where)
        total = c.execute('SELECT COUNT(*) '+sql_from+clauses, args).fetchone()[0]
        rows = c.execute('''SELECT f.module,f.rva,f.size,f.state,f.source_state,f.confidence,
            f.insn_count,f.block_count,f.unresolved_edges,
            COALESCE(a.signature,s.signature) signature,
            CASE WHEN a.path IS NOT NULL THEN 'CFG-aware' WHEN s.path IS NOT NULL THEN 'Register-only' ELSE NULL END source_kind
            '''+sql_from+clauses+' ORDER BY f.rva LIMIT ? OFFSET ?', args+[limit, (page-1)*limit]).fetchall()
        return {'total':total,'page':page,'limit':limit,'items':[dict(r)|{'address':f'0x{r["rva"]:08X}'} for r in rows]}


@app.get('/api/functions/{rva}')
def function_detail(rva: str, request: Request, project_id: str = PROJECT_ID,
                    instruction_limit: int = Query(120, ge=1, le=500)):
    try:
        address = int(rva, 0) if rva.lower().startswith('0x') else int(rva, 16)
    except ValueError: raise HTTPException(400, 'Invalid address')
    with evidence(project_id) as (c,p):
        row = c.execute('SELECT * FROM functions WHERE module=? AND rva=?',('eboot.bin',address)).fetchone()
        if not row: raise HTTPException(404,'Function not indexed')
        d = dict(row)
        for table in ['advanced_source_artifacts','source_artifacts']:
            if not table_exists(c,table): continue
            a = c.execute(f'SELECT * FROM {table} WHERE module=? AND function_rva=?',('eboot.bin',address)).fetchone()
            if a:
                entry=dict(a);d['source']={'path':entry['path'],'signature':entry['signature'],
                    'method':entry.get('method',entry.get('confidence')),
                    'validation':entry.get('validation','unverified'),
                    'content':safe_source(p,entry['path'])}
                break
        d['instructions'] = [dict(r)|{'address':f'0x{r["rva"]:08X}'} for r in c.execute(
            'SELECT rva,size,encoding,asm,mnemonic FROM instructions WHERE module=? AND function_rva=? ORDER BY rva LIMIT ?',
            ('eboot.bin',address,instruction_limit))]
        d['edges']=[dict(r) for r in c.execute(
            'SELECT src_rva,dst_rva,kind,confidence FROM edges WHERE module=? AND function_rva=? ORDER BY src_rva LIMIT 200',
            ('eboot.bin',address))]
        d['ir']=[{'rva':r['instruction_rva'],'state':r['semantics_state'],'node':parse_json(r['ir_json'])} for r in c.execute(
            'SELECT instruction_rva,semantics_state,ir_json FROM advanced_ir WHERE module=? AND function_rva=? ORDER BY instruction_rva LIMIT 120',
            ('eboot.bin',address))] if table_exists(c,'advanced_ir') else []
        d['issues']=[dict(r) for r in c.execute(
            'SELECT instruction_rva,stage,problem FROM advanced_issues WHERE module=? AND function_rva=? LIMIT 50',
            ('eboot.bin',address))] if table_exists(c,'advanced_issues') else []
        d['address']=f'0x{address:08X}'
        return d


@app.get('/api/insights')
def insights(request: Request, project_id: str = PROJECT_ID):
    with evidence(project_id) as (c,p):
        findings = {}
        if table_exists(c,'advanced_issues'):
            findings['issues_by_stage'] = [dict(r) for r in c.execute('SELECT stage,COUNT(*) n FROM advanced_issues GROUP BY stage ORDER BY n DESC LIMIT 12')]
            findings['top_problems'] = [dict(r) for r in c.execute('SELECT problem,COUNT(*) n FROM advanced_issues GROUP BY problem ORDER BY n DESC LIMIT 12')]
        if table_exists(c,'ps4_module_links'):
            findings['module_links'] = [dict(r) for r in c.execute('SELECT decision,COUNT(*) n FROM ps4_module_links GROUP BY decision ORDER BY n DESC')]
        if table_exists(c,'advanced_switch_tables'):
            findings['switch_tables']=c.execute('SELECT COUNT(*) FROM advanced_switch_tables').fetchone()[0]
        findings['warnings']=['Reconstructed C++ is not complete original game source.',
                              'Host compilation is not PS4 execution verification.',
                              'Inferred types and indirect branches require independent validation.']
        return findings


@app.get('/api/uploads')
def list_uploads(request: Request):
    with connect_web() as c:
        return {'items':[dict(r) for r in c.execute('SELECT id,original_name,sha256,size,kind,format,linked_project,created_at FROM uploads ORDER BY created_at DESC, rowid DESC LIMIT 100')]}

@app.post('/api/uploads')
async def upload(request: Request, file: UploadFile = File(...), project_id: str = Form(PROJECT_ID)):
    get_project(project_id)
    original_name = (file.filename or '').replace('\\','/').split('/')[-1][:180]
    suffix = Path(original_name).suffix.lower()
    if suffix not in ALLOWED_SUFFIXES: raise HTTPException(400, 'Unsupported file extension')
    upload_id = uuid.uuid4().hex[:18]
    target = DATA / 'uploads' / f'{upload_id}{suffix}'
    dig = hashlib.sha256();size=0;first=b''
    try:
        with target.open('xb') as f:
            while chunk := await file.read(2*1024*1024):
                size += len(chunk)
                if size > MAX_UPLOAD_BYTES: raise HTTPException(413,'Upload exceeds configured limit')
                if not first: first = chunk[:32]
                dig.update(chunk);f.write(chunk)
        if size == 0: raise HTTPException(400,'Empty upload')
        kind = 'offset_archive' if suffix=='.zip' else ('module' if suffix in ('.prx','.sprx') else 'executable')
        if suffix == '.zip':
            fmt = 'ZIP archive' if first[:4] == b'PK\x03\x04' else 'invalid ZIP container'
        elif first.startswith(b'\x7fELF'):
            if first[4:6] == b'\x02\x01' and len(first) >= 20 and first[18:20] == b'\x3e\x00':
                fmt = 'ELF64 little endian'
            elif first[4:6] == b'\x02\x01':
                fmt = 'ELF64 little endian (non-x86-64)'
            else:
                fmt = 'ELF (unsupported architecture/encoding)'
        elif first.startswith(b'MZ'):
            fmt = 'PE / DOS executable candidate'
        elif first[:4] in (b'\xcf\xfa\xed\xfe',b'\xfe\xed\xfa\xcf',b'\xca\xfe\xba\xbe',b'\xbe\xba\xfe\xca',b'\xce\xfa\xed\xfe',b'\xfe\xed\xfa\xce'):
            fmt = 'Mach-O / universal binary candidate'
        elif first.startswith(b'\x4f\x15\x3d\x1d'):
            fmt = 'SELF container candidate (requires supported decoding)'
        else:
            fmt = 'Raw / unknown binary (stored for inspection)'
        if kind == 'offset_archive':
            if fmt != 'ZIP archive':raise HTTPException(400,'Invalid ZIP archive header')
            try:
                with zipfile.ZipFile(target) as z:
                    members=z.infolist()
                    if len(members)>20000 or sum(x.file_size for x in members)>512*1024*1024 or any(x.file_size>256*1024*1024 for x in members):
                        raise HTTPException(413,'Expanded ZIP archive exceeds safety limits')
            except zipfile.BadZipFile:
                raise HTTPException(400,'Invalid ZIP structure')
        with connect_web() as c:
            c.execute('INSERT INTO uploads VALUES(?,?,?,?,?,?,?,?,?)',
                (upload_id,original_name,str(target),dig.hexdigest(),size,kind,fmt,project_id,now()))
        manifest = ROOT / 'input_manifest/binary_manifest.json'
        matching = False
        if manifest.is_file():
            try: matching = json.loads(manifest.read_text()).get('sha256')==dig.hexdigest()
            except ValueError: pass
        return {'id':upload_id,'filename':original_name,'size':size,'sha256':dig.hexdigest(),
                'format':fmt,'kind':kind,'matches_baseline_eboot':matching}
    except BaseException:
        target.unlink(missing_ok=True)
        raise
    finally:
        await file.close()


def get_upload(upload_id):
    with connect_web() as c:
        row = c.execute('SELECT * FROM uploads WHERE id=?',(upload_id,)).fetchone()
    if not row: raise HTTPException(404, 'Upload not found')
    item = dict(row)
    p = Path(item['storage_path']).resolve()
    if p.parent != (DATA/'uploads').resolve() or not p.is_file():
        raise HTTPException(404,'Uploaded bytes unavailable')
    return item, p


ALLOWED_JOBS = {'baseline_tests','analyze','advanced_recovery','switch_repair','semantic_refresh',
                'cfg_codegen','type_recovery','module_link','catalog_ingest','new_project','export_source','export_full'}

@app.post('/api/jobs')
async def enqueue_job(request: Request):
    try: obj=await request.json()
    except ValueError: raise HTTPException(400,'Invalid JSON')
    kind=obj.get('kind');project_id=obj.get('project_id',PROJECT_ID)
    if kind not in ALLOWED_JOBS:raise HTTPException(400,'Unsupported job type')
    get_project(project_id)
    upload_id = obj.get('upload_id')
    if kind in {'analyze','advanced_recovery','switch_repair','module_link','catalog_ingest','new_project'} and not upload_id:
        raise HTTPException(400,'This job requires an uploaded file')
    if upload_id: get_upload(upload_id)
    raw_params=obj.get('parameters') or {}
    if not isinstance(raw_params,dict):raise HTTPException(400,'Parameters must be an object')
    params={}
    for key, maxval, default in [('limit',500,100),('offset',200000,0),('max_size',4096,512),('scan',50000,5000)]:
        try:v=int(raw_params.get(key,default))
        except (ValueError,TypeError):raise HTTPException(400,f'Invalid {key}')
        if v<0 or v>maxval:raise HTTPException(400,f'{key} out of range')
        params[key]=v
    selection=str(raw_params.get('selection','small'))
    if selection not in ('small','complex','rva'):raise HTTPException(400,'Invalid selection')
    params['selection']=selection
    with connect_web() as c:
        pending = c.execute("SELECT COUNT(*) FROM jobs WHERE status IN ('queued','running')").fetchone()[0]
        if pending>=MAX_JOBS:raise HTTPException(429,'Job queue full')
        job_id=uuid.uuid4().hex[:16]
        c.execute('INSERT INTO jobs (id,project_id,kind,upload_id,parameters,status,created_at) VALUES (?,?,?,?,?,?,?)',
                  (job_id,project_id,kind,upload_id,json.dumps(params),'queued',now()))
    return {'job_id':job_id,'status':'queued'}

@app.get('/api/jobs')
def list_jobs(request: Request, project_id: str | None = None):
    with connect_web() as c:
        if project_id:
            rows=c.execute('SELECT * FROM jobs WHERE project_id=? ORDER BY created_at DESC LIMIT 100',(project_id,))
        else: rows=c.execute('SELECT * FROM jobs ORDER BY created_at DESC LIMIT 100')
        return {'items':[public_job(r) for r in rows]}


def public_job(r):
    out=dict(r)
    out['parameters']=parse_json(out['parameters'])
    out.pop('artifact_path',None)
    return out

@app.get('/api/jobs/{job_id}')
def job_detail(job_id: str, request: Request):
    with connect_web() as c:
        r=c.execute('SELECT * FROM jobs WHERE id=?',(job_id,)).fetchone()
    if not r:raise HTTPException(404,'Job not found')
    log=DATA/'logs'/f'{job_id}.txt'
    body=''
    if log.is_file():
        with log.open('rb') as f:
            f.seek(max(0,log.stat().st_size-32000))
            body=f.read().decode('utf-8',errors='replace')
    return public_job(r)|{'log_tail':body,'artifact_ready':bool(r['artifact_path'] and Path(r['artifact_path']).is_file())}

@app.get('/api/jobs/{job_id}/download')
def job_download(job_id: str, request: Request):
    with connect_web() as c:
        r=c.execute('SELECT * FROM jobs WHERE id=?',(job_id,)).fetchone()
    if not r or r['status']!='completed' or not r['artifact_path']:
        raise HTTPException(404,'Completed artifact not available')
    p=Path(r['artifact_path']).resolve()
    if p.parent != (DATA/'exports').resolve() or not p.is_file():
        raise HTTPException(404,'Artifact unavailable')
    return FileResponse(p, media_type='application/zip',filename=p.name)


@app.post('/api/jobs/{job_id}/ticket')
def download_ticket(job_id: str, request: Request):
    with connect_web() as c:
        r=c.execute('SELECT * FROM jobs WHERE id=?',(job_id,)).fetchone()
        if not r or r['status']!='completed' or not r['artifact_path']:
            raise HTTPException(404,'Completed ZIP artifact unavailable')
        p=Path(r['artifact_path']).resolve()
        if p.parent != (DATA/'exports').resolve() or not p.is_file():
            raise HTTPException(404,'Archive missing')
        ticket=secrets.token_urlsafe(32)
        c.execute('DELETE FROM download_tickets WHERE expiry<?',(time.time(),))
        c.execute('INSERT INTO download_tickets VALUES(?,?,?)',(hashlib.sha256(ticket.encode()).hexdigest(),job_id,time.time()+120))
        return {'download_url':'/api/download/'+ticket,'expires_in_seconds':120}

@app.get('/api/download/{ticket}')
def ticket_download(ticket: str):
    if not re.fullmatch(r'[A-Za-z0-9_-]{40,60}',ticket):
        raise HTTPException(404,'Download ticket invalid')
    key=hashlib.sha256(ticket.encode()).hexdigest()
    with connect_web() as c:
        record=c.execute('SELECT job_id,expiry FROM download_tickets WHERE token_hash=?',(key,)).fetchone()
        if not record:raise HTTPException(404,'Download ticket not found or already used')
        c.execute('DELETE FROM download_tickets WHERE token_hash=?',(key,))
        if record['expiry'] < time.time():raise HTTPException(410,'Download ticket expired')
        r=c.execute('SELECT * FROM jobs WHERE id=?',(record['job_id'],)).fetchone()
        if not r or r['status']!='completed' or not r['artifact_path']:
            raise HTTPException(404,'Export is unavailable')
        p=Path(r['artifact_path']).resolve()
        if p.parent != (DATA/'exports').resolve() or not p.is_file():
            raise HTTPException(404,'Archive is unavailable')
    return FileResponse(p,media_type='application/zip',filename=p.name,
                        headers={'Cache-Control':'no-store','Referrer-Policy':'no-referrer'})

def run_command(cmd, project, job_id, timeout=1800):
    log=DATA/'logs'/f'{job_id}.txt'
    env={**os.environ,'PYTHONUNBUFFERED':'1'}
    with log.open('ab') as f:
        f.write(('[REA] '+ ' '.join(Path(x).name if i==1 else x for i,x in enumerate(cmd))+'\n').encode())
        f.flush()
        try:
            proc=subprocess.Popen(cmd,cwd=str(ROOT),stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT,
                                  env=env,start_new_session=True)
            code=proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill();proc.wait()
            raise RuntimeError('Job exceeded its maximum runtime; partial results are retained')
    if code:
        raise RuntimeError(f'Engine exited with code {code}; check job log')


def build_job(row):
    kind=row['kind'];job_id=row['id'];params=json.loads(row['parameters']);project_id=row['project_id']
    _,project=get_project(project_id)
    upload=None;upload_path=None
    if row['upload_id']:upload,upload_path=get_upload(row['upload_id'])
    py=sys.executable
    def engine_run(script, *args, timeout=1800):
        run_command([py,str(ENGINE/script),*map(str,args)],project,job_id,timeout)
    if kind == 'baseline_tests':
        run_command([py,'-m','unittest','discover','-s',str(ROOT/'tests'),'-v'],project,job_id,600)
        run_command([py,'-m','unittest','discover','-s',str(ROOT/'web/tests'),'-v'],project,job_id,600)
    elif kind in {'analyze','advanced_recovery','switch_repair','catalog_ingest'}:
        if not upload_path:raise RuntimeError('Missing uploaded binary')
        if kind == 'catalog_ingest':
            if upload['kind']!='offset_archive':raise RuntimeError('A ZIP offset catalog is required')
            matching=find_matching_eboot(project)
            if not matching:raise RuntimeError('Upload a hash-matching eboot first, then ingest offsets')
            engine_run('catalog_ingest_v022.py','--project',project,'--binary',matching,'--offsets',upload_path,
                       '--output',project/'analysis/catalog_evidence_web.sqlite',
                       '--report',project/'validation/catalog_validation_web.json')
        else:
            if upload['kind']=='offset_archive':raise RuntimeError('An ELF64 executable is required')
            require_binary_matches_project(upload,project)
            if kind == 'analyze':
                engine_run('reverse_forge.py','analyze','--project',project,'--binary',upload_path,
                           '--limit',params['limit'],'--range-cap',1024,'--max-instructions',512)
            elif kind == 'advanced_recovery':
                engine_run('advanced_recovery.py','--project',project,'--binary',upload_path,
                           '--limit',params['limit'],'--offset',params['offset'],
                           '--max-size',params['max_size'],'--selection',params['selection'])
            else: engine_run('switch_repair.py','--project',project,'--binary',upload_path,'--limit',params['limit'])
    elif kind == 'semantic_refresh':
        engine_run('semantic_refresh.py','--project',project,'--limit',params['limit'],'--offset',params['offset'])
    elif kind == 'cfg_codegen':
        engine_run('cfg_codegen.py','--project',project,'--limit',params['limit'],'--scan',params['scan'])
    elif kind == 'type_recovery':
        engine_run('type_recovery.py','--project',project,'--max-views',params['limit'])
    elif kind == 'module_link':
        if upload['kind']!='module' or upload['format']!='ELF64 little endian':
            raise RuntimeError('Module linking requires a decoded ELF64 PRX/SPRX')
        engine_run('module_link.py','--project',project,'--module',f'{upload["original_name"]}={upload_path}')
    elif kind == 'new_project':
        if upload['format']!='ELF64 little endian':
            raise RuntimeError('New project initialization currently supports decoded x86-64 ELF64. This file was indexed but its format cannot yet be reconstructed.')
        new_id=uuid.uuid4().hex[:12];target=DATA/'projects'/new_id
        target.mkdir(parents=True, exist_ok=False)
        try:
            engine_run('reverse_forge.py','init','--binary',upload_path,'--project',target,timeout=1800)
            with connect_web() as c:
                c.execute('INSERT INTO projects VALUES(?,?,?,?,?)',(new_id,upload['original_name'],str(target),now(),0))
            with (DATA/'logs'/f'{job_id}.txt').open('a') as f:
                f.write(f'Initialized isolated project {new_id}; baseline evidence remains untouched.\n')
        except BaseException:
            shutil.rmtree(target,ignore_errors=True);raise
    elif kind.startswith('export_'):
        from web.export_bundle import create_export
        path=DATA/'exports'/f'REA_{project_id}_{kind}_{job_id}.zip'
        with (DATA/'logs'/f'{job_id}.txt').open('a') as log:
            info=create_export(project, path, kind=='export_full', archive=ARCHIVE if project == ROOT else None,
                               engine_root=ROOT, log=log)
            log.write(json.dumps(info, indent=2)+'\n')
        return str(path)
    else:raise RuntimeError('Unsupported job')
    return None


def require_binary_matches_project(upload,project):
    db=project/'analysis/functions.sqlite'
    if not db.is_file():raise RuntimeError('Project has no restored SQLite database')
    with closing(sqlite3.connect(f'file:{db}?mode=ro',uri=True)) as c:
        row=c.execute('SELECT sha256 FROM modules WHERE id=?',('eboot.bin',)).fetchone()
    if not row or row[0]!=upload['sha256']:
        raise RuntimeError('Uploaded binary SHA-256 does not match this project; initialize a separate project instead')
    if upload['format']!='ELF64 little endian':raise RuntimeError('Requires decoded ELF64')


def find_matching_eboot(project):
    db=project/'analysis/functions.sqlite'
    with closing(sqlite3.connect(f'file:{db}?mode=ro',uri=True)) as c:
        row=c.execute('SELECT sha256 FROM modules WHERE id=?',('eboot.bin',)).fetchone()
    if not row:return None
    with connect_web() as c:
        r=c.execute('SELECT storage_path FROM uploads WHERE sha256=? ORDER BY created_at DESC LIMIT 1',(row[0],)).fetchone()
    return Path(r[0]) if r and Path(r[0]).is_file() else None


def job_worker():
    while True:
        job=None
        try:
            with connect_web() as c:
                # BEGIN IMMEDIATE makes dequeuing single-writer even across worker processes.
                c.execute('BEGIN IMMEDIATE')
                row=c.execute("SELECT * FROM jobs WHERE status='queued' ORDER BY created_at,id LIMIT 1").fetchone()
                if row:
                    job=dict(row)
                    c.execute("UPDATE jobs SET status='running',started_at=? WHERE id=?",(now(),row['id']))
            if job:
                try:
                    artifact=build_job(job)
                    with connect_web() as c:
                        c.execute("UPDATE jobs SET status='completed',return_code=0,artifact_path=?,ended_at=? WHERE id=?",
                                  (artifact,now(),job['id']))
                except BaseException as ex:
                    with (DATA/'logs'/f'{job["id"]}.txt').open('a',encoding='utf-8') as f:
                        f.write('\nERROR: '+repr(ex)+'\n')
                    with connect_web() as c:
                        c.execute("UPDATE jobs SET status='failed',return_code=1,error=?,ended_at=? WHERE id=?",
                                  (str(ex)[:1200],now(),job['id']))
        except BaseException as ex:
            print('REA job worker:',repr(ex),flush=True)
        time.sleep(1 if job else 2)