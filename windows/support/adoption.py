"""C45 fixed-source cold adoption. No generic shell, process control or business replay.
Production CLI has no --root/--force overrides. Internal constructor parameters exist for offline tests.
"""
from pathlib import Path
from contextlib import contextmanager,ExitStack
import os, json, hashlib, stat, re, datetime, copy, base64
from diagnostics import diagnostic_scope,trace_call,step,error_fields

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
C45=HERE.parent/'boot-film-integration-45'
BASE_SHA='f3190e191055f2754dac0606096c7ecfb8632477329e645d5a34a7b5028ed1db'
TARGET_SHA='c69f115d18432105fb6045787e3a1b87d380e2b779b8e54a83635414e65c4a95'
TARGET_VERSION='0.12.40-r131-boot-film-integration-candidate.1'
BASE_VERSION='0.12.35-r131-system-powershell-compat-candidate.1'
BASE_RELEASE_SHA='70910f5b7bb27713e3ffbe8768c1e211ee91591613deff86fd95abfee81ab22c'
MUTABLE=('sessions.lock','sessions.json','host.identity.json','mcp-channel.json')
APPEND_LOGS=('mcp-metadata.ndjson',)
CONTINUE_PREPARE='backup-continue-prepare'
PROOF_PREPARE='backup-proof-prepare'
CONTINUE_BACKUP='backup-continue'
PRECOPY_ORIGINALS=('prepare.claim.json','prepare.result.json','PREPARED.json','backup.claim.json','backup.failure.json')
FAILED_PREPARATION=(CONTINUE_PREPARE+'.claim.json',CONTINUE_PREPARE+'.failure.json')
CONTINUE_PREPARED='BACKUP_CONTINUATION_PREPARED.json'
START_CONTINUE='start-continue'
START_ORIGIN=HERE/'START_REJECTED_ORIGIN.json'
UNIX_DOTNET=621355968000000000
def now():return datetime.datetime.now(datetime.timezone.utc).isoformat()
def sha(b):return hashlib.sha256(b).hexdigest()
def digest(v):return sha(json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode())
class Rejected(Exception):pass
def need(v,code):
    if not v:raise Rejected(code)
def safe(p,missing=False):
    p=Path(p).absolute();at=Path(p.anchor)
    for part in p.parts[1:]:
        at=at/part
        try:s=trace_call('pathlib.lstat',['READ_METADATA'],at.lstat)
        except FileNotFoundError:
            need(missing,'PATH_MISSING');continue
        need(not stat.S_ISLNK(s.st_mode) and not getattr(s,'st_file_attributes',0)&0x400,'PATH_REDIRECT')
        if stat.S_ISREG(s.st_mode):need(s.st_nlink==1,'FILE_HARDLINK')
    need(str(trace_call('pathlib.resolve',['READ_METADATA'],p.resolve)).casefold()==str(p).casefold(),'PATH_ALIAS');return p
def fingerprint(p):
    p=safe(p);a=trace_call('pathlib.stat',['READ_METADATA'],p.stat);need(stat.S_ISREG(a.st_mode),'REGULAR_FILE_REQUIRED');h=hashlib.sha256()
    with trace_call('pathlib.open',['READ_DATA'],p.open,'rb')as f:
        for b in iter(lambda:trace_call('file.read',['READ_DATA'],f.read,1024*1024),b''):h.update(b)
    b=trace_call('pathlib.stat',['READ_METADATA'],p.stat);need((a.st_ino,a.st_dev,a.st_size,a.st_mtime_ns)==(b.st_ino,b.st_dev,b.st_size,b.st_mtime_ns),'READ_CHANGED')
    return{'bytes':a.st_size,'sha256':h.hexdigest(),'file_id':str(a.st_ino),'mtime_ns':a.st_mtime_ns}
def unique_object(pairs):
    value={}
    for k,v in pairs:
        need(k not in value,'JSON_DUPLICATE_KEY');value[k]=v
    return value
def read_json(p,*,unique=False):
    p=safe(p);need(trace_call('pathlib.stat',['READ_METADATA'],p.stat).st_size<=32*1024*1024,'JSON_SIZE_LIMIT')
    a=fingerprint(p);b=trace_call('pathlib.read_bytes',['READ_DATA'],p.read_bytes);need(sha(b)==a['sha256'] and fingerprint(p)==a,'JSON_CHANGED')
    return json.loads(b,object_pairs_hook=unique_object)if unique else json.loads(b)
def exact_object(v,keys,code):need(type(v)is dict and set(v)==set(keys),code)
def content_shape(v):
    exact_object(v,{'bytes','sha256'},'BACKUP_CONTENT_SHAPE')
    need(type(v['bytes'])is int and v['bytes']>=0 and isinstance(v['sha256'],str)and re.fullmatch('[a-f0-9]{64}',v['sha256']),'BACKUP_CONTENT_SHAPE')
def fingerprint_shape(v):
    exact_object(v,{'bytes','sha256','file_id','mtime_ns'},'BACKUP_FINGERPRINT_SHAPE');content_shape({k:v[k]for k in ['bytes','sha256']})
    need(isinstance(v['file_id'],str)and bool(v['file_id'])and v['file_id'].isascii()and v['file_id'].isdigit()and type(v['mtime_ns'])is int and v['mtime_ns']>=0,'BACKUP_FINGERPRINT_SHAPE')
def write_new(p,v):
    with diagnostic_scope(object_category='EVIDENCE_RECEIPT'):
        p=Path(p);safe(p,True);b=(json.dumps(v,ensure_ascii=False,indent=2)+'\n').encode()
        with trace_call('pathlib.open',['CREATE_NEW','WRITE_DATA'],p.open,'xb')as f:
            trace_call('file.write',['WRITE_DATA'],f.write,b);trace_call('file.flush',['FLUSH_DATA'],f.flush);trace_call('os.fsync',['FLUSH_DATA'],os.fsync,f.fileno())
        need(trace_call('pathlib.read_bytes',['READ_DATA'],p.read_bytes)==b,'RECEIPT_READBACK')
def copy_new(src,dst,expected):
    need(fingerprint(src)==expected,'COPY_SOURCE_CHANGED');dst=Path(dst);safe(dst,True);dst.parent.mkdir(parents=True,exist_ok=True)
    with Path(src).open('rb')as a,dst.open('xb')as b:
        for block in iter(lambda:a.read(1024*1024),b''):b.write(block)
        b.flush();os.fsync(b.fileno())
    actual=fingerprint(dst);need(actual['bytes']==expected['bytes'] and actual['sha256']==expected['sha256'],'BACKUP_READBACK')
    need(fingerprint(src)==expected,'COPY_SOURCE_CHANGED');return actual
def inventory(root):
    root=safe(root);files={};stack=[root]
    while stack:
        d=stack.pop()
        for p in sorted(trace_call('pathlib.iterdir',['READ_METADATA'],lambda:list(d.iterdir()))):
            safe(p)
            if trace_call('pathlib.is_dir',['READ_METADATA'],p.is_dir):stack.append(p)
            else:files[p.relative_to(root).as_posix()]=fingerprint(p)
    return files
def identity(v):
    need(isinstance(v,dict)and type(v.get('pid'))is int and 0<v['pid']<2**31 and isinstance(v.get('started_ticks'),str)and re.fullmatch('[1-9][0-9]{0,23}',v['started_ticks']),'PROCESS_IDENTITY_MISSING')
    return(v['pid'],v['started_ticks'])
def process_gate(rows,boot,observe,*,proven=None):
    need(type(boot)is dict and boot.get('source')=='NT_KERNEL_BOOT_PROCESS_TIMES'and all(type(boot.get(k))is str and re.fullmatch('[1-9][0-9]{0,23}',boot[k])for k in ['boot_ticks','observed_ticks']),'BOOT_PROOF_MISSING')
    bt=int(boot['boot_ticks']);need(0<bt<int(boot['observed_ticks']),'BOOT_PROOF_INVALID')
    out=[];seen=set()
    for p in rows:
        key=identity(p)
        if key in seen:continue
        seen.add(key);need(int(key[1])<bt,'CURRENT_BOOT_PROCESS')
        if proven is not None and key in proven:
            proof=copy.deepcopy(proven[key])
            need(int(key[1])<int(proof['proof_boot_ticks'])<=bt,'HISTORICAL_END_TIME_DIRECTION')
            out.append({'expected':{'pid':key[0],'started_ticks':key[1]},'historical_end_proof':proof,'current_pid_observed':False})
            continue
        q=observe(key[0]);need(type(q)is dict and type(q.get('pid'))is int and q['pid']==key[0] and q.get('state')in['ABSENT','PRESENT'],'PROCESS_QUERY_UNKNOWN')
        if q['state']=='PRESENT':
            identity(q);need(q['started_ticks']!=key[1] and int(q['started_ticks'])>=bt,'LIVE_EXACT_PROCESS_OR_INVALID_BIRTH')
        out.append({'expected':{'pid':key[0],'started_ticks':key[1]},'actual':q})
    return out
def local_gate(rows,boot):
    """C45 adapter already verified native origin/frame bindings. No invented descendant identity."""
    for row in rows:
        if row.get('not_dispatched'):
            need(not row.get('resources'),'NOT_DISPATCHED_HAS_RESOURCES');continue
        need(isinstance(row.get('last_received_ticks'),str)and 0<int(row['last_received_ticks'])<int(boot['boot_ticks']),'LOCAL_ORIGIN_NOT_PRIOR_BOOT')
        for x in row.get('resources',[]):
            need(x.get('environment_id')=='local' and x.get('thread_id')and x.get('turn_id')and x.get('source_connection_id'),'NATIVE_LOCAL_ORIGIN_MISSING')
        # Typed native item/TTY IDs and frame refs are proof, not Windows PIDs.
        need(row.get('sources') and isinstance(row.get('native_frames'),list),'LOCAL_ORIGINALS_MISSING')
def error_projection(e):
    return error_fields(e,Rejected)

class Adoption:
    def __init__(self,formal,target,ops,platform,base_sha=BASE_SHA,target_sha=TARGET_SHA,*,base_inventory=None):
        self.formal=Path(formal);self.state=self.formal/'state';self.target=Path(target);self.ops=Path(ops);self.platform=platform
        self.base_sha=base_sha;self.target_sha=target_sha
        # Fixed public software data is pinned by the preparation tool manifest, not inferred from a backup receipt/current .40.
        inv=copy.deepcopy(base_inventory if base_inventory is not None else read_json(HERE/'BASE_SOFTWARE_INVENTORY.json',unique=True))
        need(inv.get('schema')==1 and inv.get('manifest_sha256')==base_sha,'BASE_INVENTORY_BINDING')
        raw=base64.b64decode(inv['manifest_base64'],validate=True);release=base64.b64decode(inv['release_base64'],validate=True)
        need(sha(raw)==base_sha and sha(release)==inv['release_sha256'],'BASE_INVENTORY_BINDING')
        manifest=json.loads(raw,object_pairs_hook=unique_object);description=json.loads(release,object_pairs_hook=unique_object)
        need(type(manifest)is dict and manifest and not({'source-manifest.json','release.json'}&set(manifest))and description.get('manifest_sha256')==base_sha and description.get('version')==inv['version'],'BASE_INVENTORY_SHAPE')
        if base_sha==BASE_SHA:need(inv['version']==BASE_VERSION and inv['release_sha256']==BASE_RELEASE_SHA,'BASE_INVENTORY_RELEASE_PIN')
        need(type(inv['files'])is dict and set(inv['files'])==set(manifest)|{'source-manifest.json','release.json'},'BASE_INVENTORY_FILE_SET')
        for name,row in inv['files'].items():
            need(re.fullmatch('[A-Za-z0-9_.-]+',name)and name not in['.','..'],'BASE_INVENTORY_SOURCE_NAME');content_shape(row)
            if name in manifest:need(row['sha256']==manifest[name],'BASE_INVENTORY_SOURCE_HASH')
        need(inv['files']['source-manifest.json']=={'bytes':len(raw),'sha256':base_sha}and inv['files']['release.json']=={'bytes':len(release),'sha256':sha(release)},'BASE_INVENTORY_METADATA')
        self._base_files=copy.deepcopy(inv['files'])
    def package(self,root,want):
        root=safe(root);need(sha((root/'source-manifest.json').read_bytes())==want,'MANIFEST_CHANGED');m=read_json(root/'source-manifest.json')
        need(isinstance(m,dict)and m,'MANIFEST_SHAPE');rows={}
        for n,h in m.items():
            need(re.fullmatch('[A-Za-z0-9_.-]+',n)and n not in ['.','..'],'SOURCE_NAME')
            row=fingerprint(root/n);need(row['sha256']==h,'SOURCE_CHANGED');rows[n]=row
        release=read_json(root/'release.json');need(release.get('manifest_sha256')==want,'RELEASE_BINDING')
        rows['release.json']=fingerprint(root/'release.json');rows['source-manifest.json']=fingerprint(root/'source-manifest.json')
        return{'version':release['version'],'manifest_sha256':want,'files':rows}
    def software(self,installed):
        target=self.package(self.target,self.target_sha)
        current=self.package(self.formal,self.target_sha if installed else self.base_sha)
        if not installed:need({n:{k:v[k]for k in['bytes','sha256']}for n,v in current['files'].items()}==self._base_files,'BASE_INVENTORY_CONTENT_MISMATCH')
        self.platform.validate_release(self.target,self.formal,installed)
        return{'target':target,'current':current}
    def op(self,opid):
        need(isinstance(opid,str)and re.fullmatch('[A-Za-z0-9][A-Za-z0-9_-]{0,79}',opid)and opid not in ['CON','NUL','AUX','PRN'],'OPERATION_ID_INVALID')
        return self.ops/opid
    def proof_context(self,rows):
        return{'schema':1,'machine_id':'example-host','fixed_root':str(safe(self.formal)).casefold(),'base_manifest_sha256':self.base_sha,'target_manifest_sha256':self.target_sha,
            'kernel_boot_source':'NT_KERNEL_BOOT_PROCESS_TIMES','resource_identities_sha256':digest(sorted(set(identity(p)for p in rows))),
            'producer_tool_manifest_sha256':fingerprint(HERE/'TOOL_MANIFEST.json')['sha256']}
    def prior_end_proofs(self,folder,current,rows,*,archived=False):
        """Only this operation's completed preparation is an input, never a supplied proof path."""
        baseline=read_json(folder/'PREPARED.json',unique=True);self.phase_complete(folder,'prepare',baseline)
        reservation=read_json(self.ops/'C45-operation.json',unique=True)
        exact_object(reservation,{'operation_id','target_manifest_sha256','at'},'HISTORICAL_RESERVATION_SHAPE')
        need(reservation['operation_id']==folder.name and reservation['target_manifest_sha256']==self.target_sha,'HISTORICAL_RESERVATION_BINDING')
        # State/source/actor and the actual fresh boot remain independent requirements.
        self.stable(baseline,current,archived)
        observed=baseline.get('process_observations');need(type(observed)is list and bool(observed),'HISTORICAL_OBSERVATIONS_REQUIRED')
        proof_boot=baseline.get('boot_ticks');need(type(proof_boot)is str and re.fullmatch('[1-9][0-9]{0,23}',proof_boot),'HISTORICAL_BOOT_INVALID')
        need(int(proof_boot)<=int(current['boot_ticks']),'HISTORICAL_END_TIME_DIRECTION')
        identities=[];facts={}
        for row in observed:
            exact_object(row,{'expected','actual'},'HISTORICAL_OBSERVATION_SHAPE');expected=row['expected'];exact_object(expected,{'pid','started_ticks'},'HISTORICAL_EXPECTED_SHAPE');key=identity(expected)
            need(key not in facts and int(key[1])<int(proof_boot),'HISTORICAL_IDENTITY_DUPLICATE_OR_NOT_OLD')
            q=row['actual'];need(type(q)is dict and type(q.get('pid'))is int and q['pid']==key[0],'HISTORICAL_OBSERVATION_IDENTITY')
            if q.get('state')=='ABSENT':exact_object(q,{'pid','state'},'HISTORICAL_ABSENCE_SHAPE');kind='PRIOR_EXACT_IDENTITY_ABSENT'
            else:
                need(q.get('state')=='PRESENT','HISTORICAL_END_NOT_PROVEN');other=identity(q)
                need(other[1]!=key[1] and int(other[1])>=int(proof_boot),'HISTORICAL_END_NOT_PROVEN');kind='PRIOR_DIFFERENT_IDENTITY_OBSERVED'
            identities.append(expected);facts[key]=kind
        context=baseline.get('process_proof_context')
        if context is None:
            # Legacy receipts have implicit machine/root/source guarantees only from
            # this exact reviewed producer, not from a version label or copied JSON.
            origin=self.precopy_originals(folder)
            producer={'kind':'FROZEN46_6_PREPARE','source':origin['origin_contract'],'original_records_sha256':digest(origin)}
        else:
            need(context==self.proof_context(identities),'HISTORICAL_MACHINE_ROOT_SOURCE_OR_SCOPE_MISMATCH')
            producer={'kind':'CURRENT_FIXED_PREPARE','context':context}
        refs={n:fingerprint(folder/n)for n in ['PREPARED.json','prepare.claim.json','prepare.result.json']}
        refs['reservation']=fingerprint(self.ops/'C45-operation.json')
        current_ids=set(identity(p)for p in rows)
        return{k:{'fact':'OLD_EXACT_IDENTITY_HAS_PRIOR_END_PROOF','basis':kind,'proof_boot_ticks':proof_boot,'producer':producer,'records':refs,'exit_code':'NOT_OBSERVED','exit_time':'NOT_OBSERVED'}for k,kind in facts.items()if k in current_ids}
    def snapshot(self,installed=False,archived=None,*,check_native_conflicts=True,prepared_folder=None):
        need(type(check_native_conflicts)is bool,'NATIVE_CONFLICT_CHECK_SCOPE_INVALID')
        step('SOFTWARE_VALIDATION',self.software,installed,object_category='SOFTWARE_SOURCE');before=step('STATE_INVENTORY',inventory,self.state,object_category='STATE_TREE')
        original=safe(archived)if archived else self.state/'sessions.lock'
        lock=step('ROOT_OWNER_READ',read_json,original,object_category='ROOT_OWNER_LOCK');host=step('HOST_IDENTITY_READ',read_json,self.state/'host.identity.json',object_category='HOST_IDENTITY');channel=step('CHANNEL_STATE_READ',read_json,self.state/'mcp-channel.json',object_category='CHANNEL_STATE')
        owner=lock.get('owner');need(lock.get('format')==1 and identity(owner)==identity(host)==identity(channel.get('host_identity')),'OWNER_BINDING_MISMATCH')
        actor=step('ACTOR_IDENTITY',self.platform.actor);need(actor['user_sid']==owner.get('user_sid')and actor['session_id']==owner.get('session_id')and actor['session_id']>0,'ACCOUNT_OR_SESSION_MISMATCH')
        boot=step('KERNEL_BOOT',self.platform.boot,object_category='KERNEL_BOOT_INFO');need(int(owner['started_ticks'])<int(boot['boot_ticks']),'OWNER_NOT_PRIOR_BOOT')
        need(before['sessions.json']['mtime_ns']//100+UNIX_DOTNET<int(boot['boot_ticks']),'HUB_WRITTEN_THIS_BOOT')
        audit=step('STATE_AUDIT',self.platform.audit_state,self.state,object_category='STATE_TREE')
        need(audit.get('source')=='C46_R15_4_STARTUP_READONLY_AUDIT'and audit.get('purpose')=='HOST_STARTUP_ONLY'and audit.get('resource_release_authorized')is False and audit.get('no_dispatch')is True and audit.get('no_ledger_writes')is True,'STATE_AUDIT_REQUIRED')
        retained=audit.get('retained_instance_ids');need(type(retained)is list and all(type(i)is str for i in retained)and retained==sorted(set(retained)),'STARTUP_PRESERVATION_SCOPE_REQUIRED')
        closed=audit.get('closed_pending_journals');need(type(closed)is list,'CLOSED_PENDING_PRESERVATION_REQUIRED');closed_ids=[]
        for row in closed:
            exact_object(row,{'instance_id','files'},'CLOSED_PENDING_PRESERVATION_SHAPE');iid=row['instance_id']
            need(type(iid)is str and re.fullmatch('[A-Za-z0-9_-]{1,128}',iid)and iid not in retained,'CLOSED_PENDING_INSTANCE_ID')
            files=row['files'];need(type(files)is list and len(files)==2,'CLOSED_PENDING_FILE_SET')
            need([x.get('file')if type(x)is dict else None for x in files]==[iid+'/state.json',iid+'/state.json.next'],'CLOSED_PENDING_FILE_SET')
            for f in files:
                exact_object(f,{'file','bytes','sha256'},'CLOSED_PENDING_FILE_SHAPE');content_shape({k:f[k]for k in ['bytes','sha256']})
                registered=before.get(f['file']);need(registered is not None and {k:registered[k]for k in ['bytes','sha256']}=={k:f[k]for k in ['bytes','sha256']},'CLOSED_PENDING_JOURNAL_CHANGED')
                need(registered['mtime_ns']//100+UNIX_DOTNET<int(boot['boot_ticks']),'CLOSED_PENDING_COMMIT_NOT_PRIOR_BOOT')
            closed_ids.append(iid)
        need(len(closed_ids)==len(set(closed_ids)),'CLOSED_PENDING_INSTANCE_DUPLICATE');closed_ids.sort()
        registered=step('REGISTERED_STARTUP_SOURCES',self.platform.registered_startup,owner,object_category='REGISTERED_STARTUP_RECORD')
        rows=[owner,*registered,*audit['processes']]
        scope={'boot_ticks':boot['boot_ticks'],'actor_account':{'user_sid':actor['user_sid'],'session_id':actor['session_id']},'owner':owner,'state_files':before,
            'runtime_settings':step('SETTINGS_FINGERPRINT',fingerprint,self.formal/'host.settings.json',object_category='RUNTIME_SETTINGS'),'profile_reference':step('PROFILE_REFERENCE',self.platform.profile_reference,object_category='PROFILE_METADATA'),
            'business_fingerprints':audit['business_fingerprints'],'unknown_requests':audit['unknown_requests'],'local_origin_proofs':audit['local_executions'],
            'host_startup_scope':{'purpose':'HOST_STARTUP_ONLY','resource_release_authorized':False,'retained_instance_ids':retained,'closed_pending_instance_ids':closed_ids}}
        proven=step('PRIOR_EXACT_IDENTITY_PROOFS',self.prior_end_proofs,prepared_folder,scope,rows,archived=bool(archived),object_category='PREPARED_RECORD')if prepared_folder is not None else None
        observations=step('PROCESS_OBSERVATIONS',process_gate,rows,boot,self.platform.process,proven=proven,object_category='PROCESS');step('LOCAL_ORIGIN_VALIDATION',local_gate,audit['local_executions'],boot)
        # Only the three copy/audit-only branches below opt out. No instance-wide state
        # or receipt can carry this choice into installation, archive, start or rollback.
        if check_native_conflicts:step('NO_OTHER_NATIVE',self.platform.no_live_native)
        need(step('STATE_WATERMARK_RECHECK',inventory,self.state,object_category='STATE_TREE')==before,'STATE_CHANGED_DURING_AUDIT')
        if archived:need(not (self.state/'sessions.lock').exists(),'NEW_OWNER_APPEARED')
        return{**scope,'process_observations':observations,'process_proof_context':self.proof_context(rows),
            'old_exit_code':'NOT_OBSERVED','signals_sent':0}
    def stable(self,old,current,archived=False):
        for key in ['boot_ticks','actor_account','owner','runtime_settings','profile_reference','business_fingerprints','unknown_requests','local_origin_proofs','host_startup_scope']:
            need(old[key]==current[key],'WATERMARK_CHANGED_'+key.upper())
        a=copy.deepcopy(old['state_files']);b=copy.deepcopy(current['state_files'])
        if archived:a.pop('sessions.lock',None)
        need(a==b,'STATE_WATERMARK_CHANGED')
    def inspect(self,opid):
        folder=self.op(opid);out={'operation_id':opid,'exists':folder.exists(),'new_action_dispatched':False,'records':[]}
        if folder.exists():
            for f in sorted(folder.glob('*.json')):
                v=read_json(f);out['records'].append({'name':f.name,'sha256':fingerprint(f)['sha256'],'status':v.get('status'),'stage':v.get('stage')})
            if (folder/'backup.failure.json').exists():
                try:out['precopy_original_records_sha256']=digest(self.continuation_originals(folder))
                except BaseException as e:out['precopy_originals_error']=error_projection(e)
            if(folder/'start.failure.json').exists():
                try:
                    refs=self.rejected_start_originals(folder);out['start_continuation']={'originals_verified':True,'original_start_sha256':digest(refs),'continuation_claim_present':(folder/(START_CONTINUE+'.claim.json')).exists(),'dispatch_present':(folder/'native.dispatch.json').exists(),'does_not_authorize_retry':True}
                except BaseException as e:out['start_continuation']={'originals_verified':False,'error':error_projection(e)}
            if (folder/'BACKED_UP.json').exists():
                try:out['effective_backup']=self.verify_backup(folder)
                except BaseException as e:out['effective_backup']={'validated':False,'error':error_projection(e)}
        return out
    def phase_claim(self,folder,stage,extra=None):
        extra=extra or{};claim=read_json(folder/(stage+'.claim.json'),unique=True)
        exact_object(claim,{'stage','status','at','target_manifest_sha256','base_manifest_sha256'}|set(extra),'BACKUP_PHASE_CLAIM_SHAPE')
        need(claim['stage']==stage and claim['status']=='PENDING'and claim['target_manifest_sha256']==self.target_sha and claim['base_manifest_sha256']==self.base_sha,'BACKUP_PHASE_CLAIM_BINDING')
        for k,v in extra.items():need(type(claim[k])is type(v)and claim[k]==v,'CONTINUATION_CLAIM_BINDING')
        need(type(claim['at'])is str and datetime.datetime.fromisoformat(claim['at']).tzinfo is not None,'BACKUP_PHASE_TIME_SHAPE')
        return claim
    def phase_complete(self,folder,stage,value,extra=None):
        self.phase_claim(folder,stage,extra);result=read_json(folder/(stage+'.result.json'),unique=True)
        exact_object(result,{'stage','status','at','production_mutation_attempted','value'},'BACKUP_PHASE_RESULT_SHAPE')
        need(result['stage']==stage and result['status']=='COMPLETE'and result['production_mutation_attempted']is False and result['value']==value,'BACKUP_PHASE_RESULT_BINDING')
        need(type(result['at'])is str and datetime.datetime.fromisoformat(result['at']).tzinfo is not None,'BACKUP_PHASE_TIME_SHAPE')
    def installed_archive_binding(self,folder):
        """Consume prior committed phases without rerunning or inventing their actor/exit."""
        self.verify_backup(folder);prepared=read_json(folder/'PREPARED.json',unique=True)
        package=self.package(self.formal,self.target_sha);installed=read_json(folder/'INSTALLED.json',unique=True);archived=read_json(folder/'LOCK_ARCHIVED.json',unique=True)
        for stage,value in [('install',installed),('archive-lock',archived)]:
            self.phase_claim(folder,stage);result=read_json(folder/(stage+'.result.json'),unique=True)
            exact_object(result,{'stage','status','at','production_mutation_attempted','value'},'INHERITED_PHASE_RESULT_SHAPE')
            need(result['stage']==stage and result['status']=='COMPLETE'and result['production_mutation_attempted']is True and result['value']==value,'INHERITED_PHASE_NOT_COMMITTED')
        ordered=sorted(package['files'],key=lambda x:(x in['source-manifest.json','release.json'],x))
        exact_object(installed,{'status','files'},'INHERITED_INSTALL_SHAPE');need(installed['status']=='INSTALLED_VERIFIED'and installed['files']==ordered,'INHERITED_INSTALL_BINDING')
        notes={p.name for p in folder.glob('installed-*.json')};need(notes=={'installed-%03d.json'%i for i in range(1,len(ordered)+1)},'INHERITED_INSTALL_NOTE_SET')
        for i,n in enumerate(ordered,1):need(read_json(folder/('installed-%03d.json'%i),unique=True)=={'file':n,'sha256':package['files'][n]['sha256']},'INHERITED_INSTALL_NOTE_BINDING')
        exact_object(archived,{'status','sha256','old_exit_code'},'INHERITED_ARCHIVE_SHAPE')
        need(archived['status']=='ARCHIVED_UNMODIFIED'and archived['old_exit_code']=='NOT_OBSERVED'and archived['sha256']==prepared['state_files']['sessions.lock']['sha256']and fingerprint(folder/'archived-owner/sessions.lock.original')==prepared['state_files']['sessions.lock']and not(self.state/'sessions.lock').exists(),'INHERITED_ARCHIVE_BINDING')
        return{'installed_files':len(ordered),'old_lock_unchanged':True,'previous_actor_or_exit_not_invented':True}
    def precopy_originals(self,folder):
        # This fixed, reviewed program creates backup/ before any copy and never removes it.
        # Only its known first-snapshot query denial is classifiable, not arbitrary failures.
        origin=read_json(HERE/'BACKUP_PRECOPY_ORIGIN.json',unique=True)
        # Retain the reviewed46.8 contract's identity in the original-record digest.
        # A new candidate's same-byte copy is not a replacement historical original.
        canonical=HERE.parent/'c45-adoption-prep-46-r8/BACKUP_PRECOPY_ORIGIN.json'
        canonical_identity=fingerprint(canonical)
        need(canonical_identity['sha256']==fingerprint(HERE/'BACKUP_PRECOPY_ORIGIN.json')['sha256'],'CONTINUATION_ORIGIN_CONTRACT_CHANGED')
        exact_object(origin,{'schema','revision','directory','files'},'CONTINUATION_ORIGIN_SHAPE')
        need(type(origin['schema'])is int and origin['schema']==1 and origin['revision']=='r131-c45-adoption-preparation-46.6'and origin['directory']=='c45-adoption-prep-46-r6','CONTINUATION_ORIGIN_UNSUPPORTED')
        names={'adoption.py','windows_runtime.py','diagnostics.py','c45_adopt.py','TOOL_MANIFEST.json','SOURCE_MANIFEST.json','PACKAGE_SEAL.json'}
        need(type(origin['files'])is dict and set(origin['files'])==names,'CONTINUATION_ORIGIN_FILES')
        for name,pin in origin['files'].items():need(fingerprint(HERE.parent/origin['directory']/name)['sha256']==pin,'CONTINUATION_ORIGIN_CHANGED')
        reservation=read_json(self.ops/'C45-operation.json',unique=True)
        exact_object(reservation,{'operation_id','target_manifest_sha256','at'},'CONTINUATION_RESERVATION_SHAPE')
        need(reservation['operation_id']==folder.name and reservation['target_manifest_sha256']==self.target_sha,'OPERATION_MISMATCH')
        prepared=read_json(folder/'PREPARED.json',unique=True);self.phase_complete(folder,'prepare',prepared);self.phase_claim(folder,'backup')
        need(not(folder/'backup.result.json').exists(),'CONTINUATION_ORIGINAL_BACKUP_HAS_RESULT')
        failure=read_json(folder/'backup.failure.json',unique=True)
        exact_object(failure,{'stage','at','status','production_mutation_attempted','error','no_business_outcome_inferred'},'CONTINUATION_FAILURE_SHAPE')
        need(failure['stage']=='backup'and failure['status']=='REJECTED_BEFORE_PRODUCTION_ACTION'and failure['production_mutation_attempted']is False and failure['no_business_outcome_inferred']is True,'CONTINUATION_FAILURE_UNKNOWN_OR_UNRELATED')
        need(type(failure['at'])is str and datetime.datetime.fromisoformat(failure['at']).tzinfo is not None,'CONTINUATION_FAILURE_TIME')
        error=failure['error'];exact_object(error,{'type','code','errno','winerror','message_retained','diagnostic'},'CONTINUATION_ERROR_SHAPE')
        need(error['type']=='PermissionError'and error['code']is None and type(error['errno'])is int and error['errno']==13 and type(error['winerror'])is int and error['winerror']==5 and error['message_retained']is False,'CONTINUATION_FAILURE_UNKNOWN_OR_UNRELATED')
        d=error['diagnostic'];exact_object(d,{'schema','substage','api','object_category','pid','requested_access','access_mask','native_error','native_status','message_stack_filename_environment_retained'},'CONTINUATION_DIAGNOSTIC_SHAPE')
        need(type(d['schema'])is int and d['schema']==1 and d['substage']=='NO_OTHER_NATIVE'and d['api']=='OpenProcess'and d['object_category']=='PROCESS'and type(d['pid'])is int and 0<d['pid']<2**31,'CONTINUATION_FAILURE_NOT_PRECOPY_QUERY')
        need(d['requested_access']==['PROCESS_QUERY_LIMITED_INFORMATION','SYNCHRONIZE']and type(d['access_mask'])is int and d['access_mask']==0x101000 and d['native_error']is None and d['native_status']is None and d['message_stack_filename_environment_retained']is False,'CONTINUATION_FAILURE_NOT_PRECOPY_QUERY')
        return{**{name:fingerprint(folder/name)for name in PRECOPY_ORIGINALS},'reservation':fingerprint(self.ops/'C45-operation.json'),'origin_contract':canonical_identity}
    def precopy_layout(self,folder,extra=()):
        expected=set(PRECOPY_ORIGINALS)|set(extra)
        if (folder/FAILED_PREPARATION[1]).exists():expected.update(FAILED_PREPARATION)
        paths=list(folder.iterdir())
        need({p.name for p in paths}==expected,'CONTINUATION_NOT_PRISTINE_PRECOPY')
        for p in paths:need(stat.S_ISREG(safe(p).stat().st_mode),'CONTINUATION_NON_FILE_ARTIFACT')
    def continuation_originals(self,folder):
        refs=self.precopy_originals(folder)
        if not(folder/FAILED_PREPARATION[1]).exists():return refs
        origin=read_json(HERE/'FAILED_PREPARATION_ORIGIN.json',unique=True)
        exact_object(origin,{'schema','directory','revision','files'},'FAILED_PREPARATION_ORIGIN_SHAPE')
        need(type(origin['schema'])is int and origin['schema']==1 and origin['directory']=='c45-adoption-prep-46-r9'and origin['revision']=='r131-c45-adoption-preparation-46.9','FAILED_PREPARATION_ORIGIN_UNSUPPORTED')
        need(set(origin['files'])=={'adoption.py','windows_runtime.py','diagnostics.py','c45_adopt.py','TOOL_MANIFEST.json','SOURCE_MANIFEST.json','PACKAGE_SEAL.json'},'FAILED_PREPARATION_ORIGIN_FILES')
        for name,pin in origin['files'].items():need(fingerprint(HERE.parent/origin['directory']/name)['sha256']==pin,'FAILED_PREPARATION_ORIGIN_CHANGED')
        self.phase_claim(folder,CONTINUE_PREPARE,{'original_records_sha256':digest(refs),'coordinator_confirmed_precopy':True})
        need(not(folder/(CONTINUE_PREPARE+'.result.json')).exists(),'FAILED_PREPARATION_HAS_RESULT')
        failure=read_json(folder/FAILED_PREPARATION[1],unique=True)
        exact_object(failure,{'stage','at','status','production_mutation_attempted','error','no_business_outcome_inferred'},'FAILED_PREPARATION_SHAPE')
        need(failure['stage']==CONTINUE_PREPARE and failure['status']=='REJECTED_BEFORE_PRODUCTION_ACTION'and failure['production_mutation_attempted']is False and failure['no_business_outcome_inferred']is True,'FAILED_PREPARATION_UNKNOWN_OR_UNRELATED')
        need(type(failure['at'])is str and datetime.datetime.fromisoformat(failure['at']).tzinfo is not None,'FAILED_PREPARATION_TIME')
        err=failure['error'];exact_object(err,{'type','code','errno','winerror','message_retained','diagnostic'},'FAILED_PREPARATION_ERROR_SHAPE')
        need(err['type']=='PermissionError'and err['code']is None and type(err['errno'])is int and err['errno']==13 and type(err['winerror'])is int and err['winerror']==5 and err['message_retained']is False,'FAILED_PREPARATION_UNKNOWN_OR_UNRELATED')
        d=err['diagnostic'];exact_object(d,{'schema','substage','api','object_category','pid','requested_access','access_mask','native_error','native_status','message_stack_filename_environment_retained'},'FAILED_PREPARATION_DIAGNOSTIC_SHAPE')
        need(type(d['schema'])is int and d['schema']==1 and d['substage']=='PROCESS_OBSERVATIONS'and d['api']=='OpenProcess'and d['object_category']=='PROCESS'and type(d['pid'])is int and 0<d['pid']<2**31,'FAILED_PREPARATION_NOT_PRECOPY_QUERY')
        need(d['requested_access']==['PROCESS_QUERY_LIMITED_INFORMATION','SYNCHRONIZE']and type(d['access_mask'])is int and d['access_mask']==0x101000 and d['native_error']is None and d['native_status']is None and d['message_stack_filename_environment_retained']is False,'FAILED_PREPARATION_NOT_PRECOPY_QUERY')
        prepared=read_json(folder/'PREPARED.json',unique=True)
        need(any(identity(row['expected'])[0]==d['pid']for row in prepared['process_observations']),'FAILED_PREPARATION_UNREGISTERED_IDENTITY')
        return{**refs,**{n:fingerprint(folder/n)for n in FAILED_PREPARATION},'failed_preparation_source':fingerprint(HERE.parent/origin['directory']/'TOOL_MANIFEST.json')}
    def continuation_preparation(self,folder):
        return PROOF_PREPARE if(folder/FAILED_PREPARATION[1]).exists()else CONTINUE_PREPARE
    def rejected_start_originals(self,folder):
        origin=read_json(START_ORIGIN,unique=True)
        need(type(origin)is dict and set(origin)=={'schema','operation_id','claim_sha256','failure_sha256','source_directory','source_manifest_sha256','source_code_sha256','reason'}and origin['source_directory']=='c45-adoption-prep-46-r15'and set(origin['source_code_sha256'])=={'adoption.py','windows_runtime.py','normal_launch.py','runtime_identity.py','c45_adopt.py'},'START_REJECTED_ORIGIN_SHAPE')
        need(type(origin['schema'])is int and origin['schema']==1 and folder.name==origin['operation_id'],'START_CONTINUATION_OPERATION_MISMATCH')
        old=HERE.parent/origin['source_directory']
        need(fingerprint(old/'SOURCE_MANIFEST.json')['sha256']==origin['source_manifest_sha256'],'START_REJECTED_SOURCE_CHANGED')
        for name,pin in origin['source_code_sha256'].items():need('/'not in name and '\\'not in name and fingerprint(old/name)['sha256']==pin,'START_REJECTED_SOURCE_CHANGED')
        self.phase_claim(folder,'start')
        claim=fingerprint(folder/'start.claim.json');failure=fingerprint(folder/'start.failure.json');value=read_json(folder/'start.failure.json',unique=True)
        need(claim['sha256']==origin['claim_sha256']and failure['sha256']==origin['failure_sha256'],'START_REJECTED_ORIGINAL_CHANGED')
        need(value.get('stage')=='start'and value.get('status')=='REJECTED_BEFORE_PRODUCTION_ACTION'and value.get('production_mutation_attempted')is False and value.get('error',{}).get('code')=='PATH_REDIRECT','START_REJECTED_NOT_PROVEN_UNDISPATCHED')
        need(not(folder/'start.result.json').exists(),'START_REJECTED_CONTRADICTORY_RESULT')
        return{'claim':claim,'failure':failure,'origin_sha256':fingerprint(START_ORIGIN)['sha256'],'source_manifest_sha256':origin['source_manifest_sha256']}
    def start_continuation_unused(self,folder):
        refs=self.rejected_start_originals(folder)
        names=['native.dispatch.json','START_SOURCE_AUDIT.json','RUNTIME_CREATED.json','RUNTIME_SELF.json','NATIVE_CREATE_ATTEMPT.json','NATIVE_CREATED.json','STARTED_READY.json',START_CONTINUE+'.claim.json',START_CONTINUE+'.failure.json',START_CONTINUE+'.result.json']
        names += ['RUNTIME_'+v+'.json'for v in ['CREATE_INTENT','CREATE_CALL','CREATE_RETURNED_FALSE','PROCESS_RETURNED','PROCESS_FACTS','CREATION_FAILURE']]
        names += ['STARTUP_FAILURE.json','native-health.url']
        names += [p.name for p in folder.iterdir()if p.name.startswith(('RUNTIME_','NATIVE_'))]
        need(not any((folder/n).exists()or(folder/(n+'.publishing')).exists()for n in names),'START_CONTINUATION_USED_OR_CREATION_UNKNOWN')
        return refs
    def runtime_start_claim(self,folder):
        if(folder/(START_CONTINUE+'.claim.json')).exists():
            refs=self.rejected_start_originals(folder);key=digest(refs)
            self.phase_claim(folder,START_CONTINUE,{'original_start_sha256':key})
            need(not(folder/(START_CONTINUE+'.failure.json')).exists(),'START_CONTINUATION_FAILED_INSPECT_NO_REPLAY')
            dispatch=read_json(folder/'native.dispatch.json',unique=True)
            need(dispatch.get('start_stage')==START_CONTINUE and dispatch.get('original_start_sha256')==key,'START_CONTINUATION_DISPATCH_BINDING')
            return START_CONTINUE
        need(not(folder/'start.failure.json').exists(),'REJECTED_START_REQUIRES_BOUND_CONTINUATION')
        self.phase_claim(folder,'start');return'start'
    def continuation_failures(self,folder):
        expected=['backup.failure.json']if(folder/'backup.failure.json').exists()else[]
        if(folder/FAILED_PREPARATION[1]).exists():
            need('backup.failure.json'in expected,'CONTINUATION_ORIGINAL_FAILURE_MISSING');expected.append(FAILED_PREPARATION[1])
        if(folder/'start.failure.json').exists():
            self.rejected_start_originals(folder);expected.append('start.failure.json')
        need(sorted(p.name for p in folder.glob('*.failure.json'))==sorted(expected),'PREVIOUS_FAILURE_STOP_INSPECT_ORIGINAL')
        return expected
    def continuation_ready(self,folder,expected=None):
        value=read_json(folder/CONTINUE_PREPARED,unique=True)
        exact_object(value,{'schema','status','operation_id','base_manifest_sha256','target_manifest_sha256','original_records','original_records_sha256','boot_ticks','state_watermark_sha256'},'CONTINUATION_PREPARED_SHAPE')
        need(type(value['schema'])is int and value['schema']==1 and value['status']=='READY_FOR_EXPLICIT_SINGLE_BACKUP'and value['operation_id']==folder.name and value['base_manifest_sha256']==self.base_sha and value['target_manifest_sha256']==self.target_sha,'CONTINUATION_PREPARED_BINDING')
        refs=self.continuation_originals(folder);key=digest(refs)
        need(value['original_records']==refs and value['original_records_sha256']==key and(expected is None or key==expected),'CONTINUATION_ORIGINALS_CHANGED')
        baseline=read_json(folder/'PREPARED.json',unique=True)
        need(value['boot_ticks']==baseline['boot_ticks']and value['state_watermark_sha256']==digest(baseline['state_files']),'CONTINUATION_STATE_BINDING')
        self.phase_complete(folder,self.continuation_preparation(folder),value,{'original_records_sha256':key,'coordinator_confirmed_precopy':True})
        return key
    def run(self,stage,opid,*,coordinator_confirmed=False,original_records_sha256=None):
        need(stage in ['prepare','backup','install','archive-lock','start','rollback-software',START_CONTINUE,CONTINUE_PREPARE,PROOF_PREPARE,CONTINUE_BACKUP],'STAGE_INVALID')
        resume_start=stage==START_CONTINUE
        starting=stage in['start',START_CONTINUE]
        resume_refs=None
        continuing=stage in[CONTINUE_PREPARE,PROOF_PREPARE,CONTINUE_BACKUP]
        if continuing:need(coordinator_confirmed is True and type(original_records_sha256)is str and re.fullmatch('[a-f0-9]{64}',original_records_sha256),'EXPLICIT_COORDINATOR_PRECOPY_DECISION_AND_BINDING_REQUIRED')
        else:need(coordinator_confirmed is False and original_records_sha256 is None,'CONTINUATION_ARGUMENTS_NOT_APPLICABLE')
        folder=self.op(opid)
        with self.platform.exclusive(),ExitStack()as leases:
            if stage=='prepare':
                # Read-only eligibility rejection must not reserve a production adoption forever.
                # After PREPARED, the durable reservation prevents switching IDs after any uncertain side effect.
                safe(self.ops,True);trace_call('pathlib.mkdir',['CREATE_NEW'],self.ops.mkdir,parents=True,exist_ok=True,object_category='EVIDENCE_RECEIPT')
                need(not (self.ops/'C45-operation.json').exists(),'C45_OPERATION_RESERVED_INSPECT_ORIGINAL')
                trace_call('pathlib.mkdir',['CREATE_NEW'],folder.mkdir,object_category='EVIDENCE_RECEIPT')
            else:
                reservation=read_json(self.ops/'C45-operation.json');need(reservation['operation_id']==opid and reservation['target_manifest_sha256']==self.target_sha,'OPERATION_MISMATCH')
                failures=sorted(p.name for p in folder.glob('*.failure.json'))
                handled=False
                if continuing:
                    need((folder/'backup.failure.json').exists(),'CONTINUATION_ORIGINAL_FAILURE_MISSING')
                    self.continuation_failures(folder)
                    preparation=self.continuation_preparation(folder)
                    if stage in[CONTINUE_PREPARE,PROOF_PREPARE]:
                        need(stage==preparation,'FAILED_STAGE_NOT_REENTERED')
                        self.precopy_layout(folder);need(digest(self.continuation_originals(folder))==original_records_sha256,'CONTINUATION_ORIGINALS_CHANGED')
                    else:
                        self.precopy_layout(folder,[CONTINUE_PREPARED,preparation+'.claim.json',preparation+'.result.json']);self.continuation_ready(folder,original_records_sha256)
                    handled=True
                elif resume_start:
                    resume_refs=self.start_continuation_unused(folder);self.continuation_failures(folder);self.verify_backup(folder);handled=True
                elif failures:
                    need(stage in['install','archive-lock','start','rollback-software'],'PREVIOUS_FAILURE_STOP_INSPECT_ORIGINAL');self.continuation_failures(folder)
                    self.verify_backup(folder);handled=True
                for pending in folder.glob('*.claim.json'):
                    if resume_start and pending.name=='start.claim.json':continue
                    if handled and pending.name=='backup.claim.json':continue
                    if handled and pending.name==FAILED_PREPARATION[0]and(folder/FAILED_PREPARATION[1]).exists():self.continuation_originals(folder);continue
                    need((folder/(pending.name[:-len('.claim.json')]+'.result.json')).exists(),'PREVIOUS_STAGE_PENDING_INSPECT_NO_RETRY')
            claim=folder/(stage+'.claim.json');need(not claim.exists(),'STAGE_ALREADY_CLAIMED_INSPECT_NO_RETRY')
            if starting:need(not(folder/'native.dispatch.json').exists(),'NATIVE_ALREADY_DISPATCHED_NO_RETRY')
            if starting:self.installed_archive_binding(folder)
            if starting:step('START_ROLE_PREFLIGHT',self.platform.start_role_precheck,object_category='CURRENT_PROCESS_TOKEN')
            claim_value={'stage':stage,'status':'PENDING','at':now(),'target_manifest_sha256':self.target_sha,'base_manifest_sha256':self.base_sha}
            if resume_start:claim_value['original_start_sha256']=digest(resume_refs)
            if continuing:claim_value.update(original_records_sha256=original_records_sha256,coordinator_confirmed_precopy=True)
            write_new(claim,claim_value)
            touched=False
            try:
                old_lock=folder/'archived-owner/sessions.lock.original'if(folder/'LOCK_ARCHIVED.json').exists()else self.state/'sessions.lock'
                step('OLD_LOCK_LEASE',leases.enter_context,self.platform.old_lock_lease(old_lock),object_category='ROOT_OWNER_LOCK')
                if stage=='prepare':
                    value=self.snapshot();step('PREPARED_RECEIPT_WRITE',write_new,folder/'PREPARED.json',value,object_category='EVIDENCE_RECEIPT')
                    step('PREPARE_RESERVATION_WRITE',write_new,self.ops/'C45-operation.json',{'operation_id':opid,'target_manifest_sha256':self.target_sha,'at':now()},object_category='EVIDENCE_RECEIPT')
                else:
                    baseline=read_json(folder/'PREPARED.json')
                    archived=folder/'archived-owner/sessions.lock.original'
                    has_archived=(folder/'LOCK_ARCHIVED.json').exists()
                    if stage in[CONTINUE_PREPARE,PROOF_PREPARE]:
                        self.precopy_layout(folder,[stage+'.claim.json']);refs=self.continuation_originals(folder)
                        need(digest(refs)==original_records_sha256,'CONTINUATION_ORIGINALS_CHANGED')
                        self.stable(baseline,self.snapshot(check_native_conflicts=False,prepared_folder=folder))
                        need(self.continuation_originals(folder)==refs,'CONTINUATION_ORIGINALS_CHANGED')
                        value={'schema':1,'status':'READY_FOR_EXPLICIT_SINGLE_BACKUP','operation_id':opid,'base_manifest_sha256':self.base_sha,'target_manifest_sha256':self.target_sha,'original_records':refs,'original_records_sha256':original_records_sha256,'boot_ticks':baseline['boot_ticks'],'state_watermark_sha256':digest(baseline['state_files'])}
                        write_new(folder/CONTINUE_PREPARED,value)
                    elif stage in['backup',CONTINUE_BACKUP]:
                        if stage==CONTINUE_BACKUP:
                            preparation=self.continuation_preparation(folder)
                            self.precopy_layout(folder,[CONTINUE_PREPARED,preparation+'.claim.json',preparation+'.result.json',CONTINUE_BACKUP+'.claim.json']);self.continuation_ready(folder,original_records_sha256)
                        self.stable(baseline,self.snapshot(check_native_conflicts=False,prepared_folder=folder))
                        if stage==CONTINUE_BACKUP:need(digest(self.continuation_originals(folder))==original_records_sha256,'CONTINUATION_ORIGINALS_CHANGED')
                        rows={}
                        for rel,spec in self.required_backups(baseline).items():
                            src=self.formal/spec['source_rel'];source=fingerprint(src)
                            need({k:source[k]for k in['bytes','sha256']}==spec['content'],'BACKUP_SOURCE_CHANGED')
                            local=copy_new(src,folder/spec['target_rel'],source)
                            rows[rel]={**spec,'backup_identity':{k:local[k]for k in['file_id','mtime_ns']}}
                        self.stable(baseline,self.snapshot(check_native_conflicts=False,prepared_folder=folder))
                        if stage==CONTINUE_BACKUP:need(digest(self.continuation_originals(folder))==original_records_sha256,'CONTINUATION_ORIGINALS_CHANGED')
                        value={'schema':2,'status':'READBACK_VERIFIED','base_manifest_sha256':self.base_sha,'prepared_sha256':fingerprint(folder/'PREPARED.json')['sha256'],'copies':rows,'preserved_in_place':baseline['state_files'],
                            'all_old_output_copied':False,'raw_output_tail_committed_as_business_success':False}
                        write_new(folder/'BACKED_UP.json',value)
                    elif stage=='install':
                        self.verify_backup(folder);self.stable(baseline,self.snapshot(prepared_folder=folder))
                        pack=self.package(self.target,self.target_sha)
                        for n,row in pack['files'].items():copy_new(self.target/n,folder/'staged'/n,row)
                        self.platform.validate_release(folder/'staged',self.formal,False)
                        self.stable(baseline,self.snapshot(prepared_folder=folder))
                        self.verify_backup(folder)
                        old=self.package(self.formal,self.base_sha)['files'];applied=[]
                        for n in sorted(pack['files'],key=lambda x:(x in ['source-manifest.json','release.json'],x)):
                            if n in old:need(fingerprint(self.formal/n)==old[n],'INSTALL_PREIMAGE_CHANGED')
                            else:need(not (self.formal/n).exists(),'INSTALL_NEW_FILE_EXISTS')
                            # Same-volume staged source; each rename is atomic. Whole-package failure stops, not automatic rollback.
                            touched=True;self.platform.replace(folder/'staged'/n,self.formal/n)
                            need(fingerprint(self.formal/n)['sha256']==pack['files'][n]['sha256'],'INSTALL_READBACK')
                            applied.append(n);write_new(folder/('installed-%03d.json'%len(applied)),{'file':n,'sha256':pack['files'][n]['sha256']})
                        self.software(True);self.stable(baseline,self.snapshot(True,prepared_folder=folder));value={'status':'INSTALLED_VERIFIED','files':applied};write_new(folder/'INSTALLED.json',value)
                    elif stage=='archive-lock':
                        read_json(folder/'INSTALLED.json');self.verify_backup(folder);self.stable(baseline,self.snapshot(True,prepared_folder=folder))
                        archived.parent.mkdir();need(not archived.exists(),'ARCHIVE_EXISTS')
                        self.stable(baseline,self.snapshot(True,prepared_folder=folder));self.verify_backup(folder);touched=True;self.platform.move_no_replace(self.state/'sessions.lock',archived)
                        need(fingerprint(archived)==baseline['state_files']['sessions.lock'],'ARCHIVED_LOCK_CHANGED')
                        self.stable(baseline,self.snapshot(True,archived,prepared_folder=folder),True);value={'status':'ARCHIVED_UNMODIFIED','sha256':fingerprint(archived)['sha256'],'old_exit_code':'NOT_OBSERVED'};write_new(folder/'LOCK_ARCHIVED.json',value)
                    elif starting:
                        read_json(folder/'LOCK_ARCHIVED.json');self.verify_backup(folder)
                        need(not (folder/'native.dispatch.json').exists(),'NATIVE_ALREADY_DISPATCHED_NO_RETRY')
                        self.stable(baseline,self.snapshot(True,archived,prepared_folder=folder),True);self.software(True)
                        audit=self.platform.start_preflight(self.formal,folder,baseline)
                        if audit is not None:write_new(folder/'START_SOURCE_AUDIT.json',audit)
                        self.stable(baseline,self.snapshot(True,archived,prepared_folder=folder),True)
                        self.verify_backup(folder)
                        dispatch={'status':'OUTCOME_PENDING_NO_RETRY','at':now(),'native_create_limit':1,'target_manifest_sha256':self.target_sha,'business_dispatches':0}
                        if resume_start:dispatch.update(start_stage=START_CONTINUE,original_start_sha256=digest(resume_refs))
                        write_new(folder/'native.dispatch.json',dispatch)
                        touched=True
                        # The owned launcher stays alive, drains redacted logs and records readiness/exit. Never retries Popen.
                        value=self.platform.start_once(self.formal,folder,baseline,self.preservation)
                    else:
                        need(not (folder/'native.dispatch.json').exists(),'ROLLBACK_AFTER_DISPATCH_REQUIRES_OBSERVATION_NO_AUTOMATIC_ACTION')
                        read_json(folder/'INSTALLED.json');self.verify_backup(folder)
                        self.stable(baseline,self.snapshot(True,archived if has_archived else None,prepared_folder=folder),has_archived)
                        pack=self.package(folder/'backup/software',self.base_sha)
                        for n,row in pack['files'].items():copy_new(folder/'backup/software'/n,folder/'rollback-staged'/n,row)
                        self.verify_backup(folder)
                        current=self.package(self.formal,self.target_sha)['files']
                        for n in pack['files']:
                            need(fingerprint(self.formal/n)==current[n],'ROLLBACK_SOURCE_CHANGED');touched=True;self.platform.replace(folder/'rollback-staged'/n,self.formal/n)
                        # Target-only helpers stay as non-executable unreferenced files; no deletion or state reversal.
                        self.package(self.formal,self.base_sha);value={'status':'SOFTWARE_ONLY_ROLLED_BACK','state_restored':False,'old_lock_restored':False,'extra_target_source_preserved':sorted(set(current)-set(pack['files']))};write_new(folder/'ROLLED_BACK.json',value)
                result={'stage':stage,'status':'COMPLETE','at':now(),'production_mutation_attempted':touched,'value':value}
                write_new(folder/(stage+'.result.json'),result);return result
            except BaseException as exc:
                known_no_runtime=starting and getattr(exc,'runtime_creation_state',None)=='NOT_CREATED'
                try:write_new(folder/(stage+'.failure.json'),{'stage':stage,'at':now(),'status':'REJECTED_RUNTIME_NOT_CREATED_NO_RETRY'if known_no_runtime else'UNKNOWN_STOP_NO_RETRY'if touched else'REJECTED_BEFORE_PRODUCTION_ACTION',
                    'production_mutation_attempted':touched,'error':error_projection(exc),'no_business_outcome_inferred':True})
                except BaseException:pass
                raise
    def required_backups(self,prepared):
        need(type(prepared)is dict and type(prepared.get('state_files'))is dict,'PREPARED_BACKUP_SHAPE')
        expected={}
        for n,content in self._base_files.items():expected['software/'+n]={'source_rel':n,'target_rel':'backup/software/'+n,'content':copy.deepcopy(content)}
        for n in MUTABLE:
            need(n in prepared['state_files'],'PREPARED_REQUIRED_STATE_MISSING');p=prepared['state_files'][n];fingerprint_shape(p)
            expected['state/'+n]={'source_rel':'state/'+n,'target_rel':'backup/state/'+n,'content':{k:p[k]for k in['bytes','sha256']}}
        p=prepared.get('runtime_settings');fingerprint_shape(p)
        expected['runtime/host.settings.json']={'source_rel':'host.settings.json','target_rel':'backup/runtime/host.settings.json','content':{k:p[k]for k in['bytes','sha256']}}
        return expected
    def verify_backup(self,folder):
        # Every consumer calls this same validator. The receipt never supplies the required set or source expectations.
        if(folder/'start.failure.json').exists():self.rejected_start_originals(folder)
        prepared=read_json(folder/'PREPARED.json',unique=True);receipt=read_json(folder/'BACKED_UP.json',unique=True)
        expected=self.required_backups(prepared)
        exact_object(receipt,{'schema','status','base_manifest_sha256','prepared_sha256','copies','preserved_in_place','all_old_output_copied','raw_output_tail_committed_as_business_success'},'BACKUP_RECEIPT_SHAPE')
        need(type(receipt['schema'])is int and receipt['schema']==2 and receipt['status']=='READBACK_VERIFIED'and receipt['base_manifest_sha256']==self.base_sha and receipt['prepared_sha256']==fingerprint(folder/'PREPARED.json')['sha256'],'BACKUP_RECEIPT_STATE_OR_BINDING')
        need(receipt['all_old_output_copied']is False and receipt['raw_output_tail_committed_as_business_success']is False and receipt['preserved_in_place']==prepared['state_files'],'BACKUP_PRESERVATION_BINDING')
        self.phase_complete(folder,'prepare',prepared)
        if (folder/'backup.failure.json').exists():
            self.continuation_failures(folder)
            key=self.continuation_ready(folder)
            self.phase_complete(folder,CONTINUE_BACKUP,receipt,{'original_records_sha256':key,'coordinator_confirmed_precopy':True})
        else:
            need(not any((folder/n).exists()for n in[CONTINUE_PREPARED,CONTINUE_PREPARE+'.claim.json',CONTINUE_PREPARE+'.result.json',CONTINUE_BACKUP+'.claim.json',CONTINUE_BACKUP+'.result.json',PROOF_PREPARE+'.claim.json',PROOF_PREPARE+'.result.json']),'CONTINUATION_ORIGINAL_FAILURE_MISSING')
            self.phase_complete(folder,'backup',receipt)
        need(type(receipt['copies'])is dict and set(receipt['copies'])==set(expected),'BACKUP_REQUIRED_SET_MISMATCH')
        for rel,row in receipt['copies'].items():
            exact_object(row,{'source_rel','target_rel','content','backup_identity'},'BACKUP_ROW_SHAPE')
            need(row['source_rel']==expected[rel]['source_rel']and row['target_rel']==expected[rel]['target_rel'],'BACKUP_SOURCE_OR_TARGET_MISMATCH')
            content_shape(row['content']);need(row['content']==expected[rel]['content'],'BACKUP_EXPECTED_CONTENT_MISMATCH')
            ident=row['backup_identity'];exact_object(ident,{'file_id','mtime_ns'},'BACKUP_LOCAL_IDENTITY_SHAPE')
            fingerprint_shape({**row['content'],**ident})
        actual=inventory(folder/'backup');need(set(actual)==set(expected),'BACKUP_ACTUAL_SET_MISMATCH')
        for rel,row in receipt['copies'].items():need(actual[rel]=={**expected[rel]['content'],**row['backup_identity']},'BACKUP_CHANGED')
        return{'required_files':len(expected),'source':'FIXED_35_SOFTWARE_PLUS_PREPARED_STATE_AND_SETTINGS','validated':True}
    def preservation(self,folder,baseline):
        self.package(self.formal,self.target_sha)
        old=read_json(folder/'backup/state/sessions.json');new=read_json(self.state/'sessions.json')
        for key in ['format','authorization_contract','machine_id','requests','bindings','previews','windows']:need(new.get(key)==old.get(key),'BUSINESS_STATE_CHANGED')
        need(set(new['instances'])==set(old['instances']),'INSTANCE_SET_CHANGED')
        for iid,row in old['instances'].items():
            want=copy.deepcopy(row)
            if row['state']not in ['CLOSED','BLOCKED','EXTERNALLY_SETTLED']:want['state']='UNKNOWN_NO_AUTO_REATTACH'
            need(new['instances'][iid]==want,'INSTANCE_STARTUP_CHANGE_OUTSIDE_CONTRACT')
        for rel,row in baseline['state_files'].items():
            if rel in MUTABLE:continue
            f=self.state/rel
            if rel in APPEND_LOGS:
                with f.open('rb')as h:b=h.read(row['bytes'])
                need(len(b)==row['bytes']and sha(b)==row['sha256'],'LOG_PREFIX_CHANGED')
            else:need(fingerprint(f)==row,'ORIGINAL_LEDGER_OR_OUTPUT_CHANGED')
        return{'business_unknown_hold_bindings_preserved':True,'original_output_bytes_preserved_in_place':True,'business_dispatches_by_tool':0}
