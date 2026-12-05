"""RC2 deployment toolkit. Trusted host/guest operator only; synthetic, never GO.
No installer, credentials, remote listener, arbitrary QEMU arguments or auto elevation.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile

BASE = 'a02d56ebf6b9e93a3df1228f6b66ffc9b807c745'
RC2_SHA = '79e267e88c3d35634066b29436d99e35d8b365885660ab69f8a95b94e02f9eaa'
TESTS = 1311
TOOLKIT_TESTS = 42
TOOLKIT_FILES = ('deploy_vm.py','deploy_trust.py','test_deploy.py')
FLAGS = dict(real_data_allowed=False, real_model_allowed=False, orders_enabled=False, production_allowed=False, broker_allowed=False, real_accounts_allowed=False)
SHARED = {'9p','virtiofs','vboxsf','hgfs','cifs','smb3','nfs','nfs4','fuse.sshfs','fuse.virtiofs'}

class Refused(ValueError): pass

def need(ok, code):
    if not ok: raise Refused(code)

def pin(x): return type(x) is str and re.fullmatch('[0-9a-f]{64}', x) is not None

def sha(path):
    p=Path(path); s=p.lstat();need(stat.S_ISREG(s.st_mode) and s.st_nlink==1,'REGULAR_FILE_REQUIRED')
    h=hashlib.sha256()
    with p.open('rb') as f:
        for block in iter(lambda:f.read(1024*1024),b''): h.update(block)
    return h.hexdigest()

def canonical(obj): return json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')

def pairs(items):
    obj={}
    for k,v in items:
        need(k not in obj,'DUPLICATE_KEY');obj[k]=v
    return obj

def load(path):
    p=Path(path);need(p.lstat().st_size<=2_000_000,'JSON_SIZE');sha(p)
    return json.loads(p.read_bytes(),object_pairs_hook=pairs,parse_constant=lambda x: (_ for _ in ()).throw(Refused('JSON_CONSTANT')))

def write(path,obj):
    with Path(path).open('xb') as f:
        f.write(canonical(obj)+b'\n');f.flush();os.fsync(f.fileno())

def verify_pin(path,expected):
    need(pin(expected) and sha(path)==expected,'FILE_PIN');return str(Path(path).resolve())

def path_arg(path):
    # Resolve symlinked parents (macOS /var -> /private/var) so alias detection compares real paths.
    p=str(Path(path).resolve(strict=False));need(not any(c in p for c in ',\n\r\x00'),'QEMU_PATH');return p

def mac_host():
    need(sys.platform=='darwin' and platform.machine()=='arm64' and os.geteuid()!=0,'MAC_ARM64_NONROOT_REQUIRED')

def check_inputs(qemu,firmware,image,media,pins):
    need(type(pins) is dict and set(pins)=={'qemu','firmware','image','media'},'VM_INPUT_PINS')
    names=dict(qemu=qemu,firmware=firmware,image=image,media=media)
    return {k:path_arg(verify_pin(v,pins[k])) for k,v in names.items()}

def vm_args(paths,disk,cpus=4,memory=8192):
    need(set(paths)=={'qemu','firmware','image','media'},'VM_PATHS')
    need(type(cpus) is int and 2<=cpus<=8 and type(memory) is int and 4096<=memory<=16384,'VM_RESOURCES')
    q,fw,m=(path_arg(paths[k]) for k in ('qemu','firmware','media'));d=path_arg(disk)
    need(len({q,fw,m,d,path_arg(paths['image'])})==5,'VM_PATH_ALIAS')
    return [q,'-no-user-config','-nodefaults','-machine','virt','-accel','hvf','-cpu','host','-smp',str(cpus),'-m',str(memory),'-display','none','-monitor','none','-serial','stdio','-nic','none','-no-reboot','-bios',fw,
            '-drive',f'file={d},if=none,format=raw,id=guest','-device','virtio-blk-device,drive=guest',
            '-drive',f'file={m},if=none,format=raw,readonly=on,id=transfer','-device','virtio-blk-device,drive=transfer']

def vm_prepare(work,qemu,firmware,image,media,pins,cpus=4,memory=8192):
    mac_host();paths=check_inputs(qemu,firmware,image,media,pins)
    p=Path(work).absolute();need(not p.exists() and not p.is_symlink(),'VM_WORK_EXISTS')
    cmd=vm_args(paths,p/'guest.raw',cpus,memory)
    p.mkdir(mode=0o700);os.chmod(p,0o700)
    with open(paths['image'],'rb') as src,(p/'guest.raw').open('xb') as dst:
        os.chmod(p/'guest.raw',0o600);shutil.copyfileobj(src,dst,1024*1024);dst.flush();os.fsync(dst.fileno())
    verify_pin(p/'guest.raw',pins['image'])
    result=dict(version='RC2-DEPLOY-VM-1',base=BASE,paths=paths,pins=pins,cpus=cpus,memory=memory,command=cmd,**FLAGS)
    write(p/'vm-plan.json',result);return result

def vm_launch(work,plan_pin):
    mac_host();p=Path(work).absolute();need(p.is_dir() and not p.is_symlink() and p.stat().st_uid==os.getuid() and p.stat().st_mode&0o077==0,'PRIVATE_VM_WORK')
    verify_pin(p/'vm-plan.json',plan_pin);plan=load(p/'vm-plan.json')
    need(set(plan)=={'version','base','paths','pins','cpus','memory','command',*FLAGS} and plan['version']=='RC2-DEPLOY-VM-1' and plan['base']==BASE and all(plan[k] is False for k in FLAGS),'VM_PLAN')
    paths=check_inputs(**plan['paths'],pins=plan['pins']);cmd=vm_args(paths,p/'guest.raw',plan['cpus'],plan['memory']);need(cmd==plan['command'],'VM_COMMAND')
    # First boot only; subsequent boot requires new reviewed image/plan. Never silently accept a changed disk.
    verify_pin(p/'guest.raw',plan['pins']['image']);need(os.access(paths['qemu'],os.X_OK),'QEMU_EXECUTABLE')
    fd=os.open(p/'launch.lock',os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600);os.close(fd)
    try:
        (p/'home').mkdir(mode=0o700)
        return subprocess.run(cmd,cwd=p,env={'HOME':str(p/'home'),'PATH':'/usr/bin:/bin','LANG':'C','TMPDIR':str(p)},check=False).returncode
    finally:
        (p/'launch.lock').unlink()

def observed_guest():
    linux=sys.platform=='linux';interfaces=[];mounts=[]
    if linux:
        interfaces=sorted(p.name for p in Path('/sys/class/net').iterdir())
        for row in Path('/proc/self/mountinfo').read_text().splitlines():
            tail=row.split(' - ',1)
            if len(tail)==2: mounts.append(tail[1].split()[0])
    return dict(linux=linux,machine=platform.machine(),kernel=platform.release(),python=sys.version.split()[0],uid=os.geteuid(),interfaces=interfaces,mount_types=sorted(set(mounts)),host_verified=False)

def guest_precheck(info):
    return info['linux'] is True and info['machine'] in ('aarch64','arm64') and info['uid']==0 and info['interfaces']==['lo'] and not set(info['mount_types'])&SHARED and not any(t.startswith('fuse.') for t in info['mount_types'])

def release_extract(archive,target,expected):
    verify_pin(archive,expected);need(expected==RC2_SHA,'RC2_BASE_PIN')
    p=Path(target);need(not p.exists(),'EXTRACT_EXISTS');p.mkdir(mode=0o700)
    with zipfile.ZipFile(archive) as z:
        names=set();total=0
        for i in z.infolist():
            n=i.filename;parts=n.split('/');mode=(i.external_attr>>16)&0o170000
            need(n not in names and all(x not in ('','.','..') for x in parts) and '\\' not in n and not any(ord(c)<32 for c in n) and not i.is_dir() and mode in (0,stat.S_IFREG),'ZIP_MEMBER')
            total+=i.file_size;need(len(names)<500 and i.file_size<=32_000_000 and total<=200_000_000,'ZIP_LIMIT');names.add(n)
            dst=p.joinpath(*parts);dst.parent.mkdir(parents=True,exist_ok=True)
            with dst.open('xb') as f:f.write(z.read(i))
        need(len(names)==260,'RC2_INVENTORY')
    return p

def run_logged(args,root,log,timeout):
    with Path(log).open('xb') as stream:
        ret=subprocess.run([sys.executable,'-B',*args],cwd=root,env={'PATH':'/usr/bin:/bin','LANG':'C','HOME':str(root),'PYTHONNOUSERSITE':'1'},stdout=stream,stderr=subprocess.STDOUT,timeout=timeout,check=False)
        stream.flush();os.fsync(stream.fileno())
    need(ret.returncode==0,'SUBPROCESS_FAILED:'+Path(log).name)
    return sha(log)

def check_test_log(text,expected=TESTS):
    runs=re.findall(r'^Ran (\d+) tests? in [0-9.]+s\s*$',text,re.M)
    need(runs==[str(expected)] and text.strip().endswith('\nOK'),'FULL_TEST_COUNT_OR_STATUS')

def toolkit_inventory(directory,manifest,expected):
    verify_pin(manifest,expected);m=load(manifest)
    need(type(m) is dict and set(m)==set(TOOLKIT_FILES),'TOOLKIT_INVENTORY')
    for name in TOOLKIT_FILES:verify_pin(Path(directory)/name,m[name])
    return m

def guest_accept(archive,envelope,key,pins,output,toolkit_manifest=None,toolkit_manifest_pin=None):
    info=observed_guest();need(guest_precheck(info),'ARM64_OFFLINE_GUEST_REQUIRED')
    need(type(pins) is dict and set(pins)=={'archive_sha256','envelope_pin','key_pin'} and all(pin(v) for v in pins.values()),'RELEASE_PINS')
    need(pins['archive_sha256']==RC2_SHA,'BASE_PIN');verify_pin(key,pins['key_pin'])
    toolkit=Path(__file__).resolve().parent;inventory=toolkit_inventory(toolkit,toolkit_manifest,toolkit_manifest_pin)
    # Operator must verify toolkit itself before execution; this checks the frozen original RC2 package.
    a,e,k=map(lambda v:str(Path(v).resolve()),(archive,envelope,key))
    out=Path(output).absolute();need(not out.exists() and not out.is_symlink(),'OUTPUT_EXISTS');out.mkdir(mode=0o700)
    write(out/'guest-precheck.json',info)
    root=release_extract(a,out/'rc2-source',pins['archive_sha256'])
    logs={}
    logs['release.log']=run_logged(['rc2_release.py','verify-release','--archive',a,'--envelope',e,'--public-key',k,'--envelope-pin',pins['envelope_pin'],'--key-pin',pins['key_pin']],root,out/'release.log',60)
    logs['tests.log']=run_logged(['-m','unittest','-v'],root,out/'tests.log',3600);check_test_log((out/'tests.log').read_text())
    logs['prepare.log']=run_logged(['rc2_release.py','prepare'],root,out/'prepare.log',60)
    reg=load(out/'prepare.log');need(pin(reg['registration_pin']),'REGISTRATION')
    logs['run.log']=run_logged(['rc2_release.py','run','--output',str(out/'research'),'--registration-pin',reg['registration_pin']],root,out/'run.log',7200)
    result=load(out/'run.log');write(out/'anchor.json',result['anchor'])
    logs['audit.log']=run_logged(['rc2_release.py','audit','--output',str(out/'research'),'--anchor',str(out/'anchor.json')],root,out/'audit.log',7200)
    audit=load(out/'audit.log');need(audit['local_synthetic_valid'] is True and audit['release_real_world']=='NO-GO' and all(audit[k] is False for k in ('real_data_allowed','real_model_allowed','orders_enabled','production_allowed')),'AUDIT_FLAGS')
    # Preserve the original registration in rc2-source. Test new files in a separate copy.
    testroot=out/'toolkit-source';shutil.copytree(root,testroot,ignore=shutil.ignore_patterns('__pycache__'))
    for name in TOOLKIT_FILES:
        dest=testroot/name;need(not dest.exists(),'TOOLKIT_COLLISION');shutil.copyfile(toolkit/name,dest);verify_pin(dest,inventory[name])
    logs['toolkit-tests.log']=run_logged(['-m','unittest','-v','test_deploy'],testroot,out/'toolkit-tests.log',600);check_test_log((out/'toolkit-tests.log').read_text(),TOOLKIT_TESTS)
    after=observed_guest();need(guest_precheck(after),'GUEST_CHANGED')
    report=dict(version='RC2-DEPLOY-GUEST-1',base=BASE,archive_sha256=RC2_SHA,guest=info,guest_after=after,tests=TESTS,toolkit_tests=TOOLKIT_TESTS,toolkit_manifest_pin=toolkit_manifest_pin,log_sha256=logs,anchor_sha256=sha(out/'anchor.json'),local_guest_tests_pass=True,mac_host_verified=False,decision='NO-GO',**FLAGS)
    write(out/'guest-report.json',report);return report

def status():
    info=observed_guest();return dict(version='RC2-DEPLOY-1',base=BASE,observed=info,guest_precheck=guest_precheck(info),mac_host_verified=False,external_witness_verified=False,third_party_audit_verified=False,cloud_ci_verified=False,decision='NO-GO',**FLAGS)

def main(argv=None):
    p=argparse.ArgumentParser(allow_abbrev=False);s=p.add_subparsers(dest='cmd',required=True);s.add_parser('status',allow_abbrev=False)
    a=s.add_parser('vm-prepare',allow_abbrev=False)
    for k in ('work','qemu','firmware','image','media','pins'):a.add_argument('--'+k,required=True)
    a.add_argument('--cpus',type=int,default=4);a.add_argument('--memory',type=int,default=8192)
    a=s.add_parser('vm-launch',allow_abbrev=False);a.add_argument('--work',required=True);a.add_argument('--plan-pin',required=True)
    a=s.add_parser('guest-accept',allow_abbrev=False)
    for k in ('archive','envelope','key','pins','output','toolkit-manifest','toolkit-manifest-pin'):a.add_argument('--'+k,required=True)
    x=p.parse_args(argv);kw=vars(x).copy();cmd=kw.pop('cmd')
    if 'pins' in kw:kw['pins']=load(kw['pins'])
    if cmd=='vm-launch':return vm_launch(**kw)
    result={'status':status,'vm-prepare':vm_prepare,'guest-accept':guest_accept}[cmd](**kw);print(canonical(result).decode());return 0

if __name__=='__main__':raise SystemExit(main())
