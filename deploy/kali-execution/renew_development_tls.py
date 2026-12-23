"""Renew expired disposable development certificates with the same keys and trust identity."""
import datetime,hashlib,json,os,stat,subprocess,tempfile
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import serialization
P=Path.home()/'.local/share/hexbounty/phase47';now=datetime.datetime.now(datetime.timezone.utc);changes={};receipt={'sameKeys':True,'files':[]}
def protected(p):
 s=p.lstat()
 if p.is_symlink()or s.st_uid!=os.getuid()or s.st_mode&0o022:raise ValueError('unsafe development TLS path')
 return s
protected(P)
def load(name):
 p=P/name;protected(p);return x509.load_pem_x509_certificate(p.read_bytes())
def key(name):
 p=P/name;s=protected(p)
 # Existing proxy UID101 reads its single bind-mounted leaf key. The host
 # parent is private0700; preserve that existing mount and key mode.
 assert stat.S_IMODE(s.st_mode)==(0o644 if name=='app.key'else 0o600)
 assert stat.S_IMODE(P.stat().st_mode)==0o700
 return serialization.load_pem_private_key(p.read_bytes(),None)
def pub(k):return k.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
def refresh(cert,signer,days):
 b=x509.CertificateBuilder().subject_name(cert.subject).issuer_name(cert.issuer).public_key(cert.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(minutes=5)).not_valid_after(now+datetime.timedelta(days=days))
 for extension in cert.extensions:b=b.add_extension(extension.value,extension.critical)
 return b.sign(signer,cert.signature_hash_algorithm).public_bytes(serialization.Encoding.PEM)
ca=load('lab-ca.crt');private=key('lab-ca.key');assert ca.subject==ca.issuer and pub(ca.public_key())==pub(private.public_key());assert ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
if all(load(name).not_valid_after_utc>now+datetime.timedelta(days=1)for name in ['lab-ca.crt','app.crt','lab.crt']):
 print('Development certificates do not require renewal; unchanged');raise SystemExit(0)
changes[P/'lab-ca.crt']=refresh(ca,private,30)
for name in ['app','lab']:
 cert=load(name+'.crt');leafkey=key(name+'.key');assert cert.issuer==ca.subject and pub(cert.public_key())==pub(leafkey.public_key());changes[P/(name+'.crt')]=refresh(cert,private,14)
bundle=P/'mcp-trust-ca.crt';protected(bundle);certificates=x509.load_pem_x509_certificates(bundle.read_bytes());matched=False;parts=[]
for cert in certificates:
 if cert.subject==ca.subject and cert.issuer==ca.issuer and pub(cert.public_key())==pub(ca.public_key()):parts.append(changes[P/'lab-ca.crt']);matched=True
 else:parts.append(cert.public_bytes(serialization.Encoding.PEM))
assert matched;changes[bundle]=b''.join(parts)
with tempfile.TemporaryDirectory(prefix='hexb-tls-renew-')as d:
 for path,data in changes.items():(Path(d)/path.name).write_bytes(data)
 subprocess.run(['openssl','verify','-x509_strict','-CAfile',str(Path(d)/'lab-ca.crt'),str(Path(d)/'app.crt'),str(Path(d)/'lab.crt')],check=True,capture_output=True)
backup=P/('tls-renewal-'+now.strftime('%Y%m%dT%H%M%SZ'));backup.mkdir(mode=0o700)
for path,data in changes.items():
 old=path.read_bytes();target=backup/path.name;target.write_bytes(old);target.chmod(0o600)
 mode=stat.S_IMODE(path.stat().st_mode)
 with tempfile.NamedTemporaryFile(dir=P,delete=False)as f:f.write(data);f.flush();os.fsync(f.fileno());os.fchmod(f.fileno(),mode);temp=f.name
 os.replace(temp,path);cert=x509.load_pem_x509_certificate(data)if path.name!='mcp-trust-ca.crt'else None
 receipt['files'].append({'path':str(path),'beforeSha256':hashlib.sha256(old).hexdigest(),'afterSha256':hashlib.sha256(data).hexdigest(),'notAfter':cert.not_valid_after_utc.isoformat()if cert else'unchanged additional certificates'})
receipt.update(backup=str(backup),tlsVerificationDisabled=False,privateKeysChanged=False);(Path(__file__).resolve().parents[2]/'docs/kali-execution/tls-renewal.json').write_text(json.dumps(receipt,indent=2)+'\n');print('Renewed expired development CA and two leaves; same keys, strict certificate verification PASS')
