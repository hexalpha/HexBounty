#!/usr/bin/env python3
"""Add missing CA key usage without changing identity, key, validity or leaves."""
import hashlib,json,os,stat,subprocess,sys,tempfile
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.x509.oid import ExtensionOID
ROOT=Path.home()/'.local/share/hexbounty/phase47'

def main():
 ca=ROOT/'lab-ca.crt';key=ROOT/'lab-ca.key'
 for p in [ROOT,ca,key]:
  s=p.lstat()
  if p.is_symlink()or s.st_uid!=os.getuid()or s.st_mode&0o022:raise ValueError('development certificate paths must be operator-owned and protected')
 if stat.S_IMODE(key.stat().st_mode)!=0o600:raise ValueError('private key must be mode 0600')
 original=ca.read_bytes();cert=x509.load_pem_x509_certificate(original)
 try:
  ku=cert.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE)
  if ku.value.key_cert_sign:print('CA already includes keyCertSign; unchanged');return
  raise ValueError('existing explicit key usage requires separate review')
 except x509.ExtensionNotFound:pass
 private=serialization.load_pem_private_key(key.read_bytes(),password=None)
 def public(k):return k.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
 if public(private.public_key())!=public(cert.public_key())or cert.subject!=cert.issuer or not cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value.ca:raise ValueError('expected matching self-signed development CA')
 builder=x509.CertificateBuilder().subject_name(cert.subject).issuer_name(cert.issuer).public_key(cert.public_key()).serial_number(cert.serial_number).not_valid_before(cert.not_valid_before_utc).not_valid_after(cert.not_valid_after_utc)
 for ext in cert.extensions:builder=builder.add_extension(ext.value,ext.critical)
 builder=builder.add_extension(x509.KeyUsage(False,False,False,False,False,True,True,None,None),critical=True)
 corrected=builder.sign(private,cert.signature_hash_algorithm).public_bytes(serialization.Encoding.PEM)
 # Check every signed leaf before publishing any file. Trust material is never weakened.
 with tempfile.TemporaryDirectory(prefix='hexb-ca-check-')as tmp:
  candidate=Path(tmp)/'ca.crt';candidate.write_bytes(corrected)
  subprocess.run(['openssl','verify','-x509_strict','-CAfile',str(candidate),str(ROOT/'app.crt'),str(ROOT/'lab.crt')],check=True,capture_output=True)
 changes={ca:corrected}
 bundle=ROOT/'mcp-trust-ca.crt'
 if bundle.is_file()and original.strip()in bundle.read_bytes():changes[bundle]=bundle.read_bytes().replace(original.strip(),corrected.strip())
 result={'beforeSha256':hashlib.sha256(original).hexdigest(),'afterSha256':hashlib.sha256(corrected).hexdigest(),'keyIdentitySerialValidityPreserved':True,'leafCertificatesUnchanged':True,'notAfter':cert.not_valid_after_utc.isoformat(),'files':[str(p)for p in changes],'applied':False}
 if sys.argv[1:]==['--apply']:
  backup=ROOT/'ca-keyusage-backup';backup.mkdir(mode=0o700,exist_ok=True)
  for p,data in changes.items():
   s=p.lstat()
   if p.is_symlink()or s.st_uid!=os.getuid()or s.st_mode&0o022:raise ValueError('trust bundle path unsafe')
   b=backup/p.name
   if b.exists()and b.read_bytes()!=p.read_bytes():raise ValueError('existing backup differs; review before replacement')
   if not b.exists():b.write_bytes(p.read_bytes());b.chmod(0o600)
  for p,data in changes.items():
   with tempfile.NamedTemporaryFile(dir=ROOT,delete=False)as f:f.write(data);f.flush();os.fsync(f.fileno());os.fchmod(f.fileno(),stat.S_IMODE(p.stat().st_mode));tmp=f.name
   os.replace(tmp,p)
  result['applied']=True;result['backup']=str(backup)
 print(json.dumps(result,indent=2))
if __name__=='__main__':main()
