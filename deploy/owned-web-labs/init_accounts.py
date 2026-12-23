#!/usr/bin/env python3
"""One-shot owned fixture initialization. CREATE/INSERT only on an empty DVWA DB."""
import hashlib,http.cookiejar,json,re,secrets,subprocess,time,urllib.error,urllib.parse,urllib.request
from html.parser import HTMLParser
from pathlib import Path
from setup_native import docker,PRIVATE
class Inputs(HTMLParser):
 def __init__(self):super().__init__();self.fields={}
 def handle_starttag(self,tag,attrs):
  a=dict(attrs)
  if tag=='input'and a.get('name'):self.fields[a['name']]=a.get('value','')
class LocalRedirect(urllib.request.HTTPRedirectHandler):
 def __init__(self,origin):self.origin=origin
 def redirect_request(self,req,fp,code,msg,headers,newurl):
  assert urllib.parse.urlsplit(newurl)[:2]==urllib.parse.urlsplit(self.origin)[:2],'external auth redirect rejected'
  return super().redirect_request(req,fp,code,msg,headers,newurl)
def client(origin):
 jar=http.cookiejar.CookieJar();return urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPCookieProcessor(jar),LocalRedirect(origin)),jar
def fetch(c,url,data=None):
 req=urllib.request.Request(url,data=None if data is None else urllib.parse.urlencode(data).encode(),headers={'Content-Type':'application/x-www-form-urlencoded'})
 with c.open(req,timeout=15)as r:return r.status,r.geturl(),r.read(262145).decode(errors='replace')
def cookie(jar):return '; '.join(c.name+'='+c.value for c in jar)
def main():
 credentials_file=PRIVATE/'credentials.json';credentials=json.loads(credentials_file.read_text());sessions={};receipt={}
 dbcmd=['docker','--context','rootless','exec','-i','hexbounty-v9-dvwa-db','sh','-c','MYSQL_PWD="$MYSQL_PASSWORD" mariadb --user="$MYSQL_USER" --batch --skip-column-names dvwa']
 def query(sql):return subprocess.run(dbcmd,input=sql,text=True,capture_output=True,check=True).stdout.strip()
 count=int(query("SELECT count(*) FROM information_schema.tables WHERE TABLE_SCHEMA='dvwa';"));receipt['dvwaTablesBefore']=count
 if count==0:
  credentials.setdefault('dvwaUser','hexlab');credentials.setdefault('dvwaPassword',secrets.token_urlsafe(8))
  schema="""CREATE TABLE users (user_id int(6),first_name varchar(15),last_name varchar(15),user varchar(15),password varchar(32),avatar varchar(70),last_login TIMESTAMP,failed_login INT(3),role VARCHAR(20) DEFAULT 'user',account_enabled TINYINT(1) DEFAULT 1,PRIMARY KEY(user_id));
CREATE TABLE access_log (id INT AUTO_INCREMENT PRIMARY KEY,user_id INT NOT NULL,target_id INT NOT NULL,action VARCHAR(50) NOT NULL,timestamp DATETIME NOT NULL,FOREIGN KEY(user_id) REFERENCES users(user_id),FOREIGN KEY(target_id) REFERENCES users(user_id)) ENGINE=InnoDB;
CREATE TABLE security_log (id INT AUTO_INCREMENT PRIMARY KEY,user_id INT NOT NULL,target_id INT NOT NULL,action VARCHAR(50) NOT NULL,timestamp DATETIME NOT NULL,ip_address VARCHAR(45) NOT NULL,FOREIGN KEY(user_id) REFERENCES users(user_id),FOREIGN KEY(target_id) REFERENCES users(user_id)) ENGINE=InnoDB;
CREATE TABLE guestbook (comment_id SMALLINT UNSIGNED NOT NULL AUTO_INCREMENT,comment varchar(300),name varchar(100),PRIMARY KEY(comment_id));
"""
  password_hash=hashlib.md5(credentials['dvwaPassword'].encode()).hexdigest();schema+="INSERT INTO users VALUES(1,'Owned','Fixture','hexlab','"+password_hash+"','/hackable/users/admin.jpg',NOW(),0,'user',1);"
  query(schema);receipt['dvwaInitializedWithoutDropResetOrOtherUserData']=True
 credentials_file.write_text(json.dumps(credentials));credentials_file.chmod(0o600)
 ports={name:int(docker('port','hexbounty-v9-'+name+'-edge','8080').stdout.strip().rsplit(':',1)[1])for name in ['dvwa','webgoat']}
 origin='http://127.0.0.1:'+str(ports['dvwa']);c,jar=client(origin);status,url,html=fetch(c,origin+'/login.php');parser=Inputs();parser.feed(html);token=parser.fields.get('user_token','');status,url,html=fetch(c,origin+'/login.php',{'username':credentials['dvwaUser'],'password':credentials['dvwaPassword'],'Login':'Login','user_token':token});assert '/login.php'not in urllib.parse.urlsplit(url).path,'owned DVWA login failed'
 sessions['dvwaCookie']='; '.join(v for v in cookie(jar).split('; ')if not v.startswith('security='));sessions['dvwaPort']=ports['dvwa'];receipt['dvwaAuthenticated']=True
 origin='http://127.0.0.1:'+str(ports['webgoat']);c,jar=client(origin)
 if not credentials.get('webgoatRegistered'):
  credentials['webgoatUser']=credentials['webgoatUser'].replace('_','-');credentials['webgoatPassword']=credentials['webgoatPassword'][:8]
  status,url,html=fetch(c,origin+'/WebGoat/registration');parser=Inputs();parser.feed(html);fields={k:v for k,v in parser.fields.items()if k.startswith('_')};fields.update(username=credentials['webgoatUser'],password=credentials['webgoatPassword'],matchingPassword=credentials['webgoatPassword'],agree=parser.fields.get('agree')or'agree');status,url,html=fetch(c,origin+'/WebGoat/register.mvc',fields);assert '/registration'not in url and 'register.mvc'not in url,'owned WebGoat registration rejected';credentials['webgoatRegistered']=True;credentials_file.write_text(json.dumps(credentials));credentials_file.chmod(0o600)
 else:
  status,url,html=fetch(c,origin+'/WebGoat/login');status,url,html=fetch(c,origin+'/WebGoat/login',{'username':credentials['webgoatUser'],'password':credentials['webgoatPassword']});assert '/login'not in url,'owned WebGoat login rejected'
 status,url,html=fetch(c,origin+'/WebGoat/service/lessonoverview.mvc/HttpBasics');overview=json.loads(html);names=[r['assignment']['name']for r in overview if isinstance(r.get('assignment'),dict)];name=next(n for n in names if n.endswith('HttpBasicsLesson'));sessions.update(webgoatCookie=cookie(jar),webgoatPort=ports['webgoat'],webgoatAssignment=name);receipt.update(webgoatAuthenticated=True,webgoatLesson='HttpBasics',webgoatAssignment=name,webgoatAssignmentCount=len(names))
 fd=__import__('os').open(PRIVATE/'sessions.json',__import__('os').O_CREAT|__import__('os').O_WRONLY|__import__('os').O_TRUNC,0o600)
 with __import__('os').fdopen(fd,'w')as f:json.dump(sessions,f)
 dest=Path(__file__).resolve().parents[2]/'docs/phase90-evidence';(dest/'native-account-setup.json').write_text(json.dumps(receipt,indent=2)+'\n');print(json.dumps(receipt))
if __name__=='__main__':main()
