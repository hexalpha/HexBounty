# Own temporary read-only integration fixture. Credentials are read from private file, never argv.
$LOAD_PATH.unshift('/usr/share/metasploit-framework/lib')
require '/usr/share/metasploit-framework/config/boot'
require 'msfenv'
require 'msf/core/rpc/v10/service'
require 'json'
cfg=JSON.parse(File.read(ARGV.fetch(0)))
framework=Msf::Simple::Framework.create('DisableDatabase'=>true)
service=Msf::RPC::Service.new(framework,:host=>'127.0.0.1',:port=>cfg.fetch('port'),:uri=>'/api/',:ssl=>true,:cert=>cfg.fetch('certificate'),:users=>[[cfg.fetch('username'),cfg.fetch('password')]])
class << service
 alias_method :unfiltered_process, :process
 def process(req)
  method=MessagePack.unpack(req.body)[0]
  allowed=%w[auth.login auth.logout core.version module.search module.info module.options job.list session.list db.workspaces db.hosts db.services]
  raise Msf::RPC::Exception.new(403, 'Read-only fixture') unless allowed.include?(method)
  unfiltered_process(req)
 end
end
# Restrict the fixture server itself, in addition to the client allowlist.
service.handlers.delete('console');service.handlers.delete('plugin')
trap('TERM'){service.stop;exit(0)}
service.start
puts 'Owned read-only Metasploit RPC fixture ready';STDOUT.flush
service.wait
