import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.sun.net.httpserver.HttpServer;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.Executors;

/** Operator-loaded Montoya extension. No scan, shell, payload, or automatic send endpoint. */
public final class HexBountyBridge implements BurpExtension {
 static Path configPath(String explicit,String home) {
  // Desktop launchers need not inherit shell environment variables. The default
  // is the operator's existing private configuration, never a generated token.
  return explicit==null?Path.of(home,".local/share/hexbounty/phase100-apps/burp.properties"):Path.of(explicit);
 }
 private static String quote(String s) { return "\""+s.replace("\\","\\\\").replace("\"","\\\"").replace("\n","\\n").replace("\r","\\r")+"\""; }
 public void initialize(MontoyaApi api) {
  api.extension().setName("HexBounty bounded operator bridge");
  String stage="config_path";
  HttpServer[] allocatedServer={null};
  java.util.concurrent.ExecutorService[] allocatedExecutor={null};
  try {
   Path path=configPath(System.getenv("HEXB_BURP_BRIDGE_CONFIG"),System.getProperty("user.home"));
   if(!path.isAbsolute()||!Files.isRegularFile(path,LinkOption.NOFOLLOW_LINKS))throw new IllegalArgumentException("config file unavailable");
   stage="config_permissions";
   var perms=Files.getPosixFilePermissions(path);
   if(Files.isSymbolicLink(path)||perms.stream().anyMatch(p->p.name().startsWith("GROUP_")||p.name().startsWith("OTHERS_"))) throw new IllegalArgumentException("config must be private");
   Properties cfg=new Properties();try(var in=Files.newInputStream(path)){cfg.load(in);}
   stage="config_validation";
   String token=cfg.getProperty("token","");if(!token.matches("[A-Za-z0-9_-]{32,256}"))throw new IllegalArgumentException("token format invalid");
   URI origin=URI.create(cfg.getProperty("origin",""));
   if(!Set.of("http","https").contains(origin.getScheme())||!"127.0.0.1".equals(origin.getHost())||origin.getRawQuery()!=null||origin.getUserInfo()!=null||origin.getFragment()!=null||!(origin.getRawPath().isEmpty()||origin.getRawPath().equals("/")))throw new IllegalArgumentException("owned loopback origin required");
   int port=Integer.parseInt(cfg.getProperty("port","8556"));
   if(port<1024||port>65535)throw new IllegalArgumentException("port outside allowed range");
   stage="listener_bind";
   HttpServer server=HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"),port),8);
   allocatedServer[0]=server;
   var executor=Executors.newFixedThreadPool(2,r->{Thread t=new Thread(r,"hexbounty-burp-bridge");t.setDaemon(true);return t;});server.setExecutor(executor);allocatedExecutor[0]=executor;
   server.createContext("/", exchange->{
    int code=200;String body="{}";
    try {
     String auth=exchange.getRequestHeaders().getFirst("Authorization");
     if(auth==null||!MessageDigest.isEqual(auth.getBytes(StandardCharsets.UTF_8),("Bearer "+token).getBytes(StandardCharsets.UTF_8))) {code=403;body="{\"error\":\"denied\"}";}
     else if(exchange.getRequestMethod().equals("GET")&&exchange.getRequestURI().getPath().equals("/status")) {
      body="{\"connected\":true,\"version\":"+quote(api.burpSuite().version().toString())+",\"interface\":\"Montoya\",\"activeScanEnabled\":false,\"scopeOrigin\":"+quote(origin.toString())+"}";
     } else if(exchange.getRequestMethod().equals("GET")&&exchange.getRequestURI().getPath().equals("/history")) {
      var items=new ArrayList<String>();
      for(var h:api.proxy().history()) {
       URI u=URI.create(h.request().url());
       if(Objects.equals(u.getScheme(),origin.getScheme())&&Objects.equals(u.getHost(),origin.getHost())&&u.getPort()==origin.getPort()&&api.scope().isInScope(u.toString())) {
        // Never export headers, query strings, cookies, bodies or session tokens.
        items.add("{\"url\":"+quote(new URI(u.getScheme(),null,u.getHost(),u.getPort(),u.getPath(),null,null).toString())+",\"method\":"+quote(h.request().method())+",\"status\":"+(h.hasResponse()?h.response().statusCode():0)+"}");
        if(items.size()==100)break;
       }
      }
      body="{\"history\":["+String.join(",",items)+"],\"metadataOnly\":true}";
     } else if(exchange.getRequestMethod().equals("POST")&&exchange.getRequestURI().getPath().equals("/repeater")) {
      byte[] raw=exchange.getRequestBody().readNBytes(2049);if(raw.length>2048)throw new IllegalArgumentException();
      URI u=URI.create(new String(raw,StandardCharsets.UTF_8));
      if(!Objects.equals(u.getScheme(),origin.getScheme())||!Objects.equals(u.getHost(),origin.getHost())||u.getPort()!=origin.getPort()||u.getRawQuery()!=null||u.getUserInfo()!=null||!api.scope().isInScope(u.toString()))throw new IllegalArgumentException();
      api.repeater().sendToRepeater(HttpRequest.httpRequestFromUrl(u.toString()),"HexBounty operator handoff");body="{\"handedToRepeater\":true,\"networkRequestSent\":false}";
     } else {code=404;body="{\"error\":\"unsupported endpoint\"}";}
    }catch(Exception e){code=400;body="{\"error\":\"invalid scoped request\"}";}
    byte[] data=body.getBytes(StandardCharsets.UTF_8);exchange.getResponseHeaders().set("Content-Type","application/json");exchange.sendResponseHeaders(code,data.length);try(var out=exchange.getResponseBody()){out.write(data);}exchange.close();
   });
   stage="unload_registration";api.extension().registerUnloadingHandler(()->{server.stop(0);executor.shutdownNow();});stage="listener_start";server.start();api.logging().logToOutput("Authenticated bridge bound to 127.0.0.1:"+port+"; no active scanning or automatic requests.");
  }catch(Exception e){
   if(allocatedServer[0]!=null)allocatedServer[0].stop(0);
   if(allocatedExecutor[0]!=null)allocatedExecutor[0].shutdownNow();
   api.logging().logToError("HexBounty bridge disabled at "+stage+": "+e.getClass().getSimpleName());
   for(StackTraceElement frame:e.getStackTrace()) if(frame.getClassName().equals("HexBountyBridge"))api.logging().logToError("  at "+frame.getClassName()+"."+frame.getMethodName()+":"+frame.getLineNumber());
  }
 }
}
