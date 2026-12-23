import java.lang.reflect.*;
import java.net.URI;
import java.net.http.*;
import java.nio.file.*;
import java.util.*;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.extension.ExtensionUnloadingHandler;
import burp.api.montoya.internal.ObjectFactoryLocator;
import burp.api.montoya.internal.MontoyaObjectFactory;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;

/** Isolated API fixture, never native Burp acceptance. No physical target requests. */
public class BridgeContractTest {
 static ExtensionUnloadingHandler unload;
 static String origin;
 static int handoffs;
 static Object fake(Class<?> type) {
  return Proxy.newProxyInstance(type.getClassLoader(),new Class[]{type},(p,m,a)->{
   if(m.getName().equals("registerUnloadingHandler")){unload=(ExtensionUnloadingHandler)a[0];return null;}
   if(m.getName().equals("sendToRepeater")){handoffs++;return null;}
   if(m.getName().equals("isInScope"))return a[0].toString().startsWith(origin+"/");
   if(m.getName().equals("url"))return origin+"/owned?private_value=redaction_check";
   if(m.getName().equals("method"))return "GET";
   if(m.getName().equals("statusCode"))return (short)200;
   if(m.getName().equals("hasResponse"))return true;
   if(m.getName().equals("history"))return List.of(fake(ProxyHttpRequestResponse.class));
   if(m.getReturnType()==String.class)return "isolated Montoya API contract fixture";
   if(m.getReturnType()==boolean.class)return false;
   if(m.getReturnType()==int.class)return 0;
   if(m.getReturnType()==long.class)return 0L;
   if(m.getReturnType()==void.class)return null;
   if(m.getReturnType()==List.class)return List.of();
   if(m.getReturnType().isInterface())return fake(m.getReturnType());
   return null;
  });
 }
 static void expect(boolean value,String reason){if(!value)throw new AssertionError(reason);}
 public static void main(String[]args)throws Exception {
  expect(HexBountyBridge.configPath(null,"/home/operator").equals(Path.of("/home/operator/.local/share/hexbounty/phase100-apps/burp.properties")),"desktop private configuration default changed");
  expect(HexBountyBridge.configPath("/private/explicit.properties","/home/operator").equals(Path.of("/private/explicit.properties")),"explicit configuration ignored");
  expect(!HexBountyBridge.configPath("","/home/operator").isAbsolute(),"invalid explicit configuration silently fell back");
  var cfg=new Properties();try(var in=Files.newInputStream(Path.of(System.getenv("HEXB_BURP_BRIDGE_CONFIG")))){cfg.load(in);}
  origin=cfg.getProperty("origin");
  var previous=ObjectFactoryLocator.FACTORY;
  ObjectFactoryLocator.FACTORY=(MontoyaObjectFactory)fake(MontoyaObjectFactory.class);
  var client=HttpClient.newHttpClient();String base="http://127.0.0.1:"+cfg.getProperty("port");
  try {
   for(int round=0;round<2;round++) {
    unload=null;new HexBountyBridge().initialize((MontoyaApi)fake(MontoyaApi.class));
    expect(unload!=null,"initialization/unload registration failed");
    try {
     expect(client.send(HttpRequest.newBuilder(URI.create(base+"/status")).GET().build(),HttpResponse.BodyHandlers.ofString()).statusCode()==403,"unauthenticated access");
     expect(client.send(HttpRequest.newBuilder(URI.create(base+"/status")).header("Authorization","Bearer invalid").GET().build(),HttpResponse.BodyHandlers.ofString()).statusCode()==403,"invalid token accepted");
     for(String path:List.of("/status","/history")) {
      var r=client.send(HttpRequest.newBuilder(URI.create(base+path)).header("Authorization","Bearer "+cfg.getProperty("token")).GET().build(),HttpResponse.BodyHandlers.ofString());
      expect(r.statusCode()==200,path+" rejected");
      if(path.equals("/history"))expect(r.body().contains("/owned")&&!r.body().contains("private_value"),"history metadata redaction failed");
     }
     var allowed=client.send(HttpRequest.newBuilder(URI.create(base+"/repeater")).header("Authorization","Bearer "+cfg.getProperty("token")).POST(HttpRequest.BodyPublishers.ofString(origin+"/owned")).build(),HttpResponse.BodyHandlers.ofString());
     expect(allowed.statusCode()==200&&handoffs==round+1,"manual Repeater handoff failed");
     var denied=client.send(HttpRequest.newBuilder(URI.create(base+"/repeater")).header("Authorization","Bearer "+cfg.getProperty("token")).POST(HttpRequest.BodyPublishers.ofString("http://192.0.2.1/")).build(),HttpResponse.BodyHandlers.ofString());
     expect(denied.statusCode()==400&&handoffs==round+1,"out-of-scope handoff allowed");
    }finally{unload.extensionUnloaded();}
    try(var socket=new java.net.ServerSocket()){socket.bind(new java.net.InetSocketAddress("127.0.0.1",Integer.parseInt(cfg.getProperty("port"))));}
   }
   long deadline=System.nanoTime()+2_000_000_000L;
   while(Thread.getAllStackTraces().keySet().stream().anyMatch(t->t.isAlive()&&t.getName().equals("hexbounty-burp-bridge"))&&System.nanoTime()<deadline)Thread.sleep(10);
   expect(Thread.getAllStackTraces().keySet().stream().noneMatch(t->t.isAlive()&&t.getName().equals("hexbounty-burp-bridge")),"bridge worker thread leak");
  }finally{ObjectFactoryLocator.FACTORY=previous;}
  System.out.println("Montoya isolated contract PASS: two load/unload cycles, missing/invalid token denial, status, non-empty redacted history, manual Repeater handoff, out-of-scope denial, port release, no worker thread leak. Native Burp NOT TESTED.");
 }
}
