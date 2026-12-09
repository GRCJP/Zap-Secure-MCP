// Round 6: runs the REAL generated guard script in GraalJS (the engine ZAP uses) against
// ZAP's own HttpMessage / URI / ScriptVars classes, so the Python mirror guard.decide() can
// be compared verdict-by-verdict. Usage:
//   java -cp <zap jar>:<zap lib/*>:<graaljs libs/*>:. GuardGraalParity guard.js cases.tsv
// cases.tsv: method \t url \t state (k=v;k=v, value NOW-<ms> = current time minus ms)
//            [\t ZAP HttpSender initiator, default 2 = active scanner]
// Output per case: reason (or SENT) \t zmg.wseq \t zmg.wn.0 \t final request host
//                  \t zmg.ln.0 (round 6b: login budget) \t initiator in the last write record
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import javax.script.*;
import org.apache.commons.httpclient.URI;
import org.graalvm.polyglot.Context;
import org.graalvm.polyglot.HostAccess;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.zaproxy.zap.extension.script.ScriptVars;
import com.oracle.truffle.js.scriptengine.GraalJSScriptEngine;

public class GuardGraalParity {
  static final String[] KEYS = {"zmg.blocked", "zmg.last", "zmg.wseq", "zmg.wlog", "zmg.wack",
      "zmg.wo.0", "zmg.wo.1", "zmg.wn.0", "zmg.wt.0", "zmg.wn.1", "zmg.wt.1",
      "zmg.ln.0", "zmg.lt.0", "zmg.ln.1", "zmg.lt.1", "zmg.lg.0", "zmg.lg.1", "zmg.gap"};

  static String lastInit() {
    String log = ScriptVars.getGlobalVar("zmg.wlog");
    if (log == null || log.isEmpty()) return "null";
    String[] lines = log.split("\n");
    String[] f = lines[lines.length - 1].split("\t", -1);
    return f.length > 3 ? f[3] : "?";
  }

  public static void main(String[] a) throws Exception {
    String js = Files.readString(Path.of(a[0]), StandardCharsets.UTF_8);
    GraalJSScriptEngine eng = GraalJSScriptEngine.create(null,
        Context.newBuilder("js").allowAllAccess(true).allowHostClassLookup(s -> true)
            .allowHostAccess(HostAccess.ALL));
    eng.eval(js);
    Invocable inv = (Invocable) eng;
    for (String line : Files.readAllLines(Path.of(a[1]), StandardCharsets.UTF_8)) {
      if (line.isEmpty()) continue;
      String[] f = line.split("\t", -1);
      for (String k : KEYS) ScriptVars.setGlobalVar(k, null);
      long now = System.currentTimeMillis();
      if (f.length > 2 && !f[2].isEmpty()) {
        for (String kv : f[2].split(";")) {
          String[] p = kv.split("=", 2);
          String v = p[1].startsWith("NOW-") ? String.valueOf(now - Long.parseLong(p[1].substring(4))) : p[1];
          ScriptVars.setGlobalVar(p[0], v);
        }
      }
      String reason; String finalHost = "?";
      try {
        HttpMessage msg = new HttpMessage(new HttpRequestHeader(f[0], new URI(f[1], true), "HTTP/1.1"));
        if (!f[0].equals("GET") && !f[0].equals("HEAD")) msg.setRequestBody("x=1");
        int initiator = f.length > 3 && !f[3].isEmpty() ? Integer.parseInt(f[3]) : 2;
        inv.invokeFunction("sendingRequest", msg, initiator, null);
        finalHost = msg.getRequestHeader().getURI().getHost();
        String blocked = ScriptVars.getGlobalVar("zmg.blocked");
        if (blocked == null) reason = "SENT";
        else {
          String last = ScriptVars.getGlobalVar("zmg.last");
          reason = last == null ? "?" : last.split(" ", 2)[0];
        }
      } catch (Exception e) {
        reason = "URIERROR";
      }
      System.out.println("R\t" + reason + "\t" + ScriptVars.getGlobalVar("zmg.wseq") + "\t"
          + ScriptVars.getGlobalVar("zmg.wn.0") + "\t" + finalHost + "\t"
          + ScriptVars.getGlobalVar("zmg.ln.0") + "\t" + lastInit());
    }
    System.exit(0);
  }
}
