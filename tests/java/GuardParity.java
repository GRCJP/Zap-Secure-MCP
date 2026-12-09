// Sentinel R5-L1: JVM mirror of guard.py verdict()'s exclusion loop, run with the Java
// source launcher (java GuardParity.java pats.txt urls.txt). Same flags as guard.JAVA_FLAGS,
// matcher(c).matches(); each round checks c and decodeURIComponent(c) (null on a stray % or
// invalid UTF-8), then decodes %XX byte-by-byte (String.fromCharCode) for the next round.
import java.nio.ByteBuffer;
import java.nio.charset.*;
import java.nio.file.*;
import java.util.*;
import java.util.regex.*;

public class GuardParity {
  static final Pattern HEX = Pattern.compile("%([0-9a-fA-F]{2})");

  static String pdecode(String s) {
    Matcher m = HEX.matcher(s); StringBuilder b = new StringBuilder();
    while (m.find()) m.appendReplacement(b, Matcher.quoteReplacement(
        String.valueOf((char) Integer.parseInt(m.group(1), 16))));
    m.appendTail(b); return b.toString();
  }

  // ECMAScript decodeURIComponent: %XX runs are UTF-8; a malformed escape or bad UTF-8 throws.
  static String udecode(String s) {
    StringBuilder out = new StringBuilder(); int i = 0;
    CharsetDecoder dec = StandardCharsets.UTF_8.newDecoder()
        .onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT);
    while (i < s.length()) {
      char ch = s.charAt(i);
      if (ch != '%') { out.append(ch); i++; continue; }
      ByteBuffer bb = ByteBuffer.allocate(s.length());
      while (i < s.length() && s.charAt(i) == '%') {
        if (i + 3 > s.length()) return null;
        String h = s.substring(i + 1, i + 3);
        if (!h.matches("[0-9a-fA-F]{2}")) return null;
        bb.put((byte) Integer.parseInt(h, 16)); i += 3;
      }
      bb.flip();
      try { out.append(dec.reset().decode(bb)); } catch (CharacterCodingException e) { return null; }
    }
    return out.toString();
  }

  public static void main(String[] a) throws Exception {
    int flags = Pattern.CASE_INSENSITIVE | Pattern.DOTALL | Pattern.UNICODE_CASE;
    List<Pattern> pats = new ArrayList<>();
    for (String p : Files.readAllLines(Path.of(a[0]), StandardCharsets.UTF_8))
      if (!p.isEmpty()) pats.add(Pattern.compile(p, flags));
    for (String u : Files.readAllLines(Path.of(a[1]), StandardCharsets.UTF_8)) {
      if (u.isEmpty()) continue;
      String c = u; boolean ex = false;
      outer:
      for (int i = 0; i < 4; i++) {
        List<String> cands = new ArrayList<>(List.of(c));
        String d8 = udecode(c);
        if (d8 != null && !d8.equals(c)) cands.add(d8);
        for (String k : cands) for (Pattern p : pats) if (p.matcher(k).matches()) { ex = true; break outer; }
        String d = pdecode(c);
        if (d.equals(c)) break;
        c = d;
      }
      System.out.println((ex ? "EXCL" : "pass") + "\t" + u);
    }
  }
}
