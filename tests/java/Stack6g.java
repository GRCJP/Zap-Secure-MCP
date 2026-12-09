// Round 6g (Sentinel R6f-L1): time regexes with java.util.regex on a thread with a small
// stack, as ZAP's sender threads have (JVM default 1 MB; we use the given size, e.g. 512 KB).
// Usage: java Stack6g.java <patterns> <inputs> <stack KB>. Every pattern runs with find()
// and the guard's flags. Prints "T\t<seconds>\t<pattern index>\t<input index>\t<matched>"
// (best of three after one warm-up) or "SO\t<pattern index>\t<input index>".
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.regex.Pattern;

public class Stack6g {
    public static void main(String[] a) throws Exception {
        List<String> pats = Files.readAllLines(Path.of(a[0]), StandardCharsets.UTF_8);
        List<String> ins = Files.readAllLines(Path.of(a[1]), StandardCharsets.UTF_8);
        long stack = Long.parseLong(a[2]) * 1024L;
        int flags = Pattern.CASE_INSENSITIVE | Pattern.DOTALL | Pattern.UNICODE_CASE;
        StringBuilder out = new StringBuilder();
        Thread t = new Thread(null, () -> {
            for (int i = 0; i < pats.size(); i++) {
                if (pats.get(i).isEmpty()) continue;
                Pattern p = Pattern.compile(pats.get(i), flags);
                for (int j = 0; j < ins.size(); j++) {
                    String s = ins.get(j);
                    if (s.isEmpty()) continue;
                    boolean m = false;
                    long best = Long.MAX_VALUE;
                    try {
                        for (int w = 0; w < 4; w++) {
                            long t0 = System.nanoTime();
                            m = p.matcher(s).find();
                            long dt = System.nanoTime() - t0;
                            if (w > 0) best = Math.min(best, dt);
                        }
                    } catch (StackOverflowError e) {
                        out.append("SO\t").append(i).append('\t').append(j).append('\n');
                        continue;
                    }
                    out.append("T\t").append(best / 1e9).append('\t').append(i).append('\t')
                       .append(j).append('\t').append(m).append('\n');
                }
            }
        }, "stack6g", stack);
        t.start();
        t.join();
        System.out.print(out);
    }
}
