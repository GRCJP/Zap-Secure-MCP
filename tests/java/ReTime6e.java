// Round 6e (Sentinel R6d-L1/L2): time regexes in java.util.regex with the guard's flags.
// Usage: java ReTime6e.java <patterns> <inputs>. Pattern lines: "M\t<regex>" (matches(),
// as for exclusions) or "F\t<regex>" (find(), as for allow/deny paths). Prints one line
// "T\t<seconds>\t<pattern index>\t<input index>\t<matched>" per pair: the best of three timed
// runs after one warm-up (round 6f, I-6e-3). A StackOverflowError is reported as the line
// "SO\t<pattern index>\t<input index>" instead of ending the program.
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.regex.Pattern;

public class ReTime6e {
    public static void main(String[] a) throws Exception {
        List<String> pats = Files.readAllLines(Path.of(a[0]), StandardCharsets.UTF_8);
        List<String> ins = Files.readAllLines(Path.of(a[1]), StandardCharsets.UTF_8);
        int flags = Pattern.CASE_INSENSITIVE | Pattern.DOTALL | Pattern.UNICODE_CASE;
        for (int i = 0; i < pats.size(); i++) {
            String line = pats.get(i);
            if (line.isEmpty()) continue;
            boolean whole = line.startsWith("M\t");
            Pattern p = Pattern.compile(line.substring(2), flags);
            for (int j = 0; j < ins.size(); j++) {
                String s = ins.get(j);
                if (s.isEmpty()) continue;
                boolean m = false;
                long best = Long.MAX_VALUE;
                try {
                    for (int w = 0; w < 4; w++) {        // warm up once, then best of three
                        long t0 = System.nanoTime();
                        m = whole ? p.matcher(s).matches() : p.matcher(s).find();
                        long dt = System.nanoTime() - t0;
                        if (w > 0) best = Math.min(best, dt);
                    }
                } catch (StackOverflowError e) {
                    System.out.println("SO\t" + i + "\t" + j);
                    continue;
                }
                System.out.println("T\t" + (best / 1e9) + "\t" + i + "\t" + j + "\t" + m);
            }
        }
    }
}
