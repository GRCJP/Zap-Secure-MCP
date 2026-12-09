// Round 6f (Sentinel R6e-L1): print Java's case-insensitive key for every BMP character
// whose key differs from itself. java.util.regex with CASE_INSENSITIVE | UNICODE_CASE
// treats c and d as equal when Character.toLowerCase(Character.toUpperCase(c)) equals the
// same for d. Usage: java CaseFold6f.java. Output lines: "<hex char>\t<hex key>".
public class CaseFold6f {
    public static void main(String[] a) {
        StringBuilder sb = new StringBuilder();
        for (int c = 0; c < 0x10000; c++) {
            if (c >= 0xD800 && c <= 0xDFFF) continue;
            int k = Character.toLowerCase(Character.toUpperCase(c));
            if (k != c) sb.append(Integer.toHexString(c)).append('\t').append(Integer.toHexString(k)).append('\n');
        }
        System.out.print(sb);
    }
}
