/*
 * Hex encode/decode helpers (QuackBerry).
 *
 * Java 1.3/1.4 compatible syntax ONLY (CLDC 1.1 / MIDP 2.0 target):
 * no generics, no for-each, no enums, no autoboxing, no varargs,
 * no String.isEmpty() (use length() == 0), StringBuffer for accumulation.
 */

public class Hex {

    private static final char[] DIGITS = "0123456789abcdef".toCharArray();

    /* Encode data[0..len-1] as lowercase hex. */
    public static String encode(byte[] data, int len) {
        StringBuffer sb = new StringBuffer(len * 2);
        for (int i = 0; i < len; i++) {
            sb.append(DIGITS[(data[i] >> 4) & 0x0F]);
            sb.append(DIGITS[data[i] & 0x0F]);
        }
        return sb.toString();
    }

    /* Decode hex into out; returns bytes written, or -1 on invalid input. */
    public static int decode(String hex, byte[] out) {
        int n = hex.length();
        if ((n % 2) != 0) {
            return -1;
        }
        int bytes = n / 2;
        if (out.length < bytes) {
            return -1;
        }
        for (int i = 0; i < n; i += 2) {
            int hi = digit(hex.charAt(i));
            int lo = digit(hex.charAt(i + 1));
            if (hi < 0 || lo < 0) {
                return -1;
            }
            out[i / 2] = (byte) ((hi << 4) | lo);
        }
        return bytes;
    }

    private static int digit(char c) {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        if (c >= 'A' && c <= 'F') {
            return c - 'A' + 10;
        }
        return -1;
    }
}
