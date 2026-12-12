/*
 * Envelope framing validation + display summary (PROTOCOL.md section 2).
 *
 * Framing-agnostic and crypto-agnostic: QuackBerry validates structure
 * only (ver / suite / len) and shows header fields; payload bytes are
 * shown as hex because APP/REKEY/ACK payloads are AEAD ciphertext that
 * this transport client must not pretend to open.
 *
 * Byte-exact layout per spec/vectors.json:
 *   ver(1)@0  suite(1)@1  typ(1)@2  ik_s(32)@3  ik_r(32)@35
 *   len(4, BE32)@67  payload@71
 * Note: the spec prose says the header is "81 bytes" but the fields sum
 * to 67; vectors.json is the byte-exact contract (verified against the
 * INIT/APP/ACK vectors), so this client follows the vectors.
 */

public class Envelope {

    public static final int HDR = 67;

    /* Validate framing of a decoded envelope; true if well-framed. */
    public static boolean validate(byte[] b, int n) {
        if (n < HDR + 4) {
            return false;
        }
        if ((b[0] & 0xFF) != 0x01) {
            return false;
        }
        int suite = b[1] & 0xFF;
        if (suite != 0x01 && suite != 0x02) {
            return false;
        }
        int len = be32(b, HDR);
        if (len != n - (HDR + 4)) {
            return false;
        }
        return true;
    }

    /* Human summary of a well-framed envelope, or an "INVALID: ..." string. */
    public static String describe(byte[] b, int n) {
        if (!validate(b, n)) {
            return "INVALID envelope (ver/suite/len framing check failed)";
        }
        StringBuffer sb = new StringBuffer(128);
        sb.append("ver=");
        sb.append(hex2(b[0]));
        sb.append(" suite=");
        sb.append(hex2(b[1]));
        sb.append(" typ=");
        sb.append(hex2(b[2]));
        sb.append("(");
        sb.append(typName(b[2] & 0xFF));
        sb.append(") len=");
        sb.append(be32(b, HDR));
        sb.append(" from=");
        sb.append(hexRange(b, 3, 19));   /* first 8 bytes of ik_s */
        sb.append("... to=");
        sb.append(hexRange(b, 35, 51));  /* first 8 bytes of ik_r */
        sb.append("...");
        return sb.toString();
    }

    private static String typName(int typ) {
        switch (typ) {
        case 0x01: return "INIT";
        case 0x02: return "REKEY";
        case 0x03: return "APP";
        case 0x04: return "ACK";
        default:   return "???";
        }
    }

    private static int be32(byte[] b, int off) {
        return ((b[off] & 0xFF) << 24) | ((b[off + 1] & 0xFF) << 16) |
               ((b[off + 2] & 0xFF) << 8) | (b[off + 3] & 0xFF);
    }

    private static String hex2(byte v) {
        return Hex.encode(new byte[] { v }, 1);
    }

    private static String hexRange(byte[] b, int from, int to) {
        byte[] out = new byte[to - from];
        System.arraycopy(b, from, out, 0, to - from);
        return Hex.encode(out, out.length);
    }
}
