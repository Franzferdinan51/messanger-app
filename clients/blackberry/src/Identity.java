/*
 * QuackBerry identity: a 32-byte identity key ("ik") per PROTOCOL.md
 * section 1, persisted in a RecordStore as raw bytes.
 *
 * HONESTY - WEAK PRNG WARNING:
 *   The key material below is generated from java.util.Random seeded
 *   with System.nanoTime(). That is a WEAK, predictable PRNG: fine for
 *   a transport-level demo identity, but NOT acceptable for real E2EE.
 *   v2 roadmap: Bouncy Castle Micro (BCMJ) SecureRandom plus the real
 *   key derivation used by the capable clients. CLDC 1.1 ships no
 *   crypto APIs at all, which is why v1 cannot do better on-device.
 *
 * PORTABILITY NOTE:
 *   System.nanoTime() is a J2SE 5+ API. On strict CLDC 1.1 hardware
 *   without it, substitute new Random().hashCode() for the seed (see
 *   README). The rest of this class is pure CLDC 1.1.
 */

import java.util.Random;

import javax.microedition.rms.InvalidRecordIDException;
import javax.microedition.rms.RecordStore;
import javax.microedition.rms.RecordStoreException;

public class Identity {

    public static final int LEN = 32;

    private static final String STORE = "quackberry_id";
    private static final int ID_RECORD = 1;

    private byte[] ik = new byte[LEN];
    private String hex = "";

    /* Load the stored identity, or create+store a fresh one. */
    public static Identity loadOrCreate() throws Exception {
        Identity id = new Identity();
        RecordStore rs = null;
        try {
            rs = RecordStore.openRecordStore(STORE, true);
            if (rs.getNumRecords() > 0) {
                byte[] buf = new byte[LEN];
                rs.getRecord(ID_RECORD, buf, 0, LEN);
                id.ik = buf;
                id.hex = Hex.encode(id.ik, LEN);
                return id;
            }
            id.generate();
            byte[] data = id.ik;
            rs.addRecord(data, 0, data.length, 0);
            return id;
        } finally {
            if (rs != null) {
                try {
                    rs.closeRecordStore();
                } catch (RecordStoreException ignore) {
                    /* nothing useful to do on a fridge-era device */
                }
            }
        }
    }

    /* WEAK PRNG on purpose - see the honesty note at the top. */
    private void generate() {
        Random rnd = new Random(System.nanoTime());
        for (int i = 0; i < LEN; i++) {
            ik[i] = (byte) rnd.nextInt(256);
        }
        hex = Hex.encode(ik, LEN);
    }

    public String getHex() {
        return hex;
    }

    public byte[] getIk() {
        return ik;
    }

    /*
     * Fingerprint = first 16 hex chars (8 bytes) of the identity,
     * grouped 4x4: "ab12 cd34 ef56 7890". Compare out-of-band before
     * trusting a peer (trust-on-first-use, PROTOCOL.md 6.4).
     */
    public String getFingerprint() {
        String fp = hex.substring(0, 16);
        return fp.substring(0, 4) + " " +
               fp.substring(4, 8) + " " +
               fp.substring(8, 12) + " " +
               fp.substring(12, 16);
    }
}
