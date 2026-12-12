/*
 * Local 4-8 digit PIN lock support for QuackBerry.
 *
 * HONESTY - LOCAL-ONLY GATE:
 *   This is a convenience gate (keeps casual snoopers out when the
 *   device is handed over). It is NOT a security boundary: the PIN sits
 *   in the RecordStore in cleartext because CLDC 1.1 has no crypto to
 *   hash it with, and a rooted/jailbroken device can read or bypass it.
 *   Real protection comes from the E2EE layer in capable clients; see
 *   the README's security posture section.
 */

import javax.microedition.rms.InvalidRecordIDException;
import javax.microedition.rms.RecordStore;
import javax.microedition.rms.RecordStoreException;

public class PinLock {

    private static final String STORE = "quackberry_pin";
    private static final int PIN_RECORD = 1;
    private static final int MIN_DIGITS = 4;
    private static final int MAX_DIGITS = 8;

    /* True if a PIN has been set (lock screen should appear on resume). */
    public static boolean isSet() {
        RecordStore rs = null;
        try {
            rs = RecordStore.openRecordStore(STORE, true);
            return rs.getNumRecords() > 0;
        } catch (Exception e) {
            return false;
        } finally {
            closeQuietly(rs);
        }
    }

    /* Validate and store a PIN. Returns false if not 4-8 ASCII digits. */
    public static boolean setPin(String pin) {
        if (pin == null) {
            return false;
        }
        int n = pin.length();
        if (n < MIN_DIGITS || n > MAX_DIGITS) {
            return false;
        }
        for (int i = 0; i < n; i++) {
            char c = pin.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        RecordStore rs = null;
        try {
            rs = RecordStore.openRecordStore(STORE, true);
            if (rs.getNumRecords() > 0) {
                rs.setRecord(PIN_RECORD, pin.getBytes(), 0, pin.length(), 0);
            } else {
                rs.addRecord(pin.getBytes(), 0, pin.length(), 0);
            }
            return true;
        } catch (Exception e) {
            return false;
        } finally {
            closeQuietly(rs);
        }
    }

    /* Compare the entered PIN against the stored one (constant-time
     * comparison is impossible to matter here: cleartext RMS anyway). */
    public static boolean check(String pin) {
        if (pin == null) {
            return false;
        }
        RecordStore rs = null;
        try {
            rs = RecordStore.openRecordStore(STORE, true);
            if (rs.getNumRecords() == 0) {
                return false;
            }
            byte[] buf = new byte[MAX_DIGITS];
            int len = rs.getRecord(PIN_RECORD, buf, 0, MAX_DIGITS);
            String stored = new String(buf, 0, len);
            return stored.equals(pin);
        } catch (InvalidRecordIDException e) {
            return false;
        } catch (RecordStoreException e) {
            return false;
        } finally {
            closeQuietly(rs);
        }
    }

    private static void closeQuietly(RecordStore rs) {
        if (rs != null) {
            try {
                rs.closeRecordStore();
            } catch (RecordStoreException ignore) {
                /* nothing useful to do on a fridge-era device */
            }
        }
    }
}
