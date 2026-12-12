/* STUB for typechecking only (plain javac has no CLDC library).
 * Only the members QuackBerry calls are declared, with trivial bodies. */

package javax.microedition.rms;

public class RecordStore {

    public static RecordStore openRecordStore(String name,
                                              boolean createIfAbsent)
            throws RecordStoreException, RecordStoreNotFoundException {
        throw new RecordStoreNotFoundException(name);
    }

    public static void deleteRecordStore(String name, boolean force)
            throws RecordStoreException {
        /* stub */
    }

    public int addRecord(byte[] data, int offset, int numBytes, int options)
            throws RecordStoreException {
        return 1;
    }

    public void setRecord(int recordId, byte[] data, int offset, int numBytes,
                          int options)
            throws RecordStoreException, InvalidRecordIDException {
        /* stub */
    }

    public int getRecord(int recordId, byte[] buffer, int offset, int numBytes)
            throws RecordStoreException, InvalidRecordIDException {
        return 0;
    }

    public int getNumRecords() throws RecordStoreException {
        return 0;
    }

    public void closeRecordStore() throws RecordStoreException {
        /* stub */
    }
}
