/* STUB for typechecking only (plain javac has no CLDC library). */

package javax.microedition.io;

public class Connector {
    /* mode constants (values are stub-local; only presence matters) */
    public static final int read = 1;
    public static final int write = 2;
    public static final int readWrite = 3;

    public static Connection open(String name) throws ConnectionNotFoundException {
        throw new ConnectionNotFoundException(name);
    }

    public static Connection open(String name, int mode)
            throws ConnectionNotFoundException {
        throw new ConnectionNotFoundException(name);
    }
}
