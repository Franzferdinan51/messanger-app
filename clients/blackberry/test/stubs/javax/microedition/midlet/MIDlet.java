/* STUB for typechecking only (plain javac has no CLDC library).
 * Package javax.microedition.midlet, class MIDlet: only the members QuackBerry calls are
 * declared, with trivial bodies. Real signatures/behavior live on the device. */

package javax.microedition.midlet;

public abstract class MIDlet {
    public abstract void startApp() throws MIDletStateChangeException;
    public abstract void pauseApp();
    public abstract void destroyApp(boolean unconditional)
            throws MIDletStateChangeException;
    protected final void notifyDestroyed() {
        /* stub: no runtime */
    }
}
