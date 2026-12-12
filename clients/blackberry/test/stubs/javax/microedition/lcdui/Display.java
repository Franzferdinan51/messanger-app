package javax.microedition.lcdui;

import javax.microedition.midlet.MIDlet;

public class Display {
    private static Display instance;
    private Screen current;

    public static Display getDisplay(MIDlet a) {
        if (instance == null) {
            instance = new Display();
        }
        return instance;
    }

    public void setCurrent(Screen next) {
        current = next;
    }

    public void setCurrent(Screen next, Item firstItem) {
        current = next;
    }

    public void callSerial(Runnable runnable) {
        /* stub: run inline (a real device queues it on the event thread) */
        runnable.run();
    }

    public Screen getCurrent() {
        return current;
    }
}
