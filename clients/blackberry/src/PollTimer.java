/*
 * Minimal fixed-rate poll timer for QuackBerry.
 *
 * MIDP 2.0 has no java.util.Timer, so QuackBerry uses this tiny
 * thread-based timer instead. QuackBerry starts it in startApp() and
 * stops it in pauseApp() (and never while the PIN lock screen is up).
 */

public class PollTimer implements Runnable {

    public interface Callback {
        void tick();
    }

    private final long intervalMs;
    private final Callback callback;
    private Thread thread;
    private volatile boolean running;

    public PollTimer(long intervalMs, Callback callback) {
        this.intervalMs = intervalMs;
        this.callback = callback;
    }

    public synchronized void start() {
        if (thread != null) {
            return;
        }
        running = true;
        thread = new Thread(this);
        thread.start();
    }

    public synchronized void stop() {
        running = false;
        if (thread != null) {
            thread.interrupt();
            thread = null;
        }
    }

    public boolean isRunning() {
        return running;
    }

    /* Sleep-first loop: first poll happens one interval after start. */
    public void run() {
        while (running) {
            try {
                Thread.sleep(intervalMs);
            } catch (InterruptedException e) {
                /* stop() interrupts us; loop re-checks running */
            }
            if (!running) {
                break;
            }
            try {
                callback.tick();
            } catch (RuntimeException e) {
                /* a bad tick must not kill the timer thread */
            }
        }
    }
}
