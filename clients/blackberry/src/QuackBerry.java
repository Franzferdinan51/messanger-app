/*
 * QuackBerry v1 - QuackSecure transport client for BlackBerry OS 4.x
 * era devices (CLDC 1.1 / MIDP 2.0).
 *
 * HONESTY / SCOPE:
 *   QuackBerry is a TRANSPORT + UI client. It moves opaque QuackSecure
 *   envelopes (spec/PROTOCOL.md) between the device and the relay and
 *   implements NO E2EE itself: end-to-end encryption is enforced by
 *   capable clients, and the relay sees ciphertext only. The identity
 *   key below is generated from a weak PRNG (see Identity.java) and the
 *   PIN lock is a local-only convenience gate (see PinLock.java).
 *
 * Controls: see README.md ("Controls" section) and the in-app /help.
 */

import javax.microedition.lcdui.Alert;
import javax.microedition.lcdui.AlertType;
import javax.microedition.lcdui.Display;
import javax.microedition.midlet.MIDlet;
import javax.microedition.midlet.MIDletStateChangeException;

public class QuackBerry extends MIDlet implements PollTimer.Callback {

    public static final String DEFAULT_SERVER = "http://127.0.0.1:8080";
    private static final long POLL_INTERVAL_MS = 2000;

    private Identity identity;
    private Relay relay;
    private ChatUi ui;
    private PollTimer timer;
    private String server = DEFAULT_SERVER;
    private String peerHex = "";
    private long ackThrough = 0;
    private boolean sessionUnlocked = false;

    public void startApp() throws MIDletStateChangeException {
        ensureInit();
        Display d = Display.getDisplay(this);
        if (PinLock.isSet() && !sessionUnlocked) {
            /* PIN lock screen on (re)start/resume; the poll timer stays
             * stopped until the PIN is accepted. */
            d.setCurrent(ui.getPinForm());
            return;
        }
        sessionUnlocked = true;
        d.setCurrent(ui.getForm());
        startPolling();
    }

    public void pauseApp() {
        stopPolling();
        /* Re-lock on resume whenever a PIN is set. */
        sessionUnlocked = false;
    }

    public void destroyApp(boolean unconditional)
            throws MIDletStateChangeException {
        stopPolling();
    }

    /* ---- lifecycle helpers ---- */

    private void ensureInit() {
        if (ui != null) {
            return;
        }
        String initError = null;
        try {
            identity = Identity.loadOrCreate();
        } catch (Exception e) {
            identity = null;
            initError = e.toString();
        }
        relay = new Relay(server);
        ui = new ChatUi(this);
        if (identity == null) {
            ui.addLine("[err] identity store unavailable: " + initError);
            Alert a = new Alert("QuackBerry",
                                "Identity store unavailable: " + initError,
                                AlertType.ERROR);
            a.setTimeout(Alert.FOREVER);
            try {
                Display.getDisplay(this).setCurrent(a);
            } catch (Exception ignore) {
                /* display unavailable mid-init; nothing else to do */
            }
            return;
        }
        ui.addLine("QuackBerry v1 - transport client; E2EE enforced by " +
                   "capable clients; relay sees ciphertext only.");
        ui.addLine("identity    : " + identity.getHex());
        ui.addLine("fingerprint : " + identity.getFingerprint());
        ui.addLine("server      : " + server);
        try {
            relay.register(identity.getHex());
            ui.addLine("[http] POST /api/v1/register -> 200");
        } catch (Exception e) {
            ui.addLine("[http] register failed: " + e +
                       " (set a relay with /server)");
        }
    }

    /* ---- accessors used by ChatUi ---- */

    public Identity getIdentity() {
        return identity;
    }

    public Relay getRelay() {
        return relay;
    }

    public String getServer() {
        return server;
    }

    public String getPeer() {
        return peerHex;
    }

    public long getAckThrough() {
        return ackThrough;
    }

    public void setPeer(String peer) {
        peerHex = peer;
    }

    public void setServer(String url) {
        server = url;
        relay.setServer(url);
        ui.addLine("[server] relay set to " + url);
        if (identity != null) {
            try {
                relay.register(identity.getHex());
                ui.addLine("[http] POST /api/v1/register -> 200");
            } catch (Exception e) {
                ui.addLine("[http] register failed: " + e);
            }
        }
    }

    /* ---- polling ---- */

    /* Called from the UI thread (/poll command). */
    public void pollNow() {
        try {
            doPoll();
        } catch (Exception e) {
            ui.addLine("[poll] " + e);
        }
    }

    /* PollTimer.Callback - runs on the timer thread. */
    public void tick() {
        try {
            doPoll();
        } catch (Exception e) {
            /* network blips are expected on 2G-era gear; retry next tick */
            uiAddLine("[poll] " + e);
        }
    }

    private void doPoll() throws Exception {
        if (identity == null) {
            return;
        }
        Relay.ItemList items = relay.poll(identity.getHex(), ackThrough);
        if (items.size() == 0) {
            return;
        }
        long maxSeq = ackThrough;
        for (int i = 0; i < items.size(); i++) {
            Relay.Item it = items.get(i);
            byte[] env = new byte[it.envHex.length() / 2];
            int n = Hex.decode(it.envHex, env);
            String desc = (n > 0) ? Envelope.describe(env, n)
                                  : "INVALID envelope hex";
            final String line = "[rx] seq=" + it.seq + " " + desc;
            uiAddLine(line);
            if (it.seq > maxSeq) {
                maxSeq = it.seq;
            }
        }
        if (maxSeq > ackThrough) {
            ackThrough = maxSeq;
            try {
                relay.ack(identity.getHex(), ackThrough);
            } catch (Exception e) {
                /* ack failures are retried implicitly by the next poll */
            }
        }
    }

    /* Marshal a UI update onto the event thread. */
    private void uiAddLine(final String line) {
        try {
            Display.getDisplay(this).callSerial(new Runnable() {
                public void run() {
                    ui.addLine(line);
                }
            });
        } catch (Exception e) {
            /* display gone (MIDlet destroyed); drop the line */
        }
    }

    private void startPolling() {
        if (timer == null) {
            timer = new PollTimer(POLL_INTERVAL_MS, this);
        }
        timer.start();
    }

    private void stopPolling() {
        if (timer != null) {
            timer.stop();
        }
    }

    /* Called by ChatUi after a correct PIN entry. */
    public void onUnlocked() {
        Display.getDisplay(this).setCurrent(ui.getForm());
        sessionUnlocked = true;
        startPolling();
    }

    public void exitApplication() {
        stopPolling();
        notifyDestroyed();
    }
}
