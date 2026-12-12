/*
 * Chat UI for QuackBerry: message list + envelope input Form, plus the
 * PIN lock screen. Java 1.3/1.4 syntax only (CLDC 1.1 / MIDP 2.0).
 *
 * TRANSPORT-CLIENT HONESTY: the input line carries commands or raw
 * envelope hex. QuackBerry cannot create or read chat plaintext (no
 * E2EE here by design - see README); received envelopes are shown with
 * decoded headers and payload hex only.
 */

import javax.microedition.lcdui.Command;
import javax.microedition.lcdui.CommandListener;
import javax.microedition.lcdui.Displayable;
import javax.microedition.lcdui.Form;
import javax.microedition.lcdui.StringItem;
import javax.microedition.lcdui.TextField;

public class ChatUi implements CommandListener {

    private static final int MAX_LINES = 200;
    private static final int INPUT_MAX = 4096;  /* v1 UI cap on hex input length */

    private final QuackBerry app;
    private final Form chatForm;
    private final StringItem messages;
    private final TextField input;
    private final Command sendCmd;
    private final Command pollCmd;
    private final Command quitCmd;
    private final Form pinForm;
    private final StringItem pinStatus;
    private final TextField pinInput;
    private final Command unlockCmd;
    private String[] lines = new String[MAX_LINES];
    private int lineCount = 0;

    public ChatUi(QuackBerry app) {
        this.app = app;

        messages = new StringItem("", "welcome");
        input = new TextField("", "", INPUT_MAX, TextField.ANY);
        sendCmd = new Command("Send", Command.OK, 1);
        pollCmd = new Command("Poll", Command.SCREEN, 2);
        quitCmd = new Command("Quit", Command.EXIT, 3);

        chatForm = new Form("QuackBerry");
        chatForm.append(messages);
        chatForm.append(input);
        chatForm.addCommand(sendCmd);
        chatForm.addCommand(pollCmd);
        chatForm.addCommand(quitCmd);
        chatForm.setCommandListener(this);

        pinStatus = new StringItem("", "Enter PIN to unlock");
        pinInput = new TextField("", "", 8, TextField.NUMERIC);
        unlockCmd = new Command("Unlock", Command.OK, 1);
        pinForm = new Form("Locked");
        pinForm.append(pinStatus);
        pinForm.append(pinInput);
        pinForm.addCommand(unlockCmd);
        pinForm.setCommandListener(this);
    }

    public Form getForm() {
        return chatForm;
    }

    public Form getPinForm() {
        return pinForm;
    }

    /* Append a log line. Called from the UI thread and (wrapped in
     * callSerial by QuackBerry) from the poll timer thread. */
    public void addLine(String s) {
        if (lineCount == lines.length) {
            /* buffer full: drop the oldest line and shift up */
            for (int i = 1; i < lines.length; i++) {
                lines[i - 1] = lines[i];
            }
            lineCount--;
        }
        lines[lineCount] = s;
        lineCount++;
        StringBuffer sb = new StringBuffer(2048);
        for (int i = 0; i < lineCount; i++) {
            sb.append(lines[i]);
            sb.append("\n");
        }
        messages.setText(sb.toString());
    }

    public void commandAction(Command c, Displayable d) {
        if (c == sendCmd) {
            handleSend();
        } else if (c == pollCmd) {
            app.pollNow();
        } else if (c == quitCmd) {
            app.exitApplication();
        } else if (c == unlockCmd) {
            handleUnlock();
        }
    }

    private void handleSend() {
        String s = input.getString();
        if (s == null) {
            return;
        }
        s = s.trim();
        if (s.length() == 0) {
            return;
        }
        input.setString("");
        if (s.charAt(0) == '/') {
            command(s);
            return;
        }
        /* Anything else must be a raw envelope in hex. QuackBerry does
         * not wrap or unwrap plaintext: producing envelopes is the job
         * of capable E2EE clients. */
        byte[] env = new byte[INPUT_MAX / 2];
        int n = Hex.decode(s, env);
        if (n <= 0) {
            addLine("[err] input is not valid hex (send envelope hex, or /help)");
            return;
        }
        if (!Envelope.validate(env, n)) {
            addLine("[err] not a well-framed v1 envelope (ver/suite/len check failed)");
            return;
        }
        String peer = app.getPeer();
        if (peer.length() == 0) {
            addLine("[err] no peer set: /peer <64-hex ik> first");
            return;
        }
        try {
            long seq = app.getRelay().send(peer, s);
            addLine("[tx] envelope " + n + " bytes -> relay seq " + seq);
        } catch (Exception e) {
            addLine("[tx] send failed: " + e);
        }
    }

    private void command(String s) {
        if (s.startsWith("/quit")) {
            app.exitApplication();
        } else if (s.startsWith("/help")) {
            addLine("commands:");
            addLine("  /quit              exit");
            addLine("  /help              this help");
            addLine("  /keys              identity fingerprint, peer, server, acked");
            addLine("  /server <url>      set relay base URL (http://host[:port]), re-register");
            addLine("  /peer <hex64>      set recipient identity key (64 hex chars)");
            addLine("  /pin <4-8 digits>  set local PIN lock (convenience only, not security)");
            addLine("  /poll              fetch queued envelopes now (auto-poll is 2 s)");
            addLine("  <hex envelope>     send a raw v1 envelope (Send key sends)");
            addLine("note: QuackBerry moves opaque envelopes only; it cannot create");
            addLine("      or read chat content (no E2EE here, by design).");
        } else if (s.startsWith("/keys")) {
            Identity id = app.getIdentity();
            if (id == null) {
                addLine("[err] no identity available");
                return;
            }
            addLine("identity    : " + id.getHex());
            addLine("fingerprint : " + id.getFingerprint());
            addLine("server      : " + app.getServer());
            String peer = app.getPeer();
            addLine("peer        : " + (peer.length() == 0 ? "<none: /peer <hex64>>" : peer));
            addLine("acked       : " + app.getAckThrough());
        } else if (s.startsWith("/server ")) {
            String arg = s.substring(8).trim();
            if (arg.startsWith("http://")) {
                app.setServer(arg);
            } else {
                addLine("[err] /server wants http://host[:port]");
            }
        } else if (s.startsWith("/peer ")) {
            String arg = s.substring(6).trim();
            byte[] tmp = new byte[32];
            if (arg.length() == 64 && Hex.decode(arg, tmp) == 32) {
                app.setPeer(arg);
                addLine("[peer] recipient set to " + arg.substring(0, 16) + "...");
            } else {
                addLine("[err] /peer wants exactly 64 hex chars (32-byte ik)");
            }
        } else if (s.startsWith("/pin ")) {
            String arg = s.substring(5).trim();
            if (PinLock.setPin(arg)) {
                addLine("[pin] PIN set (4-8 digits); lock screen active on resume");
            } else {
                addLine("[err] /pin wants 4-8 ASCII digits");
            }
        } else if (s.startsWith("/poll")) {
            app.pollNow();
        } else {
            addLine("[err] unknown command '" + s + "' (try /help)");
        }
    }

    private void handleUnlock() {
        String pin = pinInput.getString();
        if (pin == null) {
            pin = "";
        }
        pin = pin.trim();
        pinInput.setString("");
        if (PinLock.check(pin)) {
            pinStatus.setText("PIN accepted");
            app.onUnlocked();
        } else {
            /* local-only gate; not a security boundary (see PinLock) */
            pinStatus.setText("Wrong PIN (local gate only, not a security boundary)");
        }
    }
}
