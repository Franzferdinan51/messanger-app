/*
 * QuackBerry relay transport (PROTOCOL.md section 7) over
 * javax.microedition.io.HttpConnection.
 *
 * HONESTY / SCOPE:
 *   QuackBerry is a TRANSPORT client: it moves opaque QuackSecure
 *   envelopes between the device and the relay and never inspects
 *   envelope contents beyond framing-agnostic hex handling. E2EE is
 *   enforced by capable clients; the relay sees ciphertext only.
 *
 * ENCODING NOTE:
 *   The spec vectors show send/poll envelopes as base64 in JSON. This
 *   client uses HEX strings in the JSON body instead (the relay accepts
 *   hex or base64 per deployment, and hex is cheaper to parse on CLDC).
 *   The envelope bytes remain opaque either way.
 *
 * The JSON handling below is intentionally minimal for the fixed relay
 * response shapes; it is not a general JSON parser.
 */

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;

import javax.microedition.io.ConnectionNotFoundException;
import javax.microedition.io.Connector;
import javax.microedition.io.HttpConnection;

public class Relay {

    public static final int CONNECT_TIMEOUT_MS = 10000;
    public static final int READ_TIMEOUT_MS = 15000;

    /* One polled envelope: relay sequence number + opaque hex envelope. */
    public static class Item {
        public long seq;
        public String envHex;

        public Item(long seq, String envHex) {
            this.seq = seq;
            this.envHex = envHex;
        }
    }

    /*
     * Array-backed list of Items. CLDC 1.1 has no collections beyond raw
     * Vector; using a plain array keeps this class free of unchecked
     * operations on host JDKs without changing CLDC semantics.
     */
    public static class ItemList {
        private Item[] items;
        private int count;

        public ItemList() {
            items = new Item[64];
        }

        public void add(long seq, String envHex) {
            if (count == items.length) {
                Item[] bigger = new Item[items.length * 2];
                for (int i = 0; i < count; i++) {
                    bigger[i] = items[i];
                }
                items = bigger;
            }
            items[count] = new Item(seq, envHex);
            count++;
        }

        public int size() {
            return count;
        }

        public Item get(int i) {
            return items[i];
        }
    }

    private String server;

    public Relay(String server) {
        this.server = server;
    }

    public void setServer(String server) {
        this.server = server;
    }

    public String getServer() {
        return server;
    }

    /* POST /api/v1/register {"ik":hex} -> true on HTTP 200. */
    public boolean register(String ikHex) throws IOException {
        String body = "{\"ik\":\"" + ikHex + "\"}";
        String resp = post("/api/v1/register", body);
        return resp != null;
    }

    /*
     * POST /api/v1/send {"to":hex,"envelope":hex} -> relay seq, or -1.
     * The envelope is opaque; it travels as a hex string here.
     */
    public long send(String peerHex, String envHex) throws IOException {
        String body = "{\"to\":\"" + peerHex + "\",\"envelope\":\"" +
                      envHex + "\"}";
        String resp = post("/api/v1/send", body);
        if (resp == null) {
            return -1;
        }
        return findLong(resp, "seq");
    }

    /* POST /api/v1/ack {"ik":hex,"through":n} -> true on HTTP 200. */
    public boolean ack(String ikHex, long through) throws IOException {
        String body = "{\"ik\":\"" + ikHex + "\",\"through\":" +
                      through + "}";
        String resp = post("/api/v1/ack", body);
        return resp != null;
    }

    /*
     * GET /api/v1/poll?ik=hex&after=n -> ItemList of (seq, envelope hex).
     * Empty list when nothing is queued.
     */
    public ItemList poll(String ikHex, long after) throws IOException {
        String path = "/api/v1/poll?ik=" + ikHex + "&after=" + after;
        String body = get(path);
        ItemList items = new ItemList();
        if (body == null) {
            return items;
        }
        /* Walk the fixed response shape: {"items":[{"seq":n,"envelope":"hex"},...]} */
        String s = body;
        int from = 0;
        while (true) {
            int seqKey = s.indexOf("\"seq\"", from);
            if (seqKey < 0) {
                break;
            }
            long seq = findLongAt(s, seqKey);
            if (seq < 0) {
                break;
            }
            int envKey = s.indexOf("\"envelope\"", seqKey);
            if (envKey < 0) {
                break;
            }
            String envHex = findStringAt(s, envKey);
            if (envHex == null) {
                break;
            }
            items.add(seq, envHex);
            from = envKey + 11; /* past the \"envelope\" key */
        }
        return items;
    }

    /* ---- internals ---- */

    private String post(String path, String body) throws IOException {
        HttpConnection hc = null;
        try {
            hc = (HttpConnection) Connector.open(server + path,
                                                 Connector.readWrite);
            hc.setRequestMethod(HttpConnection.POST);
            hc.setRequestProperty("Content-Type", "application/json");
            hc.setConnectTimeout(CONNECT_TIMEOUT_MS);
            hc.setReadTimeout(READ_TIMEOUT_MS);
            OutputStream os = hc.openOutputStream();
            os.write(body.getBytes());
            os.flush();
            os.close();
            int code = hc.getResponseCode();
            String resp = readAll(hc.openInputStream());
            if (code != HttpConnection.HTTP_OK) {
                throw new IOException("HTTP " + code + ": " + resp);
            }
            return resp;
        } finally {
            closeQuietly(hc);
        }
    }

    private String get(String path) throws IOException {
        HttpConnection hc = null;
        try {
            hc = (HttpConnection) Connector.open(server + path,
                                                 Connector.readWrite);
            hc.setRequestMethod(HttpConnection.GET);
            hc.setConnectTimeout(CONNECT_TIMEOUT_MS);
            hc.setReadTimeout(READ_TIMEOUT_MS);
            int code = hc.getResponseCode();
            String resp = readAll(hc.openInputStream());
            if (code != HttpConnection.HTTP_OK) {
                throw new IOException("HTTP " + code + ": " + resp);
            }
            return resp;
        } finally {
            closeQuietly(hc);
        }
    }

    /* Read an ASCII JSON body to a String (relay responses are ASCII). */
    private String readAll(InputStream is) throws IOException {
        StringBuffer sb = new StringBuffer(256);
        byte[] buf = new byte[512];
        int r;
        while ((r = is.read(buf)) > 0) {
            for (int i = 0; i < r; i++) {
                sb.append((char) (buf[i] & 0x7F));
            }
        }
        return sb.toString();
    }

    private void closeQuietly(HttpConnection hc) {
        if (hc != null) {
            try {
                hc.close();
            } catch (IOException ignore) {
                /* connection already gone; nothing to do */
            }
        }
    }

    /* Parse the integer value following the given "key" occurrence. */
    private static long findLong(String s, String key) {
        int i = s.indexOf("\"" + key + "\"");
        if (i < 0) {
            return -1;
        }
        return findLongAt(s, i);
    }

    private static long findLongAt(String s, int keyIdx) {
        int j = s.indexOf(':', keyIdx);
        if (j < 0) {
            return -1;
        }
        j++;
        while (j < s.length() && (s.charAt(j) == ' ' || s.charAt(j) == '\t')) {
            j++;
        }
        int start = j;
        if (j < s.length() && s.charAt(j) == '-') {
            j++;
        }
        while (j < s.length() && Character.isDigit(s.charAt(j))) {
            j++;
        }
        if (j == start) {
            return -1;
        }
        return Long.parseLong(s.substring(start, j));
    }

    /* Parse the quoted string value following the given "key" occurrence. */
    private static String findStringAt(String s, int keyIdx) {
        int j = s.indexOf(':', keyIdx);
        if (j < 0) {
            return null;
        }
        j++;
        while (j < s.length() && (s.charAt(j) == ' ' || s.charAt(j) == '\t')) {
            j++;
        }
        if (j >= s.length() || s.charAt(j) != '"') {
            return null;
        }
        j++;
        int start = j;
        while (j < s.length() && s.charAt(j) != '"') {
            j++;
        }
        if (j >= s.length()) {
            return null;
        }
        return s.substring(start, j);
    }
}
