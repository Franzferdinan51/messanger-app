package javax.microedition.lcdui;

public class TextField extends Item {
    /* constraint constants (values are stub-local; only presence matters) */
    public static final int ANY = 0;
    public static final int EMAIL = 1;
    public static final int URL = 2;
    public static final int NUMERIC = 3;
    public static final int PHONE = 11;
    public static final int PASSWORD = 4;
    public static final int DECIMAL = 5;
    public static final int INTERNATIONAL = 6;
    public static final int SENSITIVE = 32768;
    public static final int UNRESERVED = 32768;
    public static final int INITIAL_CAPS_ON = 64;
    public static final int INITIAL_CAPS_OFF = 128;
    public static final int CONSTRAINT_MASK = 32768;
    public static final int CAPS_ON = 64;
    public static final int CAPS_OFF = 128;
    public static final int NUMERICAL = 256;
    public static final int REFERENCE_MASK = 32768;

    private String label;
    private String text;
    private int maxSize;

    public TextField() {
    }

    public TextField(String label, String text, int maxSize) {
        this(label, text, maxSize, ANY);
    }

    public TextField(String label, String text, int maxSize, int constraints) {
        this.label = label;
        this.text = (text == null) ? "" : text;
        this.maxSize = maxSize;
    }

    public void setLabel(String label) {
        this.label = label;
    }

    public String getLabel() {
        return label;
    }

    public void setString(String text) {
        if (text == null) {
            this.text = "";
        } else if (text.length() > maxSize) {
            this.text = text.substring(0, maxSize);
        } else {
            this.text = text;
        }
    }

    public String getString() {
        return text;
    }

    public void setMaxSize(int maxSize) {
        this.maxSize = maxSize;
    }

    public int getMaxSize() {
        return maxSize;
    }

    public void setConstraints(int constraints) {
        /* stub */
    }
}
