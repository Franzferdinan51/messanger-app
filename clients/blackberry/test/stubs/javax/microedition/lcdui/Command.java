package javax.microedition.lcdui;

public class Command {
    /* type constants (values are stub-local; only presence matters) */
    public static final int OK = 1;
    public static final int CANCEL = 2;
    public static final int BACK = 3;
    public static final int SCREEN = 4;
    public static final int ITEM = 5;
    public static final int HELP = 6;
    public static final int STOP = 7;
    public static final int EXIT = 8;
    public static final int SOUND = 9;

    private String label;
    private int type;
    private int priority;
    private CommandListener listener;

    public Command(String label, int type) {
        this(label, type, 1);
    }

    public Command(String label, int type, int priority) {
        this.label = label;
        this.type = type;
        this.priority = priority;
    }

    public void setLabel(String label) {
        this.label = label;
    }

    public String getLabel() {
        return label;
    }

    public int getType() {
        return type;
    }

    public int getPriority() {
        return priority;
    }

    public void setCommandListener(CommandListener listener) {
        this.listener = listener;
    }

    public CommandListener getCommandListener() {
        return listener;
    }
}
