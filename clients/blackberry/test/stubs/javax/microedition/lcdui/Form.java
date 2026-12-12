package javax.microedition.lcdui;

public class Form extends Screen {
    private String title;
    private CommandListener listener;

    public Form() {
        this("", null);
    }

    public Form(String title) {
        this(title, null);
    }

    public Form(String title, String alertText) {
        this.title = title;
    }

    public void setTitle(String title) {
        this.title = title;
    }

    public String getTitle() {
        return title;
    }

    public void append(Item item) {
        /* stub */
    }

    public void addItem(Item item) {
        /* stub */
    }

    public void delete(int itemNumber) {
        /* stub */
    }

    public void addCommand(Command command) {
        /* stub */
    }

    public void setCommandListener(CommandListener listener) {
        this.listener = listener;
    }

    public CommandListener getCommandListener() {
        return listener;
    }
}
