package javax.microedition.lcdui;

public class StringItem extends Item {
    private String label;
    private String text;

    public StringItem() {
    }

    public StringItem(String label, String text) {
        this.label = label;
        this.text = text;
    }

    public void setLabel(String label) {
        this.label = label;
    }

    public String getLabel() {
        return label;
    }

    public void setText(String text) {
        this.text = text;
    }

    public String getText() {
        return text;
    }
}
