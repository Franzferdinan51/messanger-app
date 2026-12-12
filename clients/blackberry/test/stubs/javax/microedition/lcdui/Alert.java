package javax.microedition.lcdui;

public class Alert extends Screen {
    public static final int FOREVER = -2;
    public static final int IGNORE_TIMEOUT = 0;

    private String shortAlert;
    private String longAlert;
    private AlertType type;
    private int duration;

    public Alert(String shortAlert, String longAlert, AlertType type) {
        this.shortAlert = shortAlert;
        this.longAlert = longAlert;
        this.type = type;
    }

    public Alert(String shortAlert, String longAlert, int durationMS) {
        this.shortAlert = shortAlert;
        this.longAlert = longAlert;
        this.duration = durationMS;
    }

    public void setAlertType(AlertType type) {
        this.type = type;
    }

    public void setTimeout(int duration) {
        this.duration = duration;
    }

    public void setString(String shortAlert) {
        this.shortAlert = shortAlert;
    }

    public String getShortString() {
        return shortAlert;
    }
}
