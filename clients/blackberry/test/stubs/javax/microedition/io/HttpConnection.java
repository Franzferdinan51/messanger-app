/* STUB for typechecking only (plain javac has no CLDC library). */

package javax.microedition.io;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;

public interface HttpConnection extends Connection {
    String GET = "GET";
    String POST = "POST";
    int HTTP_OK = 200;

    void setRequestMethod(String method) throws IOException;
    void setRequestProperty(String key, String value) throws IOException;
    void setConnectTimeout(int timeout);
    void setReadTimeout(int timeout);
    InputStream openInputStream() throws IOException;
    OutputStream openOutputStream() throws IOException;
    int getResponseCode() throws IOException;
    String getContentType();
}
