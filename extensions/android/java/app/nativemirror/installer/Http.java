package app.nativemirror.installer;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicReference;

/**
 * The installer's three kinds of request: redeem (POST JSON), the update question (GET JSON) and a file download.
 * HttpURLConnection only. Redirects are never followed: a download must come from an allowed host, and a 3xx is
 * an answer of its own, refused.
 */
final class Http {

    /** What the server or the network said, worded for the page. */
    static final class Failure extends Exception {
        private static final long serialVersionUID = 1L;
        final int status;

        Failure(int status, String message) {
            super(message);
            this.status = status;
        }
    }

    /** Asked by a download as it goes; true stops it. */
    interface Cancelled {
        boolean now();
    }

    /** Told how far a download got. */
    interface Progress {
        void at(long doneBytes);
    }

    private static final int CONNECT_MS = 15_000;
    private static final int READ_MS = 30_000;
    private static final int MAX_JSON_BYTES = 8 * 1024 * 1024;

    private Http() {
    }

    /** True when {@code url} is https (or http in a dev build) and nothing else odd: no user info, a host. */
    static boolean allowedScheme(URL url, boolean dev) {
        final String scheme = url.getProtocol().toLowerCase(Locale.ROOT);
        return (scheme.equals("https") || (dev && scheme.equals("http")))
                && url.getUserInfo() == null && url.getHost() != null && !url.getHost().isEmpty();
    }

    /** True when the download {@code url} may be fetched: allowed scheme and a host listed exactly. */
    static boolean allowedDownload(URL url, List<String> hosts, boolean dev) {
        return allowedScheme(url, dev) && hosts.contains(url.getHost().toLowerCase(Locale.ROOT));
    }

    static JSONObject postJson(URL url, JSONObject body, String userAgent) throws Failure {
        return exchange(url, "POST", body.toString().getBytes(StandardCharsets.UTF_8), userAgent);
    }

    static JSONObject getJson(URL url, String userAgent) throws Failure {
        return exchange(url, "GET", null, userAgent);
    }

    private static JSONObject exchange(URL url, String method, byte[] body, String userAgent) throws Failure {
        HttpURLConnection connection = null;
        try {
            connection = (HttpURLConnection) url.openConnection();
            connection.setInstanceFollowRedirects(false);
            connection.setUseCaches(false);
            connection.setConnectTimeout(CONNECT_MS);
            connection.setReadTimeout(READ_MS);
            connection.setRequestMethod(method);
            connection.setRequestProperty("Accept", "application/json");
            connection.setRequestProperty("User-Agent", userAgent);
            if (body != null) {
                connection.setDoOutput(true);
                connection.setRequestProperty("Content-Type", "application/json");
                connection.setFixedLengthStreamingMode(body.length);
                try (OutputStream out = connection.getOutputStream()) {
                    out.write(body);
                }
            }
            final int status = connection.getResponseCode();
            final InputStream stream = status < 400 ? connection.getInputStream() : connection.getErrorStream();
            final String text = stream == null ? "" : new String(readAll(stream), StandardCharsets.UTF_8);
            if (status != 200) {
                throw new Failure(status, serverMessage(status, text));
            }
            return new JSONObject(text);
        } catch (JSONException notJson) {
            throw new Failure(0, "the server's answer is not JSON");
        } catch (IOException network) {
            throw new Failure(0, "network: " + network.getMessage());
        } finally {
            if (connection != null) {
                connection.disconnect();
            }
        }
    }

    /** The server's own words for an error when it gave some ({@code message} or {@code error}), or the status. */
    private static String serverMessage(int status, String text) {
        try {
            final JSONObject answer = new JSONObject(text);
            for (String key : new String[]{"message", "error"}) {
                final Object value = answer.opt(key);
                if (value instanceof String && !((String) value).isEmpty()) {
                    final String words = (String) value;
                    return "server " + status + ": " + (words.length() > 200 ? words.substring(0, 200) : words);
                }
            }
        } catch (JSONException notJson) {
            // the status alone, below
        }
        return "server " + status;
    }

    private static byte[] readAll(InputStream stream) throws IOException {
        try (InputStream in = stream) {
            final ByteArrayOutputStream out = new ByteArrayOutputStream();
            final byte[] buffer = new byte[16 * 1024];
            int read;
            while ((read = in.read(buffer)) != -1) {
                if (out.size() + read > MAX_JSON_BYTES) {
                    throw new IOException("the answer is too large");
                }
                out.write(buffer, 0, read);
            }
            return out.toByteArray();
        }
    }

    /**
     * Downloads exactly {@code size} bytes into {@code into} and checks their SHA-256 against {@code sha256}.
     * Throws on any other size, any other hash, a non-200 status, or when {@code cancelled} says so. The open
     * connection is kept in {@code open} while it runs, so a cancel from another thread can disconnect it.
     */
    static void download(URL url, File into, long size, String sha256, String userAgent,
                         Cancelled cancelled, AtomicReference<HttpURLConnection> open, Progress progress)
            throws Failure {
        HttpURLConnection connection = null;
        try {
            connection = (HttpURLConnection) url.openConnection();
            open.set(connection);
            if (cancelled.now()) {
                throw new Failure(0, "cancelled");
            }
            connection.setInstanceFollowRedirects(false);
            connection.setUseCaches(false);
            connection.setConnectTimeout(CONNECT_MS);
            connection.setReadTimeout(READ_MS);
            connection.setRequestProperty("User-Agent", userAgent);
            connection.setRequestProperty("Accept-Encoding", "identity");
            final int status = connection.getResponseCode();
            if (status != 200) {
                throw new Failure(status, "download: server " + status);
            }
            final long declared = connection.getContentLengthLong();
            if (declared >= 0 && declared != size) {
                throw new Failure(0, "download: the server sends " + declared + " bytes, not " + size);
            }
            final MessageDigest digest = MessageDigest.getInstance("SHA-256");
            long done = 0;
            try (InputStream in = connection.getInputStream(); FileOutputStream out = new FileOutputStream(into)) {
                final byte[] buffer = new byte[64 * 1024];
                int read;
                while ((read = in.read(buffer)) != -1) {
                    if (cancelled.now()) {
                        throw new Failure(0, "cancelled");
                    }
                    done += read;
                    if (done > size) {
                        throw new Failure(0, "download: more bytes than the descriptor says");
                    }
                    digest.update(buffer, 0, read);
                    out.write(buffer, 0, read);
                    progress.at(done);
                }
                out.getFD().sync();
            }
            if (done != size) {
                throw new Failure(0, "download: " + done + " bytes, not " + size);
            }
            if (!Hex.encode(digest.digest()).equals(sha256)) {
                throw new Failure(0, "download: the SHA-256 does not match");
            }
        } catch (IOException network) {
            throw new Failure(0, cancelled.now() ? "cancelled" : "network: " + network.getMessage());
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        } finally {
            open.set(null);
            if (connection != null) {
                connection.disconnect();
            }
        }
    }
}
