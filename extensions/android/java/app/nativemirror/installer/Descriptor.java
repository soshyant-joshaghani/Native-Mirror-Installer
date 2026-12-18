package app.nativemirror.installer;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * A signed install descriptor (CONTRACT.md, section 3): what the server says to install, checked before
 * anything is downloaded. Pure Java, so the tests run it on a desktop JVM as they are.
 *
 * <p>The checks are the contract's, plus the kit's own path rules: a path is relative, has no {@code .} or
 * {@code ..} part, no empty part, no drive, no backslash, no leading {@code /}, none of {@code <>:"|?*} or a
 * control character, no part ending in a dot or a space, and no Windows device name ({@code CON},
 * {@code NUL}, {@code COM1}, ...). The C++ side applies exactly the same rules.
 */
public final class Descriptor {

    public static final String TAG = "native-mirror-install-v1";
    public static final int MAX_FILES = 10_000;
    private static final int HEADER_LINES = 14;

    private static final Pattern HEX16 = Pattern.compile("[0-9a-f]{16}");
    private static final Pattern HEX64 = Pattern.compile("[0-9a-f]{64}");
    private static final Pattern DIGITS = Pattern.compile("[0-9]{1,15}");
    private static final Pattern PRODUCT = Pattern.compile("[A-Za-z0-9._-]{1,64}");
    private static final Pattern TOKEN = Pattern.compile("[A-Za-z0-9._+-]{1,64}");
    private static final Pattern PACKAGE = Pattern.compile("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+");
    private static final Pattern DEVICE = Pattern.compile("(?i)(con|prn|aux|nul|com[0-9]|lpt[0-9])(\\..*)?");

    /** One file of the install: where it goes, how big it is, and its SHA-256 (lowercase hex). */
    public static final class FileEntry {
        public final String path;
        public final long size;
        public final String sha256;

        FileEntry(String path, long size, String sha256) {
            this.path = path;
            this.size = size;
            this.sha256 = sha256;
        }
    }

    /** Refused: the message says which rule. */
    public static final class Rejected extends Exception {
        private static final long serialVersionUID = 1L;

        public Rejected(String message) {
            super(message);
        }
    }

    public final String ticketId;
    public final long expires;
    public final String app;
    public final String name;
    public final String publisher;
    public final String platform;
    public final String arch;
    public final String version;
    public final String kind;
    /** The Android package name, or null when the server did not say. */
    public final String packageName;
    /** The Android signing certificate's SHA-256, lowercase hex, or null when the server did not say. */
    public final String signer;
    /** The file to launch on desktop, or null. */
    public final String entry;
    public final List<FileEntry> files;

    private Descriptor(String[] line, List<FileEntry> files) {
        this.ticketId = line[1];
        this.expires = Long.parseLong(line[2]);
        this.app = line[3];
        this.name = line[4];
        this.publisher = line[5];
        this.platform = line[6];
        this.arch = line[7];
        this.version = line[8];
        this.kind = line[9];
        this.packageName = dash(line[10]);
        this.signer = dash(line[11]);
        this.entry = dash(line[12]);
        this.files = Collections.unmodifiableList(files);
    }

    private static String dash(String value) {
        return "-".equals(value) ? null : value;
    }

    /** The sum of every file's size. */
    public long totalBytes() {
        long total = 0;
        for (FileEntry file : files) {
            total += file.size;
        }
        return total;
    }

    // --- the signature -------------------------------------------------------------------------

    /**
     * Throws unless {@code signatureBase64} is a signature over the descriptor's UTF-8 bytes by the key named
     * {@code kid} in {@code keys}: app.json's {@code installer.keys}.
     */
    public static void verifySignature(String text, String kid, String signatureBase64, String keys)
            throws Rejected {
        final byte[] key = parseKeys(keys).get(kid == null ? "" : kid);
        if (key == null) {
            throw new Rejected("no key " + kid + " in app.json installer.keys");
        }
        final byte[] signature;
        try {
            signature = Base64.getDecoder().decode(signatureBase64 == null ? "" : signatureBase64);
        } catch (IllegalArgumentException notBase64) {
            throw new Rejected("the signature is not base64");
        }
        if (!Ed25519.verify(key, text.getBytes(StandardCharsets.UTF_8), signature)) {
            throw new Rejected("the signature does not verify with key " + kid);
        }
    }

    /**
     * app.json's {@code installer.keys}: one or more {@code kid:base64} entries, separated by commas or spaces,
     * each a 32-byte Ed25519 public key. Throws on an empty list or any entry that is not one, so a placeholder
     * left in app.json stops the shell at start rather than at the first install.
     */
    public static Map<String, byte[]> parseKeys(String keys) throws Rejected {
        final Map<String, byte[]> out = new HashMap<>();
        for (String item : keys == null ? new String[0] : keys.trim().split("[,\\s]+")) {
            if (item.isEmpty()) {
                continue;
            }
            final int colon = item.indexOf(':');
            byte[] key = null;
            try {
                key = colon > 0 ? Base64.getDecoder().decode(item.substring(colon + 1)) : null;
            } catch (IllegalArgumentException notBase64) {
                // refused below
            }
            if (key == null || key.length != 32) {
                throw new Rejected("installer.keys: " + item + " is not kid:base64 of a 32-byte key");
            }
            out.put(item.substring(0, colon), key);
        }
        if (out.isEmpty()) {
            throw new Rejected("installer.keys is empty");
        }
        return out;
    }

    // --- the text ------------------------------------------------------------------------------

    /**
     * Reads and checks a descriptor for this {@code platform} at {@code nowSeconds} (unix time). The signature
     * is checked separately, first, by {@link #verifySignature}.
     */
    public static Descriptor parse(String text, String platform, long nowSeconds) throws Rejected {
        if (text == null || !text.endsWith("\n") || text.indexOf('\r') >= 0) {
            throw new Rejected("lines end in \\n, and the last one too");
        }
        final String[] line = text.substring(0, text.length() - 1).split("\n", -1);
        if (line.length < HEADER_LINES + 1) {
            throw new Rejected("too few lines");
        }
        for (String each : line) {
            if (each.endsWith(" ")) {
                throw new Rejected("a line ends in a space");
            }
        }
        if (!TAG.equals(line[0])) {
            throw new Rejected("not " + TAG);
        }
        require(HEX16.matcher(line[1]).matches(), "ticket id");
        require(DIGITS.matcher(line[2]).matches(), "expires");
        if (Long.parseLong(line[2]) <= nowSeconds) {
            throw new Rejected("expired");
        }
        require(PRODUCT.matcher(line[3]).matches() && !line[3].equals(".") && !line[3].equals(".."), "app");
        require(text(line[4]), "name");
        require(text(line[5]), "publisher");
        if (!line[6].equals(platform)) {
            throw new Rejected("for " + line[6] + ", not " + platform);
        }
        require(TOKEN.matcher(line[7]).matches(), "arch");
        require(TOKEN.matcher(line[8]).matches(), "version");
        final String kind = line[9];
        final boolean android = platform.equals("android");
        require(android ? kind.equals("apk") : kind.equals("exe") || kind.equals("depot"), "kind for " + platform);
        require(line[10].equals("-") || PACKAGE.matcher(line[10]).matches(), "package");
        require(line[11].equals("-") || HEX64.matcher(line[11]).matches(), "signer");
        require(line[12].equals("-") || isSafePath(line[12]), "entry");
        require(DIGITS.matcher(line[13]).matches(), "file count");
        final long count = Long.parseLong(line[13]);
        if (count < 1 || count > MAX_FILES || line.length != HEADER_LINES + count) {
            throw new Rejected("the file count does not match the file lines");
        }

        final List<FileEntry> files = new ArrayList<>();
        byte[] previous = null;
        for (int i = HEADER_LINES; i < line.length; i++) {
            final String[] part = line[i].split("\t", -1);
            if (part.length != 3 || !isSafePath(part[0]) || !DIGITS.matcher(part[1]).matches()
                    || !HEX64.matcher(part[2]).matches()) {
                throw new Rejected("file line " + (i - HEADER_LINES + 1));
            }
            final byte[] key = part[0].getBytes(StandardCharsets.UTF_8);
            if (previous != null && compare(previous, key) >= 0) {
                throw new Rejected("the files are not sorted by path, or one is listed twice");
            }
            previous = key;
            files.add(new FileEntry(part[0], Long.parseLong(part[1]), part[2]));
        }

        if (kind.equals("apk")) {
            rule(files.size() == 1 && files.get(0).path.toLowerCase(Locale.ROOT).endsWith(".apk"),
                    "an apk is one .apk file");
        } else if (kind.equals("exe")) {
            rule(files.size() == 1 && files.get(0).path.toLowerCase(Locale.ROOT).endsWith(".exe"),
                    "an exe is one .exe file");
            rule(line[12].equals("-") || line[12].equals(files.get(0).path), "the entry is not the exe");
        } else {
            rule(!line[12].equals("-"), "a depot names its entry");
        }
        if (!line[12].equals("-")) {
            boolean listed = false;
            for (FileEntry file : files) {
                listed |= file.path.equals(line[12]);
            }
            rule(listed, "the entry is not one of the files");
        }
        return new Descriptor(line, files);
    }

    /** The file to launch: the entry, or an exe's one file. Null for an apk. */
    public String launchPath() {
        if (entry != null) {
            return entry;
        }
        return kind.equals("exe") ? files.get(0).path : null;
    }

    private static void require(boolean ok, String what) throws Rejected {
        rule(ok, "bad " + what);
    }

    private static void rule(boolean ok, String refusal) throws Rejected {
        if (!ok) {
            throw new Rejected(refusal);
        }
    }

    /** A name or publisher: 1 to 128 characters, none of them a control character. */
    private static boolean text(String value) {
        if (value.isEmpty() || value.length() > 128) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            if (Character.isISOControl(value.charAt(i))) {
                return false;
            }
        }
        return true;
    }

    /** The kit's path rules, the same on every platform. */
    public static boolean isSafePath(String path) {
        if (path.isEmpty() || path.length() > 512 || path.startsWith("/")) {
            return false;
        }
        for (int i = 0; i < path.length(); i++) {
            final char ch = path.charAt(i);
            if (ch < 0x20 || ch == 0x7f || "\\<>:\"|?*".indexOf(ch) >= 0) {
                return false;
            }
        }
        for (String part : path.split("/", -1)) {
            if (part.isEmpty() || part.equals(".") || part.equals("..") || part.endsWith(".")
                    || part.endsWith(" ") || DEVICE.matcher(part).matches()) {
                return false;
            }
        }
        return true;
    }

    private static int compare(byte[] a, byte[] b) {
        final int shared = Math.min(a.length, b.length);
        for (int i = 0; i < shared; i++) {
            final int diff = (a[i] & 0xff) - (b[i] & 0xff);
            if (diff != 0) {
                return diff;
            }
        }
        return a.length - b.length;
    }

    /** The first 16 hex characters of the ticket's SHA-256: what the descriptor's second line must say. */
    public static String ticketId(String ticket) {
        try {
            final byte[] digest = MessageDigest.getInstance("SHA-256").digest(ticket.getBytes(StandardCharsets.UTF_8));
            return Hex.encode(digest).substring(0, 16);
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }
}
