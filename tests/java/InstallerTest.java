import app.nativemirror.installer.Descriptor;
import app.nativemirror.installer.Ed25519;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The Android side's checks, run on a desktop JVM: Ed25519 against tests/fixtures/ed25519_cases.txt, the shared
 * vector end to end, and the descriptor rules against descriptor_cases.txt. `native-mirror-installer-ctrl test`
 * compiles and runs it; it prints one line per group and exits 1 on any failure.
 */
public final class InstallerTest {

    private static int failures = 0;

    public static void main(String[] args) throws IOException {
        final Path fixtures = Paths.get(args.length > 0 ? args[0] : "tests/fixtures");
        ed25519(fixtures.resolve("ed25519_cases.txt"));
        vector(fixtures.resolve("install_descriptor_vector.json"));
        descriptors(fixtures.resolve("descriptor_cases.txt"));
        keys();
        if (failures > 0) {
            System.out.println("java: " + failures + " failure(s)");
            System.exit(1);
        }
        System.out.println("java: all passed");
    }

    private static void ed25519(Path file) throws IOException {
        int count = 0;
        for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
            if (line.isEmpty()) {
                continue;
            }
            final String[] part = line.split(" ");
            final boolean expected = part[3].equals("1");
            final boolean got = Ed25519.verify(hex(part[0]), part[1].equals("-") ? new byte[0] : hex(part[1]), hex(part[2]));
            if (got != expected) {
                fail("ed25519 case " + (count + 1) + ": expected " + expected);
            }
            count++;
        }
        System.out.println("java: ed25519, " + count + " cases");
    }

    private static void vector(Path file) throws IOException {
        final String json = new String(Files.readAllBytes(file), StandardCharsets.UTF_8);
        final String descriptor = jsonString(json, "descriptor");
        final String keys = jsonString(json, "kid") + ":" + jsonString(json, "public_base64");
        final String signature = jsonString(json, "signature_base64");
        try {
            Descriptor.verifySignature(descriptor, jsonString(json, "kid"), signature, keys);
            final Descriptor parsed = Descriptor.parse(descriptor, "windows", 1_700_000_000L);
            check(parsed.ticketId.equals(Descriptor.ticketId(jsonString(json, "ticket"))), "the ticket id binds");
            check(parsed.files.size() == 2 && parsed.totalBytes() == 16, "two files, 16 bytes");
            check("game.exe".equals(parsed.launchPath()), "launches game.exe");
        } catch (Descriptor.Rejected rejected) {
            fail("the shared vector is refused: " + rejected.getMessage());
        }
        final String[] wrong = {
                "other:" + jsonString(json, "public_base64"),
                jsonString(json, "kid") + ":AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "",
        };
        for (String set : wrong) {
            try {
                Descriptor.verifySignature(descriptor, jsonString(json, "kid"), signature, set);
                fail("verified with keys '" + set + "'");
            } catch (Descriptor.Rejected expected) {
                // right
            }
        }
        try {
            Descriptor.verifySignature(descriptor.replace("Darius", "Dariux"), jsonString(json, "kid"), signature, keys);
            fail("verified a changed descriptor");
        } catch (Descriptor.Rejected expected) {
            // right
        }
        System.out.println("java: the shared vector");
    }

    private static void descriptors(Path file) throws IOException {
        final List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
        int count = 0;
        for (String line : lines) {
            if (line.isEmpty()) {
                continue;
            }
            final String[] part = line.split(" ", 5);
            final String text = new String(hex(part[3]), StandardCharsets.UTF_8);
            boolean accepted;
            String why = "";
            try {
                Descriptor.parse(text, part[1], Long.parseLong(part[2]));
                accepted = true;
            } catch (Descriptor.Rejected rejected) {
                accepted = false;
                why = rejected.getMessage();
            }
            if (accepted != part[0].equals("accept")) {
                fail("descriptor case '" + part[4] + "': expected " + part[0] + (why.isEmpty() ? "" : ", got: " + why));
            }
            count++;
        }
        System.out.println("java: descriptors, " + count + " cases");
    }

    /** app.json installer.keys: a real list parses, a placeholder or a short key is refused. */
    private static void keys() {
        final String key = "7T+z9T2cEHA+c0Yicw66HdtzDs63UJSr+ESbr+ocR2s=";
        final String[][] cases = {
            {"test:" + key, "1"}, {" a:" + key + ", b:" + key + " ", "2"}, {"", "-"}, {"  ", "-"},
            {"REPLACE_WITH_release_keys_init", "-"}, {"i1:" + key.substring(4), "-"}, {":" + key, "-"},
            {"i1:not*base64", "-"}, {"test:" + key + ",broken", "-"},
        };
        for (String[] item : cases) {
            String got;
            try {
                got = String.valueOf(Descriptor.parseKeys(item[0]).size());
            } catch (Descriptor.Rejected refused) {
                got = "-";
            }
            check(got.equals(item[1]), "keys " + item[0]);
        }
        System.out.println("java: keys, " + cases.length + " cases");
    }

    private static void check(boolean ok, String what) {
        if (!ok) {
            fail(what);
        }
    }

    private static void fail(String what) {
        failures++;
        System.out.println("java: FAIL " + what);
    }

    private static byte[] hex(String text) {
        final byte[] out = new byte[text.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(text.substring(2 * i, 2 * i + 2), 16);
        }
        return out;
    }

    /** One string field of the flat vector file, JSON escapes undone (only those it uses: \n, \t, \", \\). */
    private static String jsonString(String json, String key) {
        final Matcher m = Pattern.compile("\"" + key + "\"\\s*:\\s*\"((?:[^\"\\\\]|\\\\.)*)\"").matcher(json);
        if (!m.find()) {
            throw new IllegalStateException("no " + key);
        }
        return m.group(1).replace("\\n", "\n").replace("\\t", "\t").replace("\\\"", "\"").replace("\\\\", "\\");
    }
}
