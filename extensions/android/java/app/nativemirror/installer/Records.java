package app.nativemirror.installer;

import android.content.Context;
import android.content.SharedPreferences;

import org.json.JSONException;
import org.json.JSONObject;

/**
 * What this shell installed: product id to version, package, name and publisher. The installer keeps its own
 * record instead of listing every package on the device (no QUERY_ALL_PACKAGES). Android 11+ hides even the apps
 * an installer installed, so the manifest asks to see launchable apps (installer.manifest.xml), and each record
 * is checked with getPackageInfo when the page asks.
 */
final class Records {

    private static final String FILE = "nativemirror.installer";
    private static final String APPS = "apps";

    private final SharedPreferences prefs;

    Records(Context context) {
        prefs = context.getSharedPreferences(FILE, Context.MODE_PRIVATE);
    }

    synchronized JSONObject all() {
        try {
            return new JSONObject(prefs.getString(APPS, "{}"));
        } catch (JSONException broken) {
            return new JSONObject();
        }
    }

    /** One product's record, or null. */
    synchronized JSONObject get(String app) {
        return all().optJSONObject(app);
    }

    synchronized void put(String app, String version, String packageName, String name, String publisher) {
        final JSONObject apps = all();
        try {
            apps.put(app, new JSONObject()
                    .put("version", version)
                    .put("package", packageName)
                    .put("name", name)
                    .put("publisher", publisher));
        } catch (JSONException impossible) {
            throw new IllegalStateException(impossible);
        }
        prefs.edit().putString(APPS, apps.toString()).apply();
    }

    synchronized void remove(String app) {
        final JSONObject apps = all();
        apps.remove(app);
        prefs.edit().putString(APPS, apps.toString()).apply();
    }

    /** The last self-update answer for this build: state and version. */
    synchronized String[] selfUpdate(long build) {
        final String state = prefs.getString("self.state." + build, "ok");
        return new String[]{state, prefs.getString("self.version." + build, null)};
    }

    synchronized void selfUpdate(long build, String state, String version) {
        prefs.edit()
                .putString("self.state." + build, state)
                .putString("self.version." + build, version)
                .putLong("self.checked", System.currentTimeMillis())
                .apply();
    }

    synchronized long selfChecked() {
        return prefs.getLong("self.checked", 0);
    }
}
