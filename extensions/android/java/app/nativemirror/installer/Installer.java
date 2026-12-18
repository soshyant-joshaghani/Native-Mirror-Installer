package app.nativemirror.installer;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.PendingIntent;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.content.IntentSender;
import android.content.pm.PackageInfo;
import android.content.pm.PackageInstaller;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;
import android.content.res.TypedArray;
import android.net.Uri;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.provider.Settings;
import android.util.Log;
import android.view.Gravity;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.TextView;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.MalformedURLException;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeSet;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.regex.Pattern;

import app.nativemirror.shell.MirrorExtension;
import app.nativemirror.shell.MirrorHost;
import app.nativemirror.shell.MirrorReply;

/**
 * The installer extension (CONTRACT.md, sections 2 and 3): installs, updates, opens and removes the APKs a
 * site's server signs for, and updates the shell itself.
 *
 * <p>The page sends only a ticket or a product id. Everything that matters comes from the descriptor the shell
 * redeemed and checked itself: an Ed25519 signature by a key in app.json, the expiry, the platform, the paths, the
 * download hosts, each file's size and SHA-256, and the package name and signer read from the APK. The user
 * confirms twice: in the shell's own dialog, showing the descriptor's name and publisher, and in Android's
 * installer dialog.
 */
public final class Installer implements MirrorExtension {

    private static final String TAG = "NativeMirrorInstaller";
    private static final String VERSION = "0.1.0";
    private static final Pattern TICKET = Pattern.compile("[A-Za-z0-9_-]{32,128}");
    private static final Pattern PRODUCT = Pattern.compile("[A-Za-z0-9._-]{1,64}");
    private static final Pattern JOB = Pattern.compile("[0-9a-f]{16}");
    private static final long DAY_MS = 24L * 60 * 60 * 1000;
    private static final long PROGRESS_MS = 250;

    /** The installer of the running activity, for InstallReceiver. Main thread only. */
    private static Installer live;

    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final AtomicInteger nextRequest = new AtomicInteger(1);
    private final Map<Integer, Consumer<Intent>> waiting = new HashMap<>();
    private final SecureRandom random = new SecureRandom();

    private MirrorHost host;
    private Records records;
    private String api;
    private String keys;
    private List<String> downloadHosts;
    private String selfApp;
    private long build;
    private Job job;
    private UpdateScreen updateScreen;
    private boolean checking;

    // --- the extension ---------------------------------------------------------------------------

    @Override
    public void attach(MirrorHost host) {
        this.host = host;
        final JSONObject config = host.config("installer");
        if (config == null) {
            return;
        }
        readConfig(config);
        records = new Records(host.activity());
        build = ownBuild();
        live = this;

        host.op("installed", (args, reply) -> reply.ok(installed()));
        host.op("install", this::install);
        host.op("cancel", this::cancel);
        host.op("uninstall", this::uninstall);
        host.op("launch", this::launch);
        host.op("self_update", this::selfUpdate);
        for (String ability : new String[]{"install", "uninstall", "launch", "self_update"}) {
            host.ability(ability);
        }

        if ("blocked".equals(selfState()[0])) {
            showUpdateScreen();
        }
        checkSelfUpdate(null);
    }

    @Override
    public void onResume() {
        if (records != null && System.currentTimeMillis() - records.selfChecked() > DAY_MS) {
            checkSelfUpdate(null);
        }
    }

    @Override
    public void onDestroy() {
        if (job != null) {
            job.cancel();
        }
        worker.shutdown();
        if (live == this) {
            live = null;
        }
    }

    private void readConfig(JSONObject config) {
        api = config.optString("api", "");
        keys = config.optString("keys", "");
        selfApp = config.optString("self_app", "");
        downloadHosts = new ArrayList<>();
        final JSONArray hosts = config.optJSONArray("download_hosts");
        for (int i = 0; hosts != null && i < hosts.length(); i++) {
            downloadHosts.add(hosts.optString(i, "").toLowerCase(Locale.ROOT));
        }
        // A wrong block is the build's mistake, never the user's: say which, and stop before the page loads.
        final URL apiUrl = url(api);
        if (apiUrl == null || !Http.allowedScheme(apiUrl, host.devBuild())) {
            throw new IllegalStateException("app.json installer.api must be an https URL");
        }
        if (downloadHosts.isEmpty() || downloadHosts.contains("")) {
            throw new IllegalStateException(
                    "app.json installer.download_hosts must list the hosts the files come from");
        }
        try {
            Descriptor.parseKeys(keys);
        } catch (Descriptor.Rejected wrong) {
            throw new IllegalStateException("app.json " + wrong.getMessage());
        }
        while (api.endsWith("/")) {
            api = api.substring(0, api.length() - 1);
        }
    }

    /** InstallReceiver's way in. Main thread. */
    static void deliver(Intent intent) {
        final Installer installer = live;
        if (installer == null) {
            return;
        }
        final Consumer<Intent> consumer =
                installer.waiting.remove(intent.getIntExtra(InstallReceiver.EXTRA_TICKET, 0));
        if (consumer != null) {
            consumer.accept(intent);
        }
    }

    // --- the ops ---------------------------------------------------------------------------------

    private JSONArray installed() throws JSONException {
        final JSONObject apps = records.all();
        final JSONArray out = new JSONArray();
        final TreeSet<String> names = new TreeSet<>();
        for (Iterator<String> keys = apps.keys(); keys.hasNext(); ) {
            names.add(keys.next());
        }
        for (String app : names) {
            final JSONObject record = apps.getJSONObject(app);
            final String packageName = record.optString("package");
            if (!isInstalled(packageName)) {
                records.remove(app);
                continue;
            }
            out.put(new JSONObject()
                    .put("app", app)
                    .put("version", record.optString("version"))
                    .put("package", packageName));
        }
        return out;
    }

    private void install(JSONObject args, MirrorReply reply) throws JSONException {
        final String ticket = args.optString("ticket", "");
        if (!TICKET.matcher(ticket).matches()) {
            reply.fail(MirrorReply.BAD_REQUEST, "ticket is base64url, 32 to 128 characters");
            return;
        }
        if (heldBack(reply) || busy(reply)) {
            return;
        }
        job = new Job(ticket);
        reply.ok(new JSONObject().put("job", job.id));
        worker.execute(job);
    }

    private void cancel(JSONObject args, MirrorReply reply) {
        final String id = args.optString("job", "");
        if (!JOB.matcher(id).matches()) {
            reply.fail(MirrorReply.BAD_REQUEST, "job is the id install answered");
            return;
        }
        if (job != null && job.id.equals(id)) {
            job.cancel();
        }
        reply.ok(null);
    }

    private void uninstall(JSONObject args, MirrorReply reply) {
        final JSONObject record = recordFor(args, reply);
        if (record == null || heldBack(reply)) {
            return;
        }
        final String app = args.optString("app");
        final String packageName = record.optString("package");
        final PackageInstaller installer = host.activity().getPackageManager().getPackageInstaller();
        final int request = nextRequest.getAndIncrement();
        waiting.put(request, new Consumer<Intent>() {
            @Override
            public void accept(Intent result) {
                final int status = result.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE);
                if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
                    waiting.put(request, this);
                    if (!confirmWithSystem(result)) {
                        waiting.remove(request);
                        reply.fail(MirrorReply.FAILED, "Android's uninstall screen did not open");
                    }
                } else if (status == PackageInstaller.STATUS_SUCCESS) {
                    records.remove(app);
                    reply.ok(null);
                } else if (status == PackageInstaller.STATUS_FAILURE_ABORTED) {
                    reply.fail(MirrorReply.DENIED, "the user said no");
                } else {
                    reply.fail(MirrorReply.FAILED, statusMessage(result, "uninstall failed"));
                }
            }
        });
        try {
            installer.uninstall(packageName, resultSender(request));
        } catch (SecurityException refused) {
            waiting.remove(request);
            reply.fail(MirrorReply.UNAVAILABLE, "this build may not uninstall apps");
        }
    }

    private void launch(JSONObject args, MirrorReply reply) {
        final JSONObject record = recordFor(args, reply);
        if (record == null || heldBack(reply)) {
            return;
        }
        final Activity activity = host.activity();
        final Intent intent = activity.getPackageManager().getLaunchIntentForPackage(record.optString("package"));
        if (intent == null) {
            reply.fail(MirrorReply.FAILED, "the app has nothing to open");
            return;
        }
        new AlertDialog.Builder(activity)
                .setTitle("Open " + record.optString("name") + "?")
                .setMessage("From " + record.optString("publisher"))
                .setPositiveButton("Open", (dialog, which) -> {
                    try {
                        activity.startActivity(intent);
                        reply.ok(null);
                    } catch (ActivityNotFoundException gone) {
                        reply.fail(MirrorReply.FAILED, "the app did not open");
                    }
                })
                .setNegativeButton("Cancel", (dialog, which) -> reply.fail(MirrorReply.DENIED, "the user said no"))
                .setOnCancelListener(dialog -> reply.fail(MirrorReply.DENIED, "the user said no"))
                .show();
    }

    private void selfUpdate(JSONObject args, MirrorReply reply) throws JSONException {
        final String action = args.optString("action", "");
        if (action.equals("status")) {
            if (System.currentTimeMillis() - records.selfChecked() > DAY_MS) {
                checkSelfUpdate(() -> reply.ok(selfStatus()));
            } else {
                reply.ok(selfStatus());
            }
        } else if (action.equals("start")) {
            if (selfApp.isEmpty()) {
                reply.fail(MirrorReply.UNAVAILABLE, "app.json installer has no self_app");
                return;
            }
            if (busy(reply)) {
                return;
            }
            job = new Job(null);
            reply.ok(new JSONObject().put("job", job.id));
            worker.execute(job);
        } else {
            reply.fail(MirrorReply.BAD_REQUEST, "action is status or start");
        }
    }

    // --- helpers of the ops ----------------------------------------------------------------------

    /** `required` and `blocked` hold back install, uninstall and launch. */
    private boolean heldBack(MirrorReply reply) {
        final String state = selfState()[0];
        if (state.equals("required") || state.equals("blocked")) {
            reply.fail(MirrorReply.UPDATE_REQUIRED, "update this app first");
            return true;
        }
        return false;
    }

    private boolean busy(MirrorReply reply) {
        if (job != null && !job.finished) {
            reply.fail(MirrorReply.FAILED, "another install is running");
            return true;
        }
        return false;
    }

    private JSONObject recordFor(JSONObject args, MirrorReply reply) {
        final String app = args.optString("app", "");
        if (!PRODUCT.matcher(app).matches()) {
            reply.fail(MirrorReply.BAD_REQUEST, "app is a product id");
            return null;
        }
        final JSONObject record = records.get(app);
        if (record == null || !isInstalled(record.optString("package"))) {
            reply.fail(MirrorReply.FAILED, "not installed by this app");
            return null;
        }
        return record;
    }

    private boolean isInstalled(String packageName) {
        try {
            host.activity().getPackageManager().getPackageInfo(packageName, 0);
            return true;
        } catch (PackageManager.NameNotFoundException gone) {
            return false;
        }
    }

    private IntentSender resultSender(int request) {
        final Activity activity = host.activity();
        final Intent intent = new Intent(InstallReceiver.ACTION)
                .setClass(activity, InstallReceiver.class)
                .putExtra(InstallReceiver.EXTRA_TICKET, request);
        // Mutable: PackageInstaller adds the outcome as extras. The intent is explicit, to our own receiver.
        final int flags = PendingIntent.FLAG_UPDATE_CURRENT
                | (Build.VERSION.SDK_INT >= 31 ? PendingIntent.FLAG_MUTABLE : 0);
        return PendingIntent.getBroadcast(activity, request, intent, flags).getIntentSender();
    }

    /** Opens Android's own confirmation screen that a pending install or uninstall carries. */
    private boolean confirmWithSystem(Intent result) {
        final Intent confirm = result.getParcelableExtra(Intent.EXTRA_INTENT);
        if (confirm == null) {
            return false;
        }
        try {
            host.activity().startActivity(confirm);
            return true;
        } catch (ActivityNotFoundException missing) {
            return false;
        }
    }

    private static String statusMessage(Intent result, String fallback) {
        final String message = result.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE);
        return message == null || message.isEmpty() ? fallback : message;
    }

    // --- self-update -----------------------------------------------------------------------------

    private String[] selfState() {
        return records.selfUpdate(build);
    }

    private JSONObject selfStatus() {
        final String[] state = selfState();
        try {
            return new JSONObject().put("state", state[0]).put("version", state[1] == null ? JSONObject.NULL : state[1]);
        } catch (JSONException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    private URL updateUrl() {
        try {
            return new URL(api + "/delivery/mirror/update?store=" + URLEncoder.encode(host.store(), "UTF-8")
                    + "&platform=android&build=" + build);
        } catch (IOException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    /** Asks the server whether this build is current; then runs {@code then} on the main thread, if given. */
    private void checkSelfUpdate(Runnable then) {
        if (checking && then == null) {
            return;
        }
        checking = true;
        final URL url = updateUrl();
        new Thread(() -> {
            String state = null;
            String version = null;
            try {
                final JSONObject answer = Http.getJson(url, userAgent());
                state = answer.optString("state", "");
                version = answer.isNull("version") ? null : answer.optString("version", null);
            } catch (Http.Failure failure) {
                Log.w(TAG, "self-update check: " + failure.getMessage());
            }
            final String knownState = state;
            final String knownVersion = version;
            main.post(() -> {
                checking = false;
                if (Arrays.asList("ok", "available", "required", "blocked").contains(knownState)) {
                    records.selfUpdate(build, knownState, knownVersion);
                    if (knownState.equals("blocked")) {
                        showUpdateScreen();
                    } else {
                        hideUpdateScreen();
                    }
                }
                if (then != null) {
                    then.run();
                }
            });
        }, "installer-self-update").start();
    }

    private void showUpdateScreen() {
        if (updateScreen == null) {
            updateScreen = new UpdateScreen();
        }
        updateScreen.show();
    }

    private void hideUpdateScreen() {
        if (updateScreen != null) {
            updateScreen.hide();
        }
    }

    /** The kill switch: a native screen over the hidden page, with one button that updates the shell. */
    private final class UpdateScreen {
        private final FrameLayout frame;
        private final TextView status;
        private final Button button;

        UpdateScreen() {
            final Activity activity = host.activity();
            final float dp = activity.getResources().getDisplayMetrics().density;
            frame = new FrameLayout(activity);
            final TypedArray colors = activity.getTheme().obtainStyledAttributes(
                    new int[]{android.R.attr.colorBackground});
            frame.setBackgroundColor(colors.getColor(0, 0xffffffff));
            colors.recycle();
            frame.setClickable(true);

            final LinearLayout column = new LinearLayout(activity);
            column.setOrientation(LinearLayout.VERTICAL);
            column.setGravity(Gravity.CENTER_HORIZONTAL);
            final int pad = (int) (24 * dp);
            column.setPadding(pad, pad, pad, pad);

            final TextView title = new TextView(activity);
            title.setTextSize(22);
            title.setGravity(Gravity.CENTER);
            title.setText("Update " + activity.getApplicationInfo().loadLabel(activity.getPackageManager()));
            final TextView body = new TextView(activity);
            body.setTextSize(16);
            body.setGravity(Gravity.CENTER);
            body.setPadding(0, (int) (12 * dp), 0, (int) (24 * dp));
            body.setText("This version can no longer be used. Update to continue.");
            button = new Button(activity);
            button.setText("Update");
            button.setOnClickListener(view -> start());
            status = new TextView(activity);
            status.setGravity(Gravity.CENTER);
            status.setPadding(0, (int) (16 * dp), 0, 0);

            column.addView(title);
            column.addView(body);
            column.addView(button);
            column.addView(status);
            frame.addView(column, new FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.CENTER));
        }

        void show() {
            if (frame.getParent() == null) {
                host.root().addView(frame, new FrameLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
            }
            host.setPageVisible(false);
        }

        void hide() {
            if (frame.getParent() != null) {
                host.root().removeView(frame);
                host.setPageVisible(true);
            }
        }

        private void start() {
            if (job != null && !job.finished) {
                return;
            }
            button.setEnabled(false);
            status.setText("Checking…");
            job = new Job(null);
            worker.execute(job);
        }

        /** Main thread: what the self-update job is doing. */
        void state(String state) {
            status.setText(state.substring(0, 1).toUpperCase(Locale.ROOT) + state.substring(1) + "…");
        }

        void progress(long done, long total) {
            status.setText("Downloading… " + (total == 0 ? 0 : done * 100 / total) + "%");
        }

        void done(String error) {
            button.setEnabled(true);
            status.setText(error == null || error.equals("the user said no") ? ""
                    : error.equals("install_permission")
                    ? "Allow installing apps from this app, then tap Update again."
                    : error);
        }
    }

    // --- one install -----------------------------------------------------------------------------

    /** An install of a redeemed ticket (ticket != null) or of the shell's own update (ticket == null). */
    private final class Job implements Runnable {
        final String id;
        private final String ticket;
        private volatile boolean cancelled;
        volatile boolean finished;
        private final AtomicReference<HttpURLConnection> open = new AtomicReference<>();
        private final AtomicReference<CompletableFuture<Boolean>> question = new AtomicReference<>();
        private final AtomicReference<PackageInstaller.Session> session = new AtomicReference<>();
        private File apk;

        Job(String ticket) {
            this.ticket = ticket;
            final byte[] bytes = new byte[8];
            random.nextBytes(bytes);
            this.id = Hex.encode(bytes);
        }

        boolean self() {
            return ticket == null;
        }

        void cancel() {
            cancelled = true;
            final HttpURLConnection connection = open.get();
            if (connection != null) {
                connection.disconnect();
            }
            final CompletableFuture<Boolean> asking = question.get();
            if (asking != null) {
                asking.complete(false);
            }
            final PackageInstaller.Session writing = session.getAndSet(null);
            if (writing != null) {
                writing.abandon();
            }
        }

        @Override
        public void run() {
            String code = null;
            String message = null;
            try {
                perform();
            } catch (Stop stop) {
                code = stop.code;
                message = stop.getMessage();
            } catch (RuntimeException | JSONException bug) {
                Log.e(TAG, "install " + id, bug);
                code = MirrorReply.FAILED;
                message = "the installer failed: " + bug.getClass().getSimpleName();
            } finally {
                if (apk != null && apk.exists() && !apk.delete()) {
                    Log.w(TAG, "could not delete " + apk);
                }
            }
            if (cancelled && code != null) {
                code = MirrorReply.FAILED;
                message = "cancelled";
            }
            finished = true;
            final String errorCode = code;
            final String errorMessage = message;
            try {
                final JSONObject done = new JSONObject().put("job", id).put("ok", errorCode == null);
                if (errorCode != null) {
                    done.put("error", new JSONObject().put("code", errorCode).put("message", errorMessage));
                }
                host.emit("install.done", done);
            } catch (JSONException impossible) {
                throw new IllegalStateException(impossible);
            }
            if (self() && updateScreen != null) {
                main.post(() -> updateScreen.done(errorMessage));
            }
        }

        private void perform() throws Stop, JSONException {
            final Activity activity = host.activity();
            requireInstallPermission();

            // 1. The descriptor, redeemed (or the update answer's) and checked.
            final JSONObject redeemed;
            if (self()) {
                final JSONObject answer = http(() -> Http.getJson(updateUrl(), userAgent()));
                redeemed = answer.optJSONObject("redeem");
                if (redeemed == null) {
                    throw new Stop(MirrorReply.FAILED, "no update to install");
                }
            } else {
                final JSONArray abis = new JSONArray();
                for (String abi : Build.SUPPORTED_ABIS) {
                    abis.put(abi);
                }
                final JSONObject body = new JSONObject().put("ticket", ticket).put("platform", "android").put("abis", abis);
                redeemed = http(() -> Http.postJson(url(api + "/delivery/tickets/redeem"), body, userAgent()));
            }
            final Descriptor descriptor = check(redeemed);
            final Descriptor.FileEntry file = descriptor.files.get(0);
            final URL from = downloadUrl(redeemed, file);
            final String own = activity.getPackageName();
            if (descriptor.packageName != null && self() != descriptor.packageName.equals(own)) {
                throw new Stop(MirrorReply.FAILED, self() ? "the update is not this app" : "this app cannot install itself");
            }
            stopIfCancelled();

            // 2. The user says yes, to the name and publisher the server signed.
            state("confirming");
            final String what = self()
                    ? "Update " + activity.getApplicationInfo().loadLabel(activity.getPackageManager()) + "?"
                    : "Install " + descriptor.name + "?";
            if (!ask(what, "From " + descriptor.publisher + "\nVersion " + descriptor.version + ", "
                    + megabytes(file.size), self() ? "Update" : "Install")) {
                throw new Stop(MirrorReply.DENIED, "the user said no");
            }

            // 3. The file, its size and SHA-256 checked as it arrives.
            stopIfCancelled();
            state("downloading");
            final File folder = new File(activity.getCacheDir(), "installer");
            if (!folder.isDirectory() && !folder.mkdirs()) {
                throw new Stop(MirrorReply.FAILED, "no room for the download");
            }
            if (folder.getUsableSpace() < file.size * 2 + 16L * 1024 * 1024) {
                throw new Stop(MirrorReply.FAILED, "not enough free space");
            }
            apk = new File(folder, id + ".apk");
            final long total = file.size;
            final long[] last = {0};
            emitProgress(0, total);
            http(() -> {
                Http.download(from, apk, file.size, file.sha256, userAgent(), () -> cancelled, open, done -> {
                    final long now = SystemClock.elapsedRealtime();
                    if (now - last[0] >= PROGRESS_MS || done == total) {
                        last[0] = now;
                        emitProgress(done, total);
                    }
                });
                return null;
            });

            // 4. What the APK itself says: its package, and its signer.
            state("verifying");
            final String packageName = checkApk(descriptor, own);

            // 5. Android's installer, and its own dialog.
            stopIfCancelled();
            requireInstallPermission();
            state("installing");
            final Intent result = installApk(packageName, file.size);
            final int status = result.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE);
            if (status == PackageInstaller.STATUS_FAILURE_ABORTED) {
                throw new Stop(MirrorReply.DENIED, "the user said no");
            }
            if (status != PackageInstaller.STATUS_SUCCESS) {
                throw new Stop(MirrorReply.FAILED, statusMessage(result, "Android refused the install"));
            }
            if (!self()) {
                records.put(descriptor.app, descriptor.version, packageName, descriptor.name, descriptor.publisher);
            }
        }

        private Descriptor check(JSONObject redeemed) throws Stop {
            final String text = redeemed.optString("descriptor", "");
            final Descriptor descriptor;
            try {
                Descriptor.verifySignature(text, redeemed.optString("kid", ""), redeemed.optString("signature", ""), keys);
                descriptor = Descriptor.parse(text, "android", System.currentTimeMillis() / 1000);
            } catch (Descriptor.Rejected rejected) {
                throw new Stop(MirrorReply.FAILED, "the descriptor is refused: " + rejected.getMessage());
            }
            if (self() ? !descriptor.app.equals(selfApp) : !descriptor.ticketId.equals(Descriptor.ticketId(ticket))) {
                throw new Stop(MirrorReply.FAILED, "the descriptor is for another " + (self() ? "app" : "ticket"));
            }
            return descriptor;
        }

        private URL downloadUrl(JSONObject redeemed, Descriptor.FileEntry file) throws Stop {
            final JSONObject urls = redeemed.optJSONObject("urls");
            final URL from = url(urls == null ? "" : urls.optString(file.sha256, ""));
            if (from == null || !Http.allowedDownload(from, downloadHosts, host.devBuild())) {
                throw new Stop(MirrorReply.FAILED, "the download is not on an allowed host");
            }
            return from;
        }

        @SuppressWarnings("deprecation")
        private String checkApk(Descriptor descriptor, String own) throws Stop {
            final PackageManager pm = host.activity().getPackageManager();
            final int flags = Build.VERSION.SDK_INT >= 28 ? PackageManager.GET_SIGNING_CERTIFICATES : 0;
            final PackageInfo archive = pm.getPackageArchiveInfo(apk.getPath(), flags);
            if (archive == null) {
                throw new Stop(MirrorReply.FAILED, "the file is not an APK Android can read");
            }
            final String packageName = archive.packageName;
            if (descriptor.packageName != null && !descriptor.packageName.equals(packageName)) {
                throw new Stop(MirrorReply.FAILED, "the APK is " + packageName + ", not " + descriptor.packageName);
            }
            if (self() != packageName.equals(own)) {
                throw new Stop(MirrorReply.FAILED, self() ? "the update is not this app" : "this app cannot install itself");
            }
            // Android 9 and later read the signer from the archive; 8.x cannot read a v2-only signature that
            // way, and there the descriptor's SHA-256 (and, for an update, Android's own signer rule) stands.
            final List<String> signers = signers(archive);
            if (signers != null) {
                if (descriptor.signer != null && !signers.equals(Arrays.asList(descriptor.signer))) {
                    throw new Stop(MirrorReply.FAILED, "the APK's signer is not the one the server named");
                }
                if (self()) {
                    try {
                        final List<String> mine = signers(pm.getPackageInfo(own, flags));
                        if (mine != null && !mine.equals(signers)) {
                            throw new Stop(MirrorReply.FAILED, "the update is not signed like this app");
                        }
                    } catch (PackageManager.NameNotFoundException impossible) {
                        throw new IllegalStateException(impossible);
                    }
                }
            }
            return packageName;
        }

        private Intent installApk(String packageName, long size) throws Stop {
            final PackageInstaller installer = host.activity().getPackageManager().getPackageInstaller();
            final PackageInstaller.SessionParams params =
                    new PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL);
            params.setAppPackageName(packageName);
            params.setSize(size);
            final int request = nextRequest.getAndIncrement();
            final CompletableFuture<Intent> outcome = new CompletableFuture<>();
            main.post(() -> waiting.put(request, new Consumer<Intent>() {
                @Override
                public void accept(Intent result) {
                    final int status = result.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE);
                    if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
                        waiting.put(request, this);
                        if (!confirmWithSystem(result)) {
                            waiting.remove(request);
                            outcome.complete(new Intent().putExtra(PackageInstaller.EXTRA_STATUS_MESSAGE,
                                    "Android's install screen did not open"));
                        }
                    } else {
                        outcome.complete(result);
                    }
                }
            }));
            try {
                final int sessionId = installer.createSession(params);
                final PackageInstaller.Session writing = installer.openSession(sessionId);
                session.set(writing);
                try (OutputStream out = writing.openWrite("base.apk", 0, size); InputStream in = new FileInputStream(apk)) {
                    final byte[] buffer = new byte[64 * 1024];
                    int read;
                    while ((read = in.read(buffer)) != -1) {
                        out.write(buffer, 0, read);
                    }
                    writing.fsync(out);
                }
                // A cancel before this point abandons the session; from here on it is Android's.
                if (session.getAndSet(null) == null || cancelled) {
                    throw new IOException("cancelled");
                }
                writing.commit(resultSender(request));
                writing.close();
            } catch (IOException | SecurityException failure) {
                main.post(() -> waiting.remove(request));
                final PackageInstaller.Session writing = session.getAndSet(null);
                if (writing != null) {
                    writing.abandon();
                }
                throw new Stop(MirrorReply.FAILED, cancelled ? "cancelled" : "install: " + failure.getMessage());
            }
            try {
                return outcome.get();
            } catch (InterruptedException | ExecutionException interrupted) {
                Thread.currentThread().interrupt();
                throw new Stop(MirrorReply.FAILED, "interrupted");
            }
        }

        /** Without "install unknown apps" for this app, opens that setting and stops: the page may ask again. */
        private void requireInstallPermission() throws Stop {
            final Activity activity = host.activity();
            if (activity.getPackageManager().canRequestPackageInstalls()) {
                return;
            }
            main.post(() -> {
                try {
                    activity.startActivity(new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                            Uri.parse("package:" + activity.getPackageName())));
                } catch (ActivityNotFoundException missing) {
                    Log.w(TAG, "no unknown-sources settings screen");
                }
            });
            throw new Stop(MirrorReply.DENIED, "install_permission");
        }

        /** The native question, from this worker thread; false when the user says no or the job is cancelled. */
        private boolean ask(String title, String message, String yes) throws Stop {
            final CompletableFuture<Boolean> answer = new CompletableFuture<>();
            question.set(answer);
            final AtomicReference<AlertDialog> shown = new AtomicReference<>();
            main.post(() -> {
                if (answer.isDone()) {
                    return;
                }
                shown.set(new AlertDialog.Builder(host.activity())
                        .setTitle(title)
                        .setMessage(message)
                        .setPositiveButton(yes, (dialog, which) -> answer.complete(true))
                        .setNegativeButton("Cancel", (dialog, which) -> answer.complete(false))
                        .setOnCancelListener(dialog -> answer.complete(false))
                        .show());
            });
            try {
                return answer.get();
            } catch (InterruptedException | ExecutionException interrupted) {
                Thread.currentThread().interrupt();
                throw new Stop(MirrorReply.FAILED, "interrupted");
            } finally {
                question.set(null);
                main.post(() -> {
                    final AlertDialog dialog = shown.get();
                    if (dialog != null && dialog.isShowing()) {
                        dialog.dismiss();
                    }
                });
            }
        }

        private void stopIfCancelled() throws Stop {
            if (cancelled) {
                throw new Stop(MirrorReply.FAILED, "cancelled");
            }
        }

        private void state(String state) throws JSONException {
            host.emit("install.state", new JSONObject().put("job", id).put("state", state));
            if (self() && updateScreen != null) {
                main.post(() -> updateScreen.state(state));
            }
        }

        private void emitProgress(long done, long total) {
            try {
                host.emit("install.progress",
                        new JSONObject().put("job", id).put("done_bytes", done).put("total_bytes", total));
            } catch (JSONException impossible) {
                throw new IllegalStateException(impossible);
            }
            if (self() && updateScreen != null) {
                main.post(() -> updateScreen.progress(done, total));
            }
        }
    }

    /** Why a job stopped: one of the channel's error codes and a message for the page. */
    private static final class Stop extends Exception {
        private static final long serialVersionUID = 1L;
        final String code;

        Stop(String code, String message) {
            super(message);
            this.code = code;
        }
    }

    private interface Call<T> {
        T run() throws Http.Failure;
    }

    /** Runs an HTTP call, turning its failure into the page's words: a used or unknown ticket is a 404. */
    private static <T> T http(Call<T> call) throws Stop {
        try {
            return call.run();
        } catch (Http.Failure failure) {
            if (failure.status == 404) {
                throw new Stop(MirrorReply.FAILED, "the ticket was used, expired or is unknown");
            }
            throw new Stop(MirrorReply.FAILED, failure.getMessage());
        }
    }

    // --- small things ----------------------------------------------------------------------------

    private static URL url(String text) {
        try {
            return text.isEmpty() ? null : new URL(text);
        } catch (MalformedURLException bad) {
            return null;
        }
    }

    private static String userAgent() {
        return "native-mirror-installer/" + VERSION + " (android)";
    }

    private static String megabytes(long bytes) {
        return String.format(Locale.ROOT, "%.1f MB", bytes / 1_000_000.0);
    }

    @SuppressWarnings("deprecation")
    private long ownBuild() {
        try {
            final PackageInfo info = host.activity().getPackageManager()
                    .getPackageInfo(host.activity().getPackageName(), 0);
            return Build.VERSION.SDK_INT >= 28 ? info.getLongVersionCode() : info.versionCode;
        } catch (PackageManager.NameNotFoundException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    /** The SHA-256 of each current signing certificate, sorted; null when Android cannot say (before 9). */
    private static List<String> signers(PackageInfo info) {
        if (Build.VERSION.SDK_INT < 28 || info.signingInfo == null) {
            return null;
        }
        final SigningInfo signing = info.signingInfo;
        final Signature[] certificates = signing.getApkContentsSigners();
        if (certificates == null || certificates.length == 0) {
            return null;
        }
        final List<String> out = new ArrayList<>();
        try {
            for (Signature certificate : certificates) {
                out.add(Hex.encode(MessageDigest.getInstance("SHA-256").digest(certificate.toByteArray())));
            }
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
        out.sort(null);
        return out;
    }
}
