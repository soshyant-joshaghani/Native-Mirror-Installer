package app.nativemirror.installer;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/**
 * Where PackageInstaller reports a session's or an uninstall's outcome. Declared in the manifest, not exported:
 * only the system, through the installer's own PendingIntent, can reach it. It hands the result to the running
 * installer, which owns the job.
 */
public final class InstallReceiver extends BroadcastReceiver {

    static final String ACTION = "app.nativemirror.installer.RESULT";
    static final String EXTRA_TICKET = "app.nativemirror.installer.ticket";

    @Override
    public void onReceive(Context context, Intent intent) {
        if (ACTION.equals(intent.getAction())) {
            Installer.deliver(intent);
        }
    }
}
