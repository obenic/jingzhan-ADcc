package com.adcc.relaypreview;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/**
 * Exported receiver ONLY for protected system broadcasts (boot, package replace, time/timezone change).
 * Daily internal alarm is isolated in BgDailyAlarmReceiver (exported="false").
 */
public class BgAlarmReceiver extends BroadcastReceiver {

    @Override
    public void onReceive(Context context, Intent intent) {
        if (context == null || intent == null) return;
        String act = intent.getAction();
        if (Intent.ACTION_BOOT_COMPLETED.equals(act)
                || Intent.ACTION_MY_PACKAGE_REPLACED.equals(act)
                || Intent.ACTION_TIME_CHANGED.equals(act)
                || Intent.ACTION_TIMEZONE_CHANGED.equals(act)) {
            MirrorNativeKit.scheduleBgTasks(context);
            MirrorNativeKit.requestWidgetRefreshUI(context);
        }
    }
}
