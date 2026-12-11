package com.adcc.relaypreview;

import android.app.PendingIntent;
import android.appwidget.AppWidgetManager;
import android.appwidget.AppWidgetProvider;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.os.Bundle;
import android.view.View;
import android.widget.RemoteViews;

import org.json.JSONArray;
import org.json.JSONObject;

public class MirrorWidgetProvider extends AppWidgetProvider {

    @Override
    public void onReceive(Context context, Intent intent) {
        super.onReceive(context, intent);
        if (context == null || intent == null) return;
        String act = intent.getAction();
        if (MirrorNativeKit.ACTION_WIDGET_REFRESH.equals(act)) {
            if (!MirrorNativeKit.verifyInternalBroadcast(context, intent, MirrorNativeKit.ACTION_WIDGET_REFRESH)) return;
            if (!MirrorNativeKit.allowWidgetActionNow(context)) return;
            MirrorNativeKit.haptic(context, "tap");
            updateAllWidgets(context, "刷新中…");
            MirrorNativeKit.enqueueImmediateBgJob(context, false, true, false, true);
        } else if (MirrorNativeKit.ACTION_WIDGET_CHECKIN.equals(act)) {
            if (!MirrorNativeKit.verifyInternalBroadcast(context, intent, MirrorNativeKit.ACTION_WIDGET_CHECKIN)) return;
            if (!MirrorNativeKit.allowWidgetActionNow(context)) return;
            MirrorNativeKit.haptic(context, "medium");
            updateAllWidgets(context, "签到中…");
            MirrorNativeKit.enqueueImmediateBgJob(context, true, true, true, true);
        }
    }

    @Override
    public void onUpdate(Context context, AppWidgetManager appWidgetManager, int[] appWidgetIds) {
        if (context == null || appWidgetManager == null || appWidgetIds == null) return;
        for (int id : appWidgetIds) {
            try {
                Bundle opts = appWidgetManager.getAppWidgetOptions(id);
                appWidgetManager.updateAppWidget(id, buildViews(context, opts, null));
            } catch (Throwable e) {
                MirrorNativeKit.appendDiagLogEx(context, "ERR", "widget", "onUpdate:" + id, 0,
                        MirrorNativeKit.formatThrowableBrief(e), false);
            }
        }
    }

    @Override
    public void onAppWidgetOptionsChanged(Context context, AppWidgetManager appWidgetManager,
                                          int appWidgetId, Bundle newOptions) {
        if (context == null || appWidgetManager == null) return;
        try {
            appWidgetManager.updateAppWidget(appWidgetId, buildViews(context, newOptions, null));
        } catch (Throwable e) {
            MirrorNativeKit.appendDiagLogEx(context, "ERR", "widget", "onOptions:" + appWidgetId, 0,
                    MirrorNativeKit.formatThrowableBrief(e), false);
        }
    }

    public static void refreshAllWidgetsNow(Context context) {
        updateAllWidgets(context, null);
    }

    private static void updateAllWidgets(Context context, String statusOverride) {
        try {
            AppWidgetManager awm = AppWidgetManager.getInstance(context);
            int[] ids = awm.getAppWidgetIds(new ComponentName(context, MirrorWidgetProvider.class));
            if (ids == null || ids.length == 0) return;
            for (int id : ids) {
                Bundle opts = awm.getAppWidgetOptions(id);
                awm.updateAppWidget(id, buildViews(context, opts, statusOverride));
            }
        } catch (Throwable e) {
            MirrorNativeKit.appendDiagLogEx(context, "ERR", "widget", "updateAllWidgets", 0,
                    MirrorNativeKit.formatThrowableBrief(e), false);
        }
    }

    private static int getColorCompat(Context ctx, int resId) {
        if (Build.VERSION.SDK_INT >= 23) {
            return ctx.getColor(resId);
        }
        @SuppressWarnings("deprecation")
        int c = ctx.getResources().getColor(resId);
        return c;
    }

    private static int resolveMaxRows(Bundle opts) {
        if (opts == null) return 4;
        int minH = opts.getInt(AppWidgetManager.OPTION_APPWIDGET_MIN_HEIGHT, 0);
        int maxH = opts.getInt(AppWidgetManager.OPTION_APPWIDGET_MAX_HEIGHT, 0);
        int h = minH > 0 ? minH : maxH;
        if (h <= 0) return 4;
        if (h < 138) return 2;
        if (h < 185) return 3;
        if (h < 228) return 4;
        if (h < 268) return 5;
        return 6;
    }

    private static RemoteViews buildViews(Context context, Bundle opts, String statusOverride) {
        RemoteViews rv = new RemoteViews(context.getPackageName(), R.layout.widget_mirror);
        JSONObject snap = MirrorNativeKit.getWidgetSnapshot(context);
        String timeTxt = (statusOverride != null && statusOverride.length() > 0)
                ? statusOverride
                : snap.optString("time", "点刷新同步");
        String totalBal = snap.optString("balOnly", "");
        if (totalBal.length() == 0) {
            String rawLegacy = snap.optString("totalBal", "打开镜站同步");
            int dotIdx = rawLegacy.indexOf("·");
            totalBal = dotIdx > 0 ? rawLegacy.substring(0, dotIdx).trim() : rawLegacy;
        }
        String leftK = snap.optString("leftK", "");
        if (leftK.length() == 0) {
            int connC = snap.optInt("connCount", 0);
            leftK = connC > 0 ? ("总余额 · 已接 " + connC + " 家") : "总余额";
        }
        String ckText = snap.optString("ckText", "今日待同步");
        String rightV = snap.optString("rightV", "");
        if (rightV.length() == 0) {
            int okC = snap.optInt("okCount", snap.optInt("connCount", 0));
            int warnC = snap.optInt("warnCount", 0);
            rightV = warnC > 0 ? ("正常 " + okC + " · 异常 " + warnC) : ("正常 " + okC + " 家");
        }

        int cGreen = getColorCompat(context, R.color.w_green);
        int cAmber = getColorCompat(context, R.color.w_amber);
        int cRed = getColorCompat(context, R.color.w_red);
        int cSub = getColorCompat(context, R.color.w_sub);
        int cInk = getColorCompat(context, R.color.w_ink);

        rv.setTextViewText(R.id.w_time, timeTxt);
        rv.setTextViewText(R.id.w_kpi_left_k, leftK);
        rv.setTextViewText(R.id.w_summary_bal, totalBal);
        rv.setTextViewText(R.id.w_summary_ck, ckText);
        rv.setTextViewText(R.id.w_kpi_right_v, rightV);

        boolean allCkDone = snap.optBoolean("allCkDone", false);
        rv.setTextColor(R.id.w_summary_ck, allCkDone ? cGreen : cAmber);

        int[] rowIds = new int[]{R.id.w_row1, R.id.w_row2, R.id.w_row3, R.id.w_row4, R.id.w_row5, R.id.w_row6};
        int[] dotIds = new int[]{R.id.w_r1_dot, R.id.w_r2_dot, R.id.w_r3_dot, R.id.w_r4_dot, R.id.w_r5_dot, R.id.w_r6_dot};
        int[] nameIds = new int[]{R.id.w_r1_name, R.id.w_r2_name, R.id.w_r3_name, R.id.w_r4_name, R.id.w_r5_name, R.id.w_r6_name};
        int[] tagIds = new int[]{R.id.w_r1_tag, R.id.w_r2_tag, R.id.w_r3_tag, R.id.w_r4_tag, R.id.w_r5_tag, R.id.w_r6_tag};
        int[] valIds = new int[]{R.id.w_r1_val, R.id.w_r2_val, R.id.w_r3_val, R.id.w_r4_val, R.id.w_r5_val, R.id.w_r6_val};

        JSONArray items = snap.optJSONArray("items");
        int maxRows = resolveMaxRows(opts);
        int shownRows = 0;

        if (items != null && items.length() > 0) {
            for (int i = 0; i < rowIds.length; i++) {
                JSONObject it = (i < maxRows && i < items.length()) ? items.optJSONObject(i) : null;
                if (it != null) {
                    shownRows++;
                    boolean ok = it.optBoolean("ok", true);
                    String ck = it.optString("ck", "");
                    rv.setViewVisibility(rowIds[i], View.VISIBLE);
                    rv.setTextViewText(nameIds[i], it.optString("name", ""));
                    rv.setTextViewText(valIds[i], it.optString("val", "—"));

                    String customTag = it.optString("tag", "");
                    String lvl = it.optString("lvl", "err");
                    boolean isWarnAmber = "warn".equals(lvl);
                    String tagTxt = "";
                    int tagColor = cSub;
                    int dotColor = ok ? cGreen : (isWarnAmber ? cAmber : cRed);
                    int valColor = ok ? cGreen : (isWarnAmber ? cAmber : cRed);
                    if (!ok) {
                        tagTxt = customTag.length() > 0 ? customTag : "异常";
                        tagColor = isWarnAmber ? cAmber : cRed;
                    } else if ("done".equals(ck)) {
                        tagTxt = "已签";
                        tagColor = cGreen;
                    } else if ("todo".equals(ck)) {
                        tagTxt = "待签";
                        tagColor = cAmber;
                        dotColor = cAmber;
                    }
                    rv.setTextViewText(tagIds[i], tagTxt);
                    rv.setTextColor(tagIds[i], tagColor);
                    rv.setTextColor(dotIds[i], dotColor);
                    rv.setTextColor(valIds[i], valColor);
                } else {
                    rv.setViewVisibility(rowIds[i], View.GONE);
                }
            }
        } else {
            rv.setViewVisibility(R.id.w_row1, View.VISIBLE);
            rv.setTextColor(R.id.w_r1_dot, cSub);
            rv.setTextViewText(R.id.w_r1_name, "点击打开镜站以同步站点数据");
            rv.setTextViewText(R.id.w_r1_tag, "");
            rv.setTextViewText(R.id.w_r1_val, "");
            rv.setTextColor(R.id.w_r1_val, cInk);
            for (int i = 1; i < rowIds.length; i++) {
                rv.setViewVisibility(rowIds[i], View.GONE);
            }
        }

        int totalStations = snap.optInt("totalCount", items != null ? items.length() : 0);
        int warnCount = snap.optInt("warnCount", 0);
        int remain = Math.max(0, totalStations - shownRows);
        String footLeft;
        if (totalStations <= 0) {
            footLeft = "点按进入镜站面板";
        } else if (remain > 0) {
            footLeft = "还有 " + remain + " 家站点" + (warnCount > 0 ? (" · " + warnCount + " 项需处理") : "");
        } else {
            footLeft = "共 " + totalStations + " 家站点" + (warnCount > 0 ? (" · " + warnCount + " 项需处理") : " · 全部已展示");
        }
        rv.setViewVisibility(R.id.w_footer, maxRows >= 4 ? View.VISIBLE : View.GONE);
        rv.setTextViewText(R.id.w_footer_left, footLeft);

        Intent openApp = context.getPackageManager().getLaunchIntentForPackage(context.getPackageName());
        if (openApp == null) {
            openApp = new Intent(Intent.ACTION_MAIN);
            openApp.addCategory(Intent.CATEGORY_LAUNCHER);
            openApp.setComponent(new ComponentName(context, MainActivity.class));
        }
        openApp.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                | Intent.FLAG_ACTIVITY_RESET_TASK_IF_NEEDED
                | Intent.FLAG_ACTIVITY_SINGLE_TOP);
        PendingIntent piOpen = PendingIntent.getActivity(
                context, 4301, openApp, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        rv.setOnClickPendingIntent(R.id.w_root, piOpen);

        Intent refInt = new Intent(context, MirrorWidgetProvider.class);
        refInt.setAction(MirrorNativeKit.ACTION_WIDGET_REFRESH);
        refInt.putExtra(MirrorNativeKit.EXTRA_INTERNAL_SIG,
                MirrorNativeKit.getInternalBroadcastSig(context, MirrorNativeKit.ACTION_WIDGET_REFRESH));
        PendingIntent piRef = PendingIntent.getBroadcast(
                context, 4302, refInt, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        rv.setOnClickPendingIntent(R.id.w_btn_refresh, piRef);

        Intent ckInt = new Intent(context, MirrorWidgetProvider.class);
        ckInt.setAction(MirrorNativeKit.ACTION_WIDGET_CHECKIN);
        ckInt.putExtra(MirrorNativeKit.EXTRA_INTERNAL_SIG,
                MirrorNativeKit.getInternalBroadcastSig(context, MirrorNativeKit.ACTION_WIDGET_CHECKIN));
        PendingIntent piCk = PendingIntent.getBroadcast(
                context, 4303, ckInt, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        rv.setOnClickPendingIntent(R.id.w_btn_checkin, piCk);

        return rv;
    }
}
