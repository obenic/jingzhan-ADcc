package com.adcc.relaypreview;

import android.app.Activity;
import android.app.KeyguardManager;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ContentValues;
import android.content.Context;
import android.content.DialogInterface;
import android.database.Cursor;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;
import android.content.res.Configuration;
import android.graphics.Color;
import android.graphics.drawable.ColorDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.Environment;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.Looper;
import android.provider.MediaStore;
import android.provider.OpenableColumns;
import android.provider.Settings;
import android.util.Base64;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowManager;
import android.net.http.SslError;
import android.webkit.ConsoleMessage;
import android.webkit.CookieManager;
import android.webkit.JavascriptInterface;
import android.webkit.JsResult;
import android.webkit.RenderProcessGoneDetail;
import android.webkit.SslErrorHandler;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.FrameLayout;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.text.SimpleDateFormat;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.ArrayDeque;
import java.util.Date;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
import java.util.TimeZone;
import java.util.concurrent.ExecutorService;
import java.util.regex.Pattern;


public class MainActivity extends Activity {

    private static final int BG_LIGHT = Color.parseColor("#f7f8fc");
    private static final int BG_DARK = Color.parseColor("#0b0e14");

    private static final int REQ_WEB = 4101;
    private static final int REQ_PICK_BACKUP = 4102;
    private static final int REQ_CREATE_BACKUP = 4103;
    private static final int REQ_FILE_CHOOSER = 4104;
    private static final int REQ_AUTH_CRED = 4105;
    private static final int REQ_NOTIF_PERM = 4106;
    private static final int REQ_INSTALL_UNKNOWN_APP = 4107;
    private static final long MAX_APK_BYTES = 64L * 1024L * 1024L;
    private final AtomicBoolean apkDlCancelled = new AtomicBoolean(false);
    private final AtomicInteger apkDlSeq = new AtomicInteger(0);
    private final AtomicReference<HttpURLConnection> activeApkDlConn = new AtomicReference<HttpURLConnection>(null);
    private volatile String pendingInstallCb = null;

    private WebView webView;
    private String pendingPickBackupCb = null;
    private String pendingCreateBackupCb = null;
    private String pendingCreateBackupContent = null;
    private String pendingCreateBackupName = null;
    private int pendingCreateVaultCount = 0;
    private int pendingCreateCookieCount = 0;
    private boolean pendingCreateEncrypted = false;
    private static final int MAX_HTTP_BODY_BYTES = 4 * 1024 * 1024;
    private static final long DNS_FAIL_TTL_MS = 15000L;
    private final ConcurrentHashMap<String, Long> dnsFailHosts = new ConcurrentHashMap<String, Long>();
    private ValueCallback<Uri[]> pendingFileChooserCb = null;
    private String pendingBiometricCb = null;
    private final AtomicReference<String> pendingShortcutAction = new AtomicReference<String>(null);
    private volatile boolean mainPageLoaded = false;
    private CancellationSignal activeBioCancel = null;
    private volatile long lastNativeBioAuthAt = 0L;
    private static final Pattern VAULT_PW_KEY_RE = Pattern.compile("^pw:[A-Za-z0-9_\\-]+$");
    private final ConcurrentHashMap<String, JSONObject> stagedVaultImports = new ConcurrentHashMap<String, JSONObject>();
    private final ConcurrentHashMap<String, Long> stagedVaultTimes = new ConcurrentHashMap<String, Long>();

    private static String genNonce() {
        byte[] b = new byte[16];
        new SecureRandom().nextBytes(b);
        return Base64.encodeToString(b, Base64.NO_WRAP);
    }
    /** v3.9.36: full-viewport host behind main webView so off-screen webAct
     *  WebViews get real layout dimensions, active visibilityState and working
     *  IntersectionObserver for Cloudflare Turnstile auto-verification. */
    private FrameLayout rootContainer = null;
    private FrameLayout offscreenHost = null;
    private View launchCover = null;
    private boolean launchCoverDismissed = false;
    private boolean currentDark = false;
    /** Callback id of the page-side openWeb promise awaiting LoginActivity. */
    private String pendingWebCb = null;
    private MuseBridge museBridge = null;
    /** Default UA of this app's WebViews, captured in onCreate. Native bridge
     *  requests carry it so a station session sees the same client fingerprint
     *  that created it in the login window (some backends bind the session to
     *  the user agent — v2.2.2 session-consistency fix). */
    private volatile String webUa = null;
    private static final String ACCT_COOKIE_PREFS = "relay_acct_cookies";
    private final Set<HttpURLConnection> activeHttpConns =
            Collections.synchronizedSet(new HashSet<HttpURLConnection>());

    private static String acctCookieKey(String origin, String acctKey) {
        String norm = MirrorNativeKit.originOfUrl(origin);
        return "ck|" + (norm.length() > 0 ? norm : origin) + "|" + acctKey;
    }

    private static String activeOriginAcctKey(String origin) {
        String norm = MirrorNativeKit.originOfUrl(origin);
        return "act|" + (norm.length() > 0 ? norm : origin);
    }

    private static void parseCookieStringIntoMap(String cookieStr, Map<String, String> out) {
        if (cookieStr == null || cookieStr.length() == 0) return;
        String[] parts = cookieStr.split(";");
        for (String p : parts) {
            int eq = p.indexOf('=');
            if (eq <= 0) continue;
            String k = p.substring(0, eq).trim();
            String v = p.substring(eq + 1).trim();
            if (k.length() > 0) out.put(k, v);
        }
    }

    static void saveOriginCookieSnapshot(Context ctx, String origin, String acctKey) {
        if (ctx == null || origin == null || origin.length() == 0
                || acctKey == null || acctKey.length() == 0) return;
        String normOrigin = MirrorNativeKit.originOfUrl(origin);
        if (normOrigin.length() == 0) return;
        synchronized (MirrorNativeKit.COOKIE_VAULT_LOCK) {
            try {
                CookieManager cm = CookieManager.getInstance();
                cm.flush();
                LinkedHashMap<String, String> map = new LinkedHashMap<String, String>();
                String[] paths = new String[]{"", "/", "/api", "/api/user", "/api/v1", "/v2", "/user", "/console", "/panel", "/keys", "/tokens", "/auth", "/oauth", "/oauth2", "/dashboard", "/checkin", "/sub2"};
                for (String p : paths) {
                    parseCookieStringIntoMap(cm.getCookie(normOrigin + p), map);
                }
                SharedPreferences sp = ctx.getApplicationContext().getSharedPreferences(ACCT_COOKIE_PREFS, MODE_PRIVATE);
                if (map.isEmpty()) {
                    // Never overwrite an existing non-empty cookie snapshot with "{}"
                    // (e.g. after cold restart cleared session cookies); explicit clears use clearAcctCookieSnapshot.
                    String existingEnc = sp.getString(acctCookieKey(normOrigin, acctKey), null);
                    String existingDec = MirrorNativeKit.decryptPrefValue(ctx, existingEnc);
                    if (existingDec != null && existingDec.length() > 2) {
                        return;
                    }
                    return;
                }
                JSONObject obj = new JSONObject();
                for (Map.Entry<String, String> ent : map.entrySet()) {
                    obj.put(ent.getKey(), ent.getValue());
                }
                sp.edit()
                        .putString(acctCookieKey(normOrigin, acctKey), MirrorNativeKit.encryptPrefValue(ctx, obj.toString()))
                        .putString(activeOriginAcctKey(normOrigin), acctKey)
                        .commit();
            } catch (Exception ignored) {}
        }
    }

    private static volatile Handler cmBarrierHandler;
    private static Handler getCmBarrierHandler() {
        Handler h = cmBarrierHandler;
        if (h != null) return h;
        synchronized (MainActivity.class) {
            if (cmBarrierHandler == null) {
                HandlerThread ht = new HandlerThread("jz-cm-barrier");
                ht.start();
                cmBarrierHandler = new Handler(ht.getLooper());
            }
            return cmBarrierHandler;
        }
    }

    private static void awaitCookieManagerBarrier(final CookieManager cm, final String url) {
        if (cm == null || url == null || url.length() == 0) return;
        if (Looper.myLooper() == Looper.getMainLooper()) {
            try { cm.flush(); } catch (Exception ignored) {}
            return;
        }
        final CountDownLatch latch = new CountDownLatch(1);
        try {
            // Execute setCookie(..., ValueCallback) on a dedicated HandlerThread so Chromium
            // dispatches onReceiveValue onto that thread's Looper instead of MainLooper (no UI AB-BA lock).
            getCmBarrierHandler().post(new Runnable() {
                @Override public void run() {
                    try {
                        cm.setCookie(url, "__jz_cm_barrier=1; Max-Age=0; Path=/", new ValueCallback<Boolean>() {
                            @Override public void onReceiveValue(Boolean value) {
                                latch.countDown();
                            }
                        });
                    } catch (Exception e) {
                        latch.countDown();
                    }
                }
            });
            latch.await(700L, TimeUnit.MILLISECONDS);
        } catch (Exception ignored) {}
        try { cm.flush(); } catch (Exception ignored) {}
    }

    private static void clearWebViewCookiesForOrigin(String origin) {
        String norm = MirrorNativeKit.originOfUrl(origin);
        if (norm.length() == 0) return;
        String[] subPaths = new String[]{"", "/api", "/api/user", "/api/v1", "/v2", "/user", "/auth", "/oauth", "/oauth2", "/console", "/panel", "/keys", "/tokens", "/login", "/dashboard", "/checkin", "/sub2", "/v1"};
        for (String sp : subPaths) {
            clearCookiesForUrlStatic(norm + sp);
        }
        awaitCookieManagerBarrier(CookieManager.getInstance(), norm);
    }

    private static void clearCookiesForUrlStatic(String url) {
        try {
            CookieManager cm = CookieManager.getInstance();
            String existing = cm.getCookie(url);
            if (existing != null) {
                Uri parsed = Uri.parse(url);
                String host = parsed.getHost();
                String urlPath = parsed.getPath();
                boolean isHttps = url != null && url.startsWith("https://");
                LinkedHashSet<String> paths = new LinkedHashSet<String>();
                paths.add("/");
                if (urlPath != null && urlPath.length() > 1) {
                    String cleanP = urlPath.endsWith("/") ? urlPath.substring(0, urlPath.length() - 1) : urlPath;
                    if (cleanP.length() > 0) paths.add(cleanP);
                    int slash = cleanP.lastIndexOf('/');
                    while (slash > 0) {
                        paths.add(cleanP.substring(0, slash));
                        slash = cleanP.lastIndexOf('/', slash - 1);
                    }
                }
                LinkedHashSet<String> domains = new LinkedHashSet<String>();
                if (host != null && host.length() > 0) {
                    String lowH = host.toLowerCase(Locale.US);
                    domains.add("." + lowH);
                    String[] segs = lowH.split("\\.");
                    for (int si = 1; si <= segs.length - 2; si++) {
                        StringBuilder dom = new StringBuilder();
                        for (int sj = si; sj < segs.length; sj++) {
                            dom.append('.').append(segs[sj]);
                        }
                        domains.add(dom.toString());
                    }
                }
                String[] parts = existing.split(";");
                for (String p : parts) {
                    String name = p.trim().split("=", 2)[0].trim();
                    if (name.length() == 0) continue;
                    for (String cp : paths) {
                        String exp = name + "=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; Path=" + cp;
                        cm.setCookie(url, exp);
                        cm.setCookie(url, exp + "; Secure");
                        if (isHttps) {
                            cm.setCookie(url, exp + "; Secure; SameSite=None; Partitioned");
                        }
                        for (String dm : domains) {
                            cm.setCookie(url, exp + "; Domain=" + dm);
                            cm.setCookie(url, exp + "; Domain=" + dm + "; Secure");
                            if (isHttps) {
                                cm.setCookie(url, exp + "; Domain=" + dm + "; Secure; SameSite=None; Partitioned");
                            }
                        }
                    }
                }
            }
            cm.flush();
        } catch (Exception ignored) {}
    }

    static void ensureOriginAcctActive(Context ctx, String origin, String targetAcctKey) {
        if (ctx == null || origin == null || origin.length() == 0
                || targetAcctKey == null || targetAcctKey.length() == 0) return;
        String normOrigin = MirrorNativeKit.originOfUrl(origin);
        if (normOrigin.length() == 0) return;
        synchronized (MirrorNativeKit.COOKIE_VAULT_LOCK) {
            try {
                SharedPreferences sp = ctx.getApplicationContext().getSharedPreferences(ACCT_COOKIE_PREFS, MODE_PRIVATE);
                String curActive = sp.getString(activeOriginAcctKey(normOrigin), null);
                CookieManager cm = CookieManager.getInstance();
                String encSaved = sp.getString(acctCookieKey(normOrigin, targetAcctKey), null);
                String savedJson = MirrorNativeKit.decryptPrefValue(ctx, encSaved);
                boolean hasSaved = savedJson != null && savedJson.length() > 2;
                String liveNow = cm.getCookie(normOrigin);
                if (targetAcctKey.equals(curActive) && (!hasSaved || (liveNow != null && liveNow.length() > 0))) {
                    return;
                }
                if (curActive != null && curActive.length() > 0 && !curActive.equals(targetAcctKey)) {
                    saveOriginCookieSnapshot(ctx, normOrigin, curActive);
                }
                clearWebViewCookiesForOrigin(normOrigin);
                if (hasSaved) {
                    JSONObject obj = new JSONObject(savedJson);
                    boolean isHttps = normOrigin.startsWith("https://");
                    Iterator<String> it = obj.keys();
                    while (it.hasNext()) {
                        String k = it.next();
                        String v = obj.optString(k, "");
                        if (k != null && k.length() > 0) {
                            cm.setCookie(normOrigin, k + "=" + v + "; Path=/; Max-Age=2592000" + (isHttps ? "; Secure" : ""));
                        }
                    }
                    awaitCookieManagerBarrier(cm, normOrigin);
                }
                sp.edit().putString(activeOriginAcctKey(normOrigin), targetAcctKey).commit();
            } catch (Exception ignored) {}
        }
    }

    private void switchOriginCookieSnapshot(String origin, String targetAcctKey) {
        if (origin == null || origin.length() == 0
                || targetAcctKey == null || targetAcctKey.length() == 0) return;
        String normOrigin = MirrorNativeKit.originOfUrl(origin);
        if (normOrigin.length() == 0) return;
        invalidateWebFetchOrigin(normOrigin, true);
        ensureOriginAcctActive(this, normOrigin, targetAcctKey);
    }

    private void prepareBlankOriginForAcct(String origin, String targetAcctKey) {
        if (origin == null || origin.length() == 0
                || targetAcctKey == null || targetAcctKey.length() == 0) return;
        String normOrigin = MirrorNativeKit.originOfUrl(origin);
        if (normOrigin.length() == 0) return;
        synchronized (MirrorNativeKit.COOKIE_VAULT_LOCK) {
            try {
                SharedPreferences sp = getSharedPreferences(ACCT_COOKIE_PREFS, MODE_PRIVATE);
                String curActive = sp.getString(activeOriginAcctKey(normOrigin), null);
                if (curActive != null && curActive.length() > 0 && !curActive.equals(targetAcctKey)) {
                    saveOriginCookieSnapshot(this, normOrigin, curActive);
                }
                clearWebViewCookiesForOrigin(normOrigin);
                sp.edit()
                        .remove(acctCookieKey(normOrigin, targetAcctKey))
                        .putString(activeOriginAcctKey(normOrigin), targetAcctKey)
                        .commit();
                invalidateWebFetchOrigin(normOrigin, true);
            } catch (Exception ignored) {}
        }
    }

    private void clearAcctCookieSnapshot(String origin, String acctKey) {
        if (origin == null || origin.length() == 0
                || acctKey == null || acctKey.length() == 0) return;
        String normOrigin = MirrorNativeKit.originOfUrl(origin);
        if (normOrigin.length() == 0) return;
        synchronized (MirrorNativeKit.COOKIE_VAULT_LOCK) {
            try {
                SharedPreferences sp = getSharedPreferences(ACCT_COOKIE_PREFS, MODE_PRIVATE);
                String curActive = sp.getString(activeOriginAcctKey(normOrigin), null);
                SharedPreferences.Editor ed = sp.edit().remove(acctCookieKey(normOrigin, acctKey));
                if (acctKey.equals(curActive)) {
                    ed.remove(activeOriginAcctKey(normOrigin));
                    clearWebViewCookiesForOrigin(normOrigin);
                    invalidateWebFetchOrigin(normOrigin, true);
                }
                ed.commit();
            } catch (Exception ignored) {}
        }
    }

    private String getAcctCookieHeader(String url, String acctKey) {
        String origin = originOfUrl(url);
        if (origin == null || origin.length() == 0) return null;
        synchronized (MirrorNativeKit.COOKIE_VAULT_LOCK) {
            try {
                SharedPreferences sp = getSharedPreferences(ACCT_COOKIE_PREFS, MODE_PRIVATE);
                String encRaw = sp.getString(acctCookieKey(origin, acctKey), null);
                String raw = MirrorNativeKit.decryptPrefValue(this, encRaw);
                String curActive = sp.getString(activeOriginAcctKey(origin), null);
                boolean anySiblingSaved = false;
                try {
                    String pfx = "ck|" + origin + "|";
                    Map<String, ?> allEntries = sp.getAll();
                    if (allEntries != null) {
                        for (Map.Entry<String, ?> ent : allEntries.entrySet()) {
                            String ek = ent.getKey();
                            if (ek != null && ek.startsWith(pfx) && !ek.equals(acctCookieKey(origin, acctKey))) {
                                Object ev = ent.getValue();
                                if (ev instanceof String && ((String) ev).length() > 2) {
                                    anySiblingSaved = true;
                                    break;
                                }
                            }
                        }
                    }
                } catch (Exception ignored) {}
                boolean isPrimaryAcct = acctKey != null && (acctKey.endsWith(":default") || acctKey.indexOf(':') < 0);
                if ((raw == null || raw.length() <= 2)
                        && ((curActive != null && acctKey.equals(curActive)) || (curActive == null && !anySiblingSaved && isPrimaryAcct))) {
                    String cmCookie = CookieManager.getInstance().getCookie(url);
                    if (cmCookie != null && cmCookie.length() > 0) {
                        saveOriginCookieSnapshot(this, origin, acctKey);
                        return cmCookie;
                    }
                    return null;
                }
                if (raw == null || raw.length() <= 2) return null;
                JSONObject obj = new JSONObject(raw);
                StringBuilder sb = new StringBuilder();
                Iterator<String> it = obj.keys();
                while (it.hasNext()) {
                    String k = it.next();
                    String v = obj.optString(k, "");
                    if (k != null && k.length() > 0) {
                        if (sb.length() > 0) sb.append("; ");
                        sb.append(k).append("=").append(v);
                    }
                }
                return sb.length() > 0 ? sb.toString() : null;
            } catch (Exception ignored) {
                return null;
            }
        }
    }

    private static boolean isSetCookieExpired(String sc, String val) {
        if (val == null || val.length() == 0) return true;
        String[] attrs = sc.split(";");
        for (int i = 1; i < attrs.length; i++) {
            String attr = attrs[i].trim();
            int eq = attr.indexOf('=');
            if (eq <= 0) continue;
            String ak = attr.substring(0, eq).trim().toLowerCase(Locale.US);
            String av = attr.substring(eq + 1).trim();
            if ("max-age".equals(ak)) {
                try {
                    if (Long.parseLong(av) <= 0L) return true;
                } catch (Exception ignored) {}
            } else if ("expires".equals(ak)) {
                String[] fmts = new String[]{
                        "EEE, dd MMM yyyy HH:mm:ss zzz",
                        "EEE, dd-MMM-yyyy HH:mm:ss zzz",
                        "EEE, dd MMM yy HH:mm:ss zzz"
                };
                for (String fmt : fmts) {
                    try {
                        SimpleDateFormat sdf = new SimpleDateFormat(fmt, Locale.US);
                        sdf.setTimeZone(TimeZone.getTimeZone("GMT"));
                        Date d = sdf.parse(av);
                        if (d != null) {
                            if (d.getTime() <= System.currentTimeMillis()) return true;
                            break;
                        }
                    } catch (Exception ignored) {}
                }
            }
        }
        return false;
    }

    private void mergeAcctSetCookies(String url, String acctKey, List<String> setCookies) {
        if (setCookies == null || setCookies.isEmpty()) return;
        String origin = originOfUrl(url);
        if (origin == null || origin.length() == 0) return;
        synchronized (MirrorNativeKit.COOKIE_VAULT_LOCK) {
            try {
                SharedPreferences sp = getSharedPreferences(ACCT_COOKIE_PREFS, MODE_PRIVATE);
                String encRaw = sp.getString(acctCookieKey(origin, acctKey), null);
                String raw = MirrorNativeKit.decryptPrefValue(this, encRaw);
                JSONObject obj = (raw != null && raw.length() > 2) ? new JSONObject(raw) : new JSONObject();
                String curActive = sp.getString(activeOriginAcctKey(origin), null);
                boolean mirrorToCm = acctKey.equals(curActive);
                CookieManager cm = mirrorToCm ? CookieManager.getInstance() : null;
                boolean changed = false;
                for (String sc : setCookies) {
                    if (sc == null || sc.length() == 0) continue;
                    if (cm != null) cm.setCookie(url, sc);
                    String firstSeg = sc.split(";", 2)[0];
                    int eq = firstSeg.indexOf('=');
                    if (eq <= 0) continue;
                    String name = firstSeg.substring(0, eq).trim();
                    String val = firstSeg.substring(eq + 1).trim();
                    if (isSetCookieExpired(sc, val)) {
                        obj.remove(name);
                    } else {
                        obj.put(name, val);
                    }
                    changed = true;
                }
                if (changed) {
                    sp.edit().putString(acctCookieKey(origin, acctKey), MirrorNativeKit.encryptPrefValue(this, obj.toString())).commit();
                    if (cm != null) cm.flush();
                }
            } catch (Exception ignored) {}
        }
    }

    private void cancelAllWebFetchInternal() {
        while (!webFetchQueue.isEmpty()) {
            String[] qItem = webFetchQueue.poll();
            if (qItem != null && qItem.length > 4 && qItem[4] != null) {
                deliverHttpResult(qItem[4], "{\"status\":0,\"error\":\"cancelled\"}");
            }
        }
        for (int i = 0; i < WEB_FETCH_POOL_SIZE; i++) {
            String cb = webFetchCurrents[i];
            String[] pend = webFetchPendingReq[i];
            webFetchCurrents[i] = null;
            webFetchCurrentUrls[i] = null;
            webFetchNonces[i] = null;
            webFetchLoading[i] = false;
            webFetchPendingReq[i] = null;
            if (webFetchViews[i] != null) {
                try { webFetchViews[i].stopLoading(); } catch (Exception ignored) {}
            }
            if (cb != null) {
                deliverHttpResult(cb, "{\"status\":0,\"error\":\"cancelled\"}");
            }
            if (pend != null && pend.length > 4 && pend[4] != null && !pend[4].equals(cb)) {
                deliverHttpResult(pend[4], "{\"status\":0,\"error\":\"cancelled\"}");
            }
        }
    }

    private void cancelAllHttpInternal() {
        final HttpURLConnection[] snap;
        synchronized (activeHttpConns) {
            snap = activeHttpConns.toArray(new HttpURLConnection[0]);
            activeHttpConns.clear();
        }
        if (snap.length > 0) {
            new Thread(new Runnable() {
                @Override public void run() {
                    for (HttpURLConnection c : snap) {
                        if (c != null) {
                            try { c.disconnect(); } catch (Exception ignored) {}
                        }
                    }
                }
            }).start();
        }
        runOnUiThread(new Runnable() {
            @Override public void run() {
                cancelAllWebFetchInternal();
            }
        });
    }

    /* v3.9.33 webFetch 3-slot parallel pool: strict origin verification,
     * about:blank filtering, and cache invalidation on session clear. */
    private static final int WEB_FETCH_POOL_SIZE = 3;
    private final WebView[] webFetchViews = new WebView[WEB_FETCH_POOL_SIZE];
    private final String[] webFetchOrigins = new String[WEB_FETCH_POOL_SIZE];
    private final boolean[] webFetchLoading = new boolean[WEB_FETCH_POOL_SIZE];
    private final String[] webFetchCurrents = new String[WEB_FETCH_POOL_SIZE];
    private final String[] webFetchCurrentUrls = new String[WEB_FETCH_POOL_SIZE];
    private final String[] webFetchNonces = new String[WEB_FETCH_POOL_SIZE];
    private final String[][] webFetchPendingReq = new String[WEB_FETCH_POOL_SIZE][];
    private final ArrayDeque<String[]> webFetchQueue = new ArrayDeque<String[]>();
    private final Handler uiHandler = new Handler(Looper.getMainLooper());

    public class WebFetchSink {
        @JavascriptInterface
        public void report(final String nonce, final String callbackId, final String payload) {
            runOnUiThread(new Runnable() {
                @Override public void run() {
                    if (callbackId == null || nonce == null) return;
                    int matchedSlot = -1;
                    String reqUrl = "";
                    for (int i = 0; i < WEB_FETCH_POOL_SIZE; i++) {
                        if (callbackId.equals(webFetchCurrents[i]) && nonce.equals(webFetchNonces[i])) {
                            matchedSlot = i;
                            reqUrl = webFetchCurrentUrls[i] != null ? webFetchCurrentUrls[i] : "";
                            webFetchCurrents[i] = null;
                            webFetchCurrentUrls[i] = null;
                            webFetchNonces[i] = null;
                            break;
                        }
                    }
                    if (matchedSlot < 0) return;
                    final String fReqUrl = reqUrl;
                    final String fPayload = payload;
                    if (museBridge != null) {
                        museBridge.pool.execute(new Runnable() {
                            @Override public void run() {
                                try {
                                    JSONObject j = new JSONObject(fPayload);
                                    int st = j.optInt("status", 0);
                                    if (st == 0) {
                                        String err = j.optString("error", "webfetch failed");
                                        if (!"cancelled".equals(err)) {
                                            MirrorNativeKit.appendDiagLogEx(MainActivity.this, "ERR", "webfetch", fReqUrl, 0, err, false);
                                        }
                                    } else if (st == 400 || st == 401 || st == 403 || st == 408 || st == 429 || st >= 500) {
                                        MirrorNativeKit.appendDiagLogEx(MainActivity.this, st >= 500 ? "ERR" : "WARN", "webfetch", fReqUrl, st, j.optString("body", ""), false);
                                    }
                                } catch (Exception ignored) {}
                            }
                        });
                    }
                    deliverHttpResult(callbackId, payload);
                    pumpWebFetch();
                }
            });
        }
    }

    private void invalidateWebFetchOrigin(final String origin) {
        invalidateWebFetchOrigin(origin, false);
    }

    private void invalidateWebFetchOrigin(final String origin, final boolean forceReset) {
        final String norm = MirrorNativeKit.originOfUrl(origin);
        if (norm.length() == 0) return;
        runOnUiThread(new Runnable() {
            @Override public void run() {
                for (int i = 0; i < WEB_FETCH_POOL_SIZE; i++) {
                    if (norm.equals(webFetchOrigins[i])) {
                        if (forceReset) {
                            String cb = webFetchCurrents[i];
                            String[] pend = webFetchPendingReq[i];
                            webFetchCurrents[i] = null;
                            webFetchCurrentUrls[i] = null;
                            webFetchNonces[i] = null;
                            webFetchLoading[i] = false;
                            webFetchPendingReq[i] = null;
                            webFetchOrigins[i] = null;
                            if (webFetchViews[i] != null) {
                                try { webFetchViews[i].stopLoading(); webFetchViews[i].loadUrl("about:blank"); } catch (Exception ignored) {}
                            }
                            if (cb != null) deliverHttpResult(cb, "{\"status\":0,\"error\":\"session switched\"}");
                            if (pend != null && pend.length > 4 && pend[4] != null && !pend[4].equals(cb)) {
                                deliverHttpResult(pend[4], "{\"status\":0,\"error\":\"session switched\"}");
                            }
                        } else if (webFetchCurrents[i] == null && !webFetchLoading[i]) {
                            webFetchOrigins[i] = null;
                        }
                    }
                }
            }
        });
    }

    private boolean isWebFetchOriginBusy(String origin) {
        if (origin == null || origin.length() == 0) return false;
        for (int i = 0; i < WEB_FETCH_POOL_SIZE; i++) {
            if ((webFetchCurrents[i] != null || webFetchLoading[i]) && origin.equals(webFetchOrigins[i])) {
                return true;
            }
        }
        return false;
    }

    private static String safeJsonObjectPayload(String payload) {
        return MirrorNativeKit.safeJsonObjectPayload(payload);
    }

    private void deliverHttpResult(final String callbackId, final String payload) {
        final String safePayload = safeJsonObjectPayload(payload);
        runOnUiThread(new Runnable() {
            @Override public void run() {
                if (webView != null) {
                    webView.evaluateJavascript(
                            "window.__museHttpResult && window.__museHttpResult("
                                    + JSONObject.quote(callbackId) + ", " + safePayload + ")",
                            null);
                }
            }
        });
    }

    @SuppressWarnings("deprecation")
    private static void hardenRemoteWebSettings(WebSettings s) {
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setDatabaseEnabled(true);
        s.setAllowFileAccess(false);
        s.setAllowContentAccess(false);
        s.setGeolocationEnabled(false);
        s.setAllowFileAccessFromFileURLs(false);
        s.setAllowUniversalAccessFromFileURLs(false);
    }

    private static final Pattern OFFSCREEN_BLOCK_EXT_RE = Pattern.compile(
            "\\.(png|jpe?g|gif|webp|avif|ico|bmp|mp4|webm|ogg|mp3|wav|m4a)(?:[?#]|$)",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern OFFSCREEN_BLOCK_MEDIA_RE = Pattern.compile(
            "\\.(mp4|webm|ogg|mp3|wav|m4a)(?:[?#]|$)",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern OFFSCREEN_BLOCK_HOST_RE = Pattern.compile(
            "(?:^|\\.)(google-analytics\\.com|googletagmanager\\.com|doubleclick\\.net|clarity\\.ms|hm\\.baidu\\.com|sentry\\.io|hotjar\\.com|mixpanel\\.com|segment\\.io|umami\\.is)$",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern OFFSCREEN_ALLOW_CHALLENGE_RE = Pattern.compile(
            "(cloudflare|turnstile|hcaptcha|recaptcha|captcha|arkoselabs|geetest|github\\.com|linux\\.do)",
            Pattern.CASE_INSENSITIVE);

    private static WebResourceResponse maybeBlockOffscreenResource(WebResourceRequest req) {
        return maybeBlockOffscreenResource(req, false);
    }

    private static WebResourceResponse maybeBlockOffscreenResource(WebResourceRequest req, boolean allowImages) {
        if (req == null || req.isForMainFrame()) return null;
        Uri u = req.getUrl();
        if (u == null) return null;
        String urlStr = u.toString();
        if (OFFSCREEN_ALLOW_CHALLENGE_RE.matcher(urlStr).find()) return null;
        String host = u.getHost();
        if (host != null && OFFSCREEN_BLOCK_HOST_RE.matcher(host).find()) {
            return new WebResourceResponse("text/plain", "UTF-8", 404, "Blocked", null, new ByteArrayInputStream(new byte[0]));
        }
        String path = u.getPath();
        Pattern extRe = allowImages ? OFFSCREEN_BLOCK_MEDIA_RE : OFFSCREEN_BLOCK_EXT_RE;
        if (path != null && extRe.matcher(path).find()) {
            return new WebResourceResponse("text/plain", "UTF-8", 404, "Blocked", null, new ByteArrayInputStream(new byte[0]));
        }
        return null;
    }

    private void ensureWebFetchSlot(final int slot) {
        if (webFetchViews[slot] != null) return;
        WebView wv = new WebView(this);
        WebSettings s = wv.getSettings();
        hardenRemoteWebSettings(s);
        s.setBlockNetworkImage(true);
        CookieManager cm = CookieManager.getInstance();
        cm.setAcceptCookie(true);
        cm.setAcceptThirdPartyCookies(wv, true);
        wv.addJavascriptInterface(new WebFetchSink(), "MuseWebFetchSink");
        wv.setWebViewClient(new WebViewClient() {
            @Override
            public WebResourceResponse shouldInterceptRequest(WebView v, WebResourceRequest req) {
                WebResourceResponse blocked = maybeBlockOffscreenResource(req);
                return blocked != null ? blocked : super.shouldInterceptRequest(v, req);
            }
            @Override
            public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest req) {
                Uri u = req != null ? req.getUrl() : null;
                return u == null || !MirrorNativeKit.isHttpOrHttpsUrl(u.toString());
            }
            @Override
            public boolean onRenderProcessGone(WebView v, RenderProcessGoneDetail detail) {
                boolean crashed = Build.VERSION.SDK_INT >= 26 && detail != null && detail.didCrash();
                MirrorNativeKit.appendDiagLogEx(MainActivity.this, "CRASH", "webview-crash", "webfetch:" + slot, 0,
                        "离屏拉取 WebView 渲染进程退出 didCrash=" + crashed, true);
                WebView dead = webFetchViews[slot];
                webFetchViews[slot] = null;
                if (dead != null) {
                    try {
                        if (dead.getParent() instanceof ViewGroup) ((ViewGroup) dead.getParent()).removeView(dead);
                        dead.destroy();
                    } catch (Exception ignored) {}
                }
                String cb = webFetchCurrents[slot];
                String[] pend = webFetchPendingReq[slot];
                webFetchCurrents[slot] = null;
                webFetchCurrentUrls[slot] = null;
                webFetchNonces[slot] = null;
                webFetchOrigins[slot] = null;
                webFetchLoading[slot] = false;
                webFetchPendingReq[slot] = null;
                if (cb != null) deliverHttpResult(cb, "{\"status\":0,\"error\":\"render process gone\"}");
                if (pend != null && pend.length > 4 && pend[4] != null && !pend[4].equals(cb)) {
                    deliverHttpResult(pend[4], "{\"status\":0,\"error\":\"render process gone\"}");
                }
                pumpWebFetch();
                return true;
            }
            @Override
            public void onPageFinished(WebView v, String u) {
                if (!webFetchLoading[slot]) return;
                if (u == null || u.startsWith("about:")) return;
                String expectedOrigin = webFetchOrigins[slot];
                if (expectedOrigin != null && expectedOrigin.length() > 0 && !expectedOrigin.equals(originOfUrl(u))) {
                    return;
                }
                webFetchLoading[slot] = false;
                String[] req = webFetchPendingReq[slot];
                webFetchPendingReq[slot] = null;
                if (req != null) {
                    execWebFetchOnSlot(slot, req);
                } else {
                    pumpWebFetch();
                }
            }
            private void handleFetchMainError() {
                if (webFetchLoading[slot]) {
                    webFetchLoading[slot] = false;
                    webFetchOrigins[slot] = null;
                    String[] failed = webFetchPendingReq[slot];
                    webFetchPendingReq[slot] = null;
                    if (failed != null) {
                        MirrorNativeKit.appendDiagLogEx(MainActivity.this, "ERR", "webfetch", failed[0], 0, "离屏页加载失败 (webfetch page error)", false);
                        deliverHttpResult(failed[4], "{\"status\":0,\"error\":\"webfetch page error\"}");
                    }
                    pumpWebFetch();
                }
            }
            @Override
            public void onReceivedError(WebView v, WebResourceRequest req, WebResourceError err) {
                if (req != null && !req.isForMainFrame()) return;
                handleFetchMainError();
            }
            @Override
            public void onReceivedError(WebView v, int code, String desc, String failUrl) {
                if (Build.VERSION.SDK_INT >= 23) return;
                handleFetchMainError();
            }
        });
        webFetchViews[slot] = wv;
    }

    private static String originOfUrl(String url) {
        return MirrorNativeKit.originOfUrl(url);
    }

    private static final String WEBFETCH_SCAN_USER_JS =
            "function scanUser(){try{var keys=['auth_user','user'];try{for(var i=0;i<"
            + "localStorage.length;i++){var k=localStorage.key(i);if(k&&keys.indexOf(k)<0)keys.push(k);}}catch(e){}"
            + "for(var j=0;j<keys.length;j++){var v='';try{v=localStorage.getItem(keys[j])||'';}catch(e){}if(!v)continue;"
            + "var o=null;try{o=JSON.parse(v);}catch(e){}if(o&&typeof o==='object'&&o.id!==undefined&&o.id!==null&&"
            + "o.id!==''&&String(o.id)!=='-1'&&(keys[j]==='auth_user'||keys[j]==='user'||o.username!==undefined||o.email!==undefined||o.quota!==undefined||o.balance!==undefined))return v;}"
            + "return localStorage.getItem('auth_user')||localStorage.getItem('user')||'';}catch(e){return '';}}";

    private void execWebFetchOnSlot(final int slot, final String[] req) {
        final String cbId = req[4];
        final String nonce = genNonce();
        webFetchCurrents[slot] = cbId;
        webFetchCurrentUrls[slot] = req[0];
        webFetchNonces[slot] = nonce;
        String js = "(function(__NONCE__,__CB__,__URL__,__METHOD__,__HDRS__,__BODY__){"
                + "function send(o){try{MuseWebFetchSink.report(__NONCE__,__CB__,JSON.stringify(o));}catch(e){}}"
                + WEBFETCH_SCAN_USER_JS
                + "var h={};try{h=JSON.parse(__HDRS__);}catch(e){}"
                + "var init={method:__METHOD__,headers:h,credentials:'include'};"
                + "if(__BODY__)init.body=__BODY__;"
                + "fetch(__URL__,init)"
                + ".then(function(r){return r.text().then(function(t){"
                + "var trunc=false;if(t&&t.length>2097152){t=t.slice(0,2097152);trunc=true;}"
                + "var dh='';try{dh=r.headers.get('date')||'';}catch(e){}"
                + "send({status:r.status,body:t,truncated:trunc,userRaw:scanUser(),date:dh});});})"
                + ".catch(function(e){send({status:0,error:String(e),userRaw:scanUser()});});"
                + "})("
                + JSONObject.quote(nonce) + ","
                + JSONObject.quote(cbId) + ","
                + JSONObject.quote(req[0]) + ","
                + JSONObject.quote(req[1]) + ","
                + JSONObject.quote(req[2]) + ","
                + JSONObject.quote(req[3]) + ")";
        try {
            webFetchViews[slot].evaluateJavascript(js, null);
        } catch (Exception e) {
            webFetchCurrents[slot] = null;
            webFetchCurrentUrls[slot] = null;
            webFetchNonces[slot] = null;
            JSONObject r = new JSONObject();
            try {
                r.put("status", 0);
                r.put("error", String.valueOf(e));
            } catch (Exception ignored) {}
            deliverHttpResult(cbId, r.toString());
            pumpWebFetch();
            return;
        }
        uiHandler.postDelayed(new Runnable() {
            @Override public void run() {
                if (cbId.equals(webFetchCurrents[slot])) {
                    webFetchCurrents[slot] = null;
                    webFetchCurrentUrls[slot] = null;
                    webFetchNonces[slot] = null;
                    if (webFetchViews[slot] != null) {
                        try { webFetchViews[slot].stopLoading(); } catch (Exception ignored) {}
                    }
                    JSONObject r = new JSONObject();
                    try {
                        r.put("status", 0);
                        r.put("error", "webfetch timeout");
                    } catch (Exception ignored) {}
                    deliverHttpResult(cbId, r.toString());
                    pumpWebFetch();
                }
            }
        }, 20000);
    }

    private void pumpWebFetch() {
        for (int slot = 0; slot < WEB_FETCH_POOL_SIZE; slot++) {
            if (webFetchCurrents[slot] != null || webFetchLoading[slot]) continue;
            if (webFetchQueue.isEmpty()) break;
            String parkedOrigin = webFetchOrigins[slot];
            String[] picked = null;
            int qSize = webFetchQueue.size();
            if (parkedOrigin != null && parkedOrigin.length() > 0 && !isWebFetchOriginBusy(parkedOrigin)) {
                for (int k = 0; k < qSize; k++) {
                    String[] cand = webFetchQueue.poll();
                    if (cand == null) break;
                    if (picked == null && parkedOrigin.equals(originOfUrl(cand[0]))) {
                        picked = cand;
                    } else {
                        webFetchQueue.add(cand);
                    }
                }
            }
            if (picked == null) {
                qSize = webFetchQueue.size();
                for (int k = 0; k < qSize; k++) {
                    String[] cand = webFetchQueue.poll();
                    if (cand == null) break;
                    String orig = originOfUrl(cand[0]);
                    if (picked == null && !isWebFetchOriginBusy(orig)) {
                        picked = cand;
                    } else {
                        webFetchQueue.add(cand);
                    }
                }
            }
            if (picked == null) break;
            ensureWebFetchSlot(slot);
            final int sIdx = slot;
            if (webFetchViews[sIdx] != null) {
                try { webFetchViews[sIdx].onResume(); } catch (Exception ignored) {}
            }
            final String origin = originOfUrl(picked[0]);
            final String[] reqItem = picked;
            if (origin.equals(webFetchOrigins[sIdx])) {
                execWebFetchOnSlot(sIdx, reqItem);
            } else {
                webFetchOrigins[sIdx] = origin;
                webFetchLoading[sIdx] = true;
                webFetchPendingReq[sIdx] = reqItem;
                try {
                    webFetchViews[sIdx].loadUrl(origin + "/");
                } catch (Exception e) {
                    webFetchLoading[sIdx] = false;
                    webFetchOrigins[sIdx] = null;
                    webFetchPendingReq[sIdx] = null;
                    deliverHttpResult(reqItem[4], "{\"status\":0,\"error\":\"webfetch load error\"}");
                    continue;
                }
                uiHandler.postDelayed(new Runnable() {
                    @Override public void run() {
                        if (webFetchLoading[sIdx] && webFetchPendingReq[sIdx] == reqItem) {
                            webFetchLoading[sIdx] = false;
                            webFetchOrigins[sIdx] = null;
                            webFetchPendingReq[sIdx] = null;
                            if (webFetchViews[sIdx] != null) {
                                try { webFetchViews[sIdx].stopLoading(); } catch (Exception ignored) {}
                            }
                            MirrorNativeKit.appendDiagLogEx(MainActivity.this, "WARN", "webfetch", reqItem[0], 0, "离屏源页面加载超时 (15s)", false);
                            deliverHttpResult(reqItem[4], "{\"status\":0,\"error\":\"webfetch origin timeout\"}");
                            pumpWebFetch();
                        }
                    }
                }, 15000);
            }
        }
    }

    /* v3.9.29 webAct parallel pool: up to 3 off-screen WebViews running
     * check-in pages for DISTINCT station origins simultaneously, while
     * strictly serializing requests to the same origin to prevent Cookie /
     * DOM races. Idle slots reset to about:blank to save battery/RAM. */
    private static final int WEB_ACT_POOL_SIZE = 3;
    private final WebView[] webActViews = new WebView[WEB_ACT_POOL_SIZE];
    private final String[] webActCurrents = new String[WEB_ACT_POOL_SIZE];
    private final String[] webActNonces = new String[WEB_ACT_POOL_SIZE];
    private final String[] webActOrigins = new String[WEB_ACT_POOL_SIZE];
    private final String[] webActHints = new String[WEB_ACT_POOL_SIZE];
    private final Runnable[] webActEvalTasks = new Runnable[WEB_ACT_POOL_SIZE];
    private final ArrayDeque<String[]> webActQueue = new ArrayDeque<String[]>();

    /** Receives results from any slot in the off-screen webAct pool. */
    public class WebActSink {
        @JavascriptInterface
        public void report(final String nonce, final String callbackId, final String payload) {
            runOnUiThread(new Runnable() {
                @Override public void run() {
                    if (callbackId == null || nonce == null) return;
                    int slot = findWebActSlot(callbackId);
                    if (slot < 0 || !nonce.equals(webActNonces[slot])) return;
                    finishWebActSlot(slot, callbackId, payload);
                }
            });
        }
    }

    private int findWebActSlot(String cbId) {
        for (int i = 0; i < WEB_ACT_POOL_SIZE; i++) {
            if (cbId.equals(webActCurrents[i])) return i;
        }
        return -1;
    }

    private boolean isWebActOriginBusy(String origin) {
        if (origin == null || origin.length() == 0) return false;
        for (int i = 0; i < WEB_ACT_POOL_SIZE; i++) {
            if (webActCurrents[i] != null && origin.equals(webActOrigins[i])) return true;
        }
        return false;
    }

    private void finishWebActSlot(int slot, String cbId, String payload) {
        if (webActEvalTasks[slot] != null) {
            uiHandler.removeCallbacks(webActEvalTasks[slot]);
            webActEvalTasks[slot] = null;
        }
        webActCurrents[slot] = null;
        webActNonces[slot] = null;
        webActOrigins[slot] = null;
        webActHints[slot] = null;
        deliverWebActResult(cbId, payload);
        pumpWebAct();
        if (webActCurrents[slot] == null && webActViews[slot] != null) {
            detachWebActSlot(slot);
        }
    }

    private void attachWebActSlot(int slot) {
        WebView wv = webActViews[slot];
        if (wv == null || offscreenHost == null) return;
        try {
            if (wv.getParent() != offscreenHost) {
                if (wv.getParent() instanceof ViewGroup) {
                    ((ViewGroup) wv.getParent()).removeView(wv);
                }
                offscreenHost.addView(wv, new FrameLayout.LayoutParams(
                        FrameLayout.LayoutParams.MATCH_PARENT,
                        FrameLayout.LayoutParams.MATCH_PARENT));
            }
            wv.setVisibility(View.VISIBLE);
            wv.onResume();
        } catch (Exception ignored) {}
    }

    private void detachWebActSlot(int slot) {
        WebView wv = webActViews[slot];
        if (wv == null) return;
        try { wv.stopLoading(); } catch (Exception ignored) {}
        try { wv.loadUrl("about:blank"); } catch (Exception ignored) {}
        try { wv.onPause(); } catch (Exception ignored) {}
        try {
            if (wv.getParent() instanceof ViewGroup) {
                ((ViewGroup) wv.getParent()).removeView(wv);
            }
        } catch (Exception ignored) {}
    }

    private void cancelAllWebActInternal() {
        while (!webActQueue.isEmpty()) {
            String[] qItem = webActQueue.poll();
            if (qItem != null && qItem.length > 1 && qItem[1] != null) {
                deliverWebActResult(qItem[1], "{\"cancelled\":true}");
            }
        }
        for (int i = 0; i < WEB_ACT_POOL_SIZE; i++) {
            if (webActEvalTasks[i] != null) {
                uiHandler.removeCallbacks(webActEvalTasks[i]);
                webActEvalTasks[i] = null;
            }
            String cb = webActCurrents[i];
            webActCurrents[i] = null;
            webActNonces[i] = null;
            webActOrigins[i] = null;
            webActHints[i] = null;
            detachWebActSlot(i);
            if (cb != null) {
                deliverWebActResult(cb, "{\"cancelled\":true}");
            }
        }
    }

    private void deliverWebActResult(final String callbackId, final String payload) {
        runOnUiThread(new Runnable() {
            @Override public void run() {
                if (webView != null) {
                    webView.evaluateJavascript(
                            "window.__museWebActResult && window.__museWebActResult("
                                    + JSONObject.quote(callbackId) + ", " + safeJsonObjectPayload(payload) + ")",
                            null);
                }
            }
        });
    }

    private void ensureWebActSlot(final int slot) {
        if (webActViews[slot] != null) return;
        WebView wv = new WebView(this);
        WebSettings s = wv.getSettings();
        hardenRemoteWebSettings(s);
        s.setUseWideViewPort(true);
        s.setLoadWithOverviewMode(true);
        s.setJavaScriptCanOpenWindowsAutomatically(false);
        if (Build.VERSION.SDK_INT >= 21) {
            s.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        }
        if (webUa != null && webUa.length() > 0) {
            s.setUserAgentString(webUa);
        }
        CookieManager cm = CookieManager.getInstance();
        cm.setAcceptCookie(true);
        cm.setAcceptThirdPartyCookies(wv, true);
        wv.addJavascriptInterface(new WebActSink(), "MuseWebActSink");
        wv.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onJsAlert(WebView view, String url, String message, JsResult result) {
                if (result != null) result.confirm();
                return true;
            }
            @Override
            public boolean onJsConfirm(WebView view, String url, String message, JsResult result) {
                if (result != null) result.confirm();
                return true;
            }
        });
        wv.setWebViewClient(new WebViewClient() {
            @Override
            public WebResourceResponse shouldInterceptRequest(WebView v, WebResourceRequest req) {
                WebResourceResponse blocked = maybeBlockOffscreenResource(req, true);
                return blocked != null ? blocked : super.shouldInterceptRequest(v, req);
            }
            @Override
            public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest req) {
                Uri u = req != null ? req.getUrl() : null;
                return u == null || !MirrorNativeKit.isHttpOrHttpsUrl(u.toString());
            }
            @Override
            public void onPageFinished(WebView v, String u) {
                if (webActCurrents[slot] == null) return;
                if (u == null || u.startsWith("about:")) return;
                if (webActEvalTasks[slot] != null) uiHandler.removeCallbacks(webActEvalTasks[slot]);
                final String cbId = webActCurrents[slot];
                final String nonce = webActNonces[slot];
                webActEvalTasks[slot] = new Runnable() {
                    @Override public void run() {
                        if (!cbId.equals(webActCurrents[slot]) || webActViews[slot] == null) return;
                        try {
                            String h = webActHints[slot];
                            String hintArg = (h != null && h.length() > 0) ? safeJsonObjectPayload(h) : "null";
                            webActViews[slot].evaluateJavascript(
                                    ACT_JS + "(" + JSONObject.quote(nonce) + "," + JSONObject.quote(cbId) + "," + hintArg + ")", null);
                        } catch (Exception e) {
                            finishWebActSlot(slot, cbId, "{\"error\":\"act eval failed\"}");
                        }
                    }
                };
                uiHandler.postDelayed(webActEvalTasks[slot], 550);
            }
            private void handleActMainError() {
                if (webActCurrents[slot] != null) {
                    MirrorNativeKit.appendDiagLogEx(MainActivity.this, "ERR", "webact", webActOrigins[slot], 0, "签到离屏页加载失败", false);
                    finishWebActSlot(slot, webActCurrents[slot], "{\"error\":\"load failed\"}");
                }
            }
            @Override
            public boolean onRenderProcessGone(WebView v, RenderProcessGoneDetail detail) {
                boolean crashed = Build.VERSION.SDK_INT >= 26 && detail != null && detail.didCrash();
                MirrorNativeKit.appendDiagLogEx(MainActivity.this, "CRASH", "webview-crash", "webact:" + slot, 0,
                        "离屏签到 WebView 渲染进程崩溃 didCrash=" + crashed, true);
                WebView dead = webActViews[slot];
                webActViews[slot] = null;
                if (dead != null) {
                    try {
                        if (dead.getParent() instanceof ViewGroup) ((ViewGroup) dead.getParent()).removeView(dead);
                        dead.destroy();
                    } catch (Exception ignored) {}
                }
                if (webActCurrents[slot] != null) {
                    finishWebActSlot(slot, webActCurrents[slot], "{\"error\":\"render process gone\"}");
                }
                return true;
            }
            @Override
            public void onReceivedError(WebView v, WebResourceRequest req, WebResourceError err) {
                if (req != null && !req.isForMainFrame()) return;
                handleActMainError();
            }
            @Override
            public void onReceivedError(WebView v, int code, String desc, String failUrl) {
                if (Build.VERSION.SDK_INT >= 23) return;
                handleActMainError();
            }
        });
        webActViews[slot] = wv;
    }

    private void pumpWebAct() {
        for (int slot = 0; slot < WEB_ACT_POOL_SIZE; slot++) {
            if (webActCurrents[slot] != null) continue;
            if (webActQueue.isEmpty()) break;
            String[] picked = null;
            int qSize = webActQueue.size();
            for (int k = 0; k < qSize; k++) {
                String[] cand = webActQueue.poll();
                if (cand == null) break;
                String orig = originOfUrl(cand[0]);
                if (picked == null && !isWebActOriginBusy(orig)) {
                    picked = cand;
                } else {
                    webActQueue.add(cand);
                }
            }
            if (picked == null) break;
            ensureWebActSlot(slot);
            final int sIdx = slot;
            final String cbId = picked[1];
            webActCurrents[sIdx] = cbId;
            webActNonces[sIdx] = genNonce();
            webActOrigins[sIdx] = originOfUrl(picked[0]);
            webActHints[sIdx] = picked.length > 2 ? picked[2] : null;
            attachWebActSlot(sIdx);
            try {
                webActViews[sIdx].loadUrl(picked[0]);
            } catch (Exception e) {
                finishWebActSlot(sIdx, cbId, "{\"error\":\"act load failed\"}");
                continue;
            }
            uiHandler.postDelayed(new Runnable() {
                @Override public void run() {
                    if (cbId.equals(webActCurrents[sIdx])) {
                        MirrorNativeKit.appendDiagLogEx(MainActivity.this, "WARN", "webact", webActOrigins[sIdx], 0, "离屏签到页执行超时 (65s)", false);
                        finishWebActSlot(sIdx, cbId, "{\"timeout\":true}");
                    }
                }
            }, 65000);
        }
    }

    // ==ACT-JS-BEGIN==
    private static final String ACT_JS =
            "(function(__NONCE__,CB,H){if(window.__JZ_ACT_CB__===CB)return;window.__JZ_ACT_CB__=CB;var dn=0,D=document;"
            + "function rp(o){if(dn)return;dn=1;try{MuseWebActSink.report(__NONCE__,CB,JSON.stringify(o||{}));}catch(e){}}"
            + "if(!H&&CB.indexOf('__H__')>0){try{var x=CB.split('__H__')[1],u='';for(var i=0;i<x.length;i+=2)u+='%'+x.substr(i,2);H=JSON.parse(decodeURIComponent(u));}catch(e){}}"
            + "var DRY=!!(H&&H.dry);"
            + "function vs(e){if(!e||e.nodeType!==1)return 0;var p=e,w=(e.ownerDocument&&e.ownerDocument.defaultView)||window;var isFix=0;while(p&&p.nodeType===1){if(p.hidden||p.getAttribute('aria-hidden')==='true')return 0;try{var s=w.getComputedStyle(p);if(s.display==='none'||s.visibility==='hidden'||s.opacity==='0')return 0;if(s.position==='fixed')isFix=1;if(p===e&&s.pointerEvents==='none')return 0;}catch(ex){}if(p.tagName==='BODY')break;p=p.parentElement;}if(w.innerWidth>40){var r=e.getClientRects();if(!r||!r.length)return 0;var b=e.getBoundingClientRect();if(b.width<1||b.height<1)return 0;if(b.right<=0||b.left>=w.innerWidth)return 0;if(isFix&&(b.bottom<=0||b.top>=w.innerHeight))return 0;}return 1;}"
            + "function isDis(e){if(!e)return 0;if(e.disabled||e.getAttribute('aria-disabled')==='true')return 1;var cl=String((typeof e.className==='string'?e.className:(e.getAttribute&&e.getAttribute('class')))||'');if(/(?:^|\\s)(?:is-disabled|disabled|ant-btn-disabled|n-button--disabled|semi-button-disabled|el-button--disabled|btn-disabled)(?:\\s|$)/i.test(cl))return 1;try{var w=(e.ownerDocument&&e.ownerDocument.defaultView)||window;if(w.getComputedStyle(e).pointerEvents==='none')return 1;}catch(ex){}return 0;}"
            + "function safeClick(e){if(!e)return 0;try{e.scrollIntoView({behavior:'instant',block:'center',inline:'center'});}catch(ex1){try{e.scrollIntoView(true);}catch(ex2){}}var vw=(e.ownerDocument&&e.ownerDocument.defaultView)||window;var cx=0,cy=0;try{var b=e.getBoundingClientRect();cx=b.left+b.width/2;cy=b.top+b.height/2;}catch(ex3){}var needPtr=e.hasAttribute&&(e.hasAttribute('data-state')||e.hasAttribute('aria-haspopup')||/radix|headlessui/i.test(String(e.id||'')+' '+String(typeof e.className==='string'?e.className:'')));try{if(needPtr&&typeof vw.PointerEvent==='function'){e.dispatchEvent(new vw.PointerEvent('pointerdown',{bubbles:true,cancelable:true,composed:true,view:vw,clientX:cx,clientY:cy,button:0,buttons:1,isPrimary:true,pointerType:'touch'}));e.dispatchEvent(new vw.PointerEvent('pointerup',{bubbles:true,cancelable:true,composed:true,view:vw,clientX:cx,clientY:cy,button:0,buttons:0,isPrimary:true,pointerType:'touch'}));}if(typeof e.click==='function'){e.click();}else{e.dispatchEvent(new vw.MouseEvent('click',{bubbles:true,cancelable:true,composed:true,view:vw,clientX:cx,clientY:cy,button:0}));}return 1;}catch(ex4){try{e.dispatchEvent(new vw.MouseEvent('click',{bubbles:true,cancelable:true,view:vw}));return 1;}catch(ex5){return 0;}}}"
            + "function tx(e){return String(e&&(e.innerText||e.textContent||e.value||e.getAttribute('aria-label')||e.getAttribute('title'))||'').replace(/\\s+/g,' ').trim();}"
            + "function allDocs(){var out=[D];try{var ifs=D.querySelectorAll('iframe');for(var i=0;i<ifs.length;i++){try{var cd=ifs[i].contentDocument;if(cd&&cd.body&&out.indexOf(cd)<0)out.push(cd);}catch(e){}}}catch(e){}return out;}"
            + "function qaAll(sel){var out=[],ds=allDocs();for(var i=0;i<ds.length;i++){try{var nl=ds[i].querySelectorAll(sel);for(var j=0;j<nl.length;j++)out.push(nl[j]);}catch(e){}}return out;}"
            + "function bodyAll(){var ds=allDocs(),s='';for(var i=0;i<ds.length;i++){try{s+=' '+((ds[i].body&&ds[i].body.innerText)||'');}catch(e){}}return s;}"
            + "var CH_SEL=\"iframe[src*='challenges.cloudflare.com'],iframe[src*='turnstile'],iframe[src*='hcaptcha'],iframe[src*='recaptcha'],.cf-turnstile,[data-sitekey]\";"
            + "var CH_RE=/安全验证|请完成安全验证|安全校验|Turnstile\\s*token|请验证您是真人|请完成验证|人机验证|Verify you are human|Checking your browser/i;"
            + "var CH_ERR=/turnstile|captcha|安全验证|人机验证|请完成验证/i;"
            + "var LOAD_RE=/^(加载中|载入中|loading|正在加载|请稍候)[\\.…]*$/i;"
            + "var chScr=0,chT0=0,chDone=0,chMs=0;"
            + "function cf(){var a=qaAll('input[name*=turnstile],textarea[name*=turnstile],input[name*=captcha-response],textarea[name*=captcha-response]');for(var i=0;i<a.length;i++)if(String(a[i].value||'').trim().length>=10)return 1;return 0;}"
            + "function chDom(){var c=qaAll(CH_SEL);for(var i=0;i<c.length;i++)if(vs(c[i]))return 1;var dls=qaAll('[role=dialog],[class*=modal],[class*=dialog],[role=alert],[class*=toast],[class*=message]');for(var j=0;j<dls.length;j++){if(vs(dls[j])&&CH_RE.test(tx(dls[j])))return 1;}return 0;}"
            + "function scrollCh(){if(chScr)return;var c=qaAll(CH_SEL);for(var i=0;i<c.length;i++){if(vs(c[i])){chScr=1;try{c[i].scrollIntoView({block:'center',inline:'center'});}catch(e){try{c[i].scrollIntoView();}catch(e2){}}return;}}var m=qaAll('[role=dialog],[class*=modal],[class*=dialog]');for(var j=0;j<m.length;j++){if(vs(m[j])&&CH_RE.test(tx(m[j]))){chScr=1;try{m[j].scrollIntoView({block:'center'});}catch(e){}return;}}}"
            + "function ch(){var d=chDom(),tok=cf();if(d&&!chT0)chT0=Date.now();if(tok){if(chT0&&!chDone){chDone=1;chMs=Date.now()-chT0;}return 0;}if(d){scrollCh();return 1;}if(chT0&&!chDone){chDone=1;chMs=Date.now()-chT0;}return 0;}"
            + "function isLg(){if(/\\/(login|sign-?in|auth\\/)/i.test((location.pathname||'')+' '+(location.hash||'')))return 1;var pw=D.querySelector('input[type=password]');return !!(pw&&vs(pw));}"
            + "function hasLoadingBtn(){var bs=qaAll('button,[role=button]');for(var i=0;i<bs.length;i++){if(vs(bs[i])&&LOAD_RE.test(tx(bs[i])))return 1;}return 0;}"
            + "var CL=/签到|领取|打卡|福利|补满|check[\\s-]?in|daily\\s?check|claim/i;"
            + "var EXACT=/^(签到|领取|打卡|立即领取|立即签到|点击签到|每日签到|马上签到|领取额度|领取福利|补满额度|每日打卡|check[\\s-]?in|claim|claim\\s?now)$/i;"
            + "var STRONG=/立即签到|点击签到|每日签到|马上签到|签到领|打卡签到|领取今日|领取奖励|立即领取|领取额度|每日打卡|check[\\s-]?in|claim\\s?now/i;"
            + "var AL=/已签到|已领取|已打卡|签到完成|已连续签到|明日再来|明天再来|今日已签|今日已领|已完成签到|已补满|额度已满|今日已满|无可领|无需领取|暂不可领|已领完|already.*check|claimed/i;"
            + "var OK=/签到成功|领取成功|打卡成功|成功签到|成功领取|已到账|补满成功|已补满|补足成功|额度已发放|奖励已发放|发放成功|恭喜获得|check[\\s-]?in.*success|claimed.*success/i;"
            + "var BD=/退出|注销|删除|重置|logout|delete|说明|规则|记录|历史|日志|排行|新窗口|打开|加入|邀请|教程|文档|保存|修改|更新|编辑|取消|关闭|返回|设置/i;"
            + "var DEL_BD=/退出|注销|删除|logout|delete/i;"
            + "var SUB_P=/福利|活动|奖励|任务|积分|资产|钱包|余额|个人|账户|账号|中心|更多|菜单|功能|签到|其他|welfare|reward|bonus|activity|account|wallet|profile|more|menu/i;"
            + "var INTER_SEL='button,a,[role=button],[role=menuitem],[role=tab],[role=menuitemcheckbox],[role=menuitemradio],input[type=button],input[type=submit],.ant-menu-item,.ant-menu-submenu-title,.el-menu-item,.el-sub-menu__title,.n-menu-item,.n-menu-item-content,.semi-navigation-item,.semi-navigation-sub-title,[class*=menu-item i],[class*=nav-item i],[class*=tab-item i]';"
            + "function inNav(e){if(!e)return 0;var r=String(e.getAttribute&&e.getAttribute('role')||'').toLowerCase();if(r==='menuitem'||r==='tab'||r==='menuitemcheckbox'||r==='menuitemradio')return 1;var cl=String(e.className||'');if(/menu-item|submenu-title|nav-item|navigation-item|navigation-sub-title|tab-item/i.test(cl))return 1;return !!(e.closest&&e.closest('nav,aside,header,[role=menu],[role=menubar],[role=tablist],.ant-menu,.el-menu,.n-menu,.semi-navigation,[class*=sidebar i],[class*=sidenav i],[class*=menu i],[class*=navbar i]'));}"
            + "function elKey(e){if(!e)return '';return (e.tagName||'')+'|'+(e.id||'')+'|'+tx(e).slice(0,24)+'|'+(e.getAttribute&&e.getAttribute('href')||'');}"
            + "function claimableNum(s){var m=String(s||'').match(/(?:可领|今天可领|今日可领)[^\\d$¥]{0,8}[$¥]?\\s*([0-9]+(?:\\.[0-9]+)?)/);return m?parseFloat(m[1]):null;}"
            + "function findStepEl(st){if(!st)return null;var ds=allDocs();if(st.sel){for(var i=0;i<ds.length;i++){try{var q=ds[i].querySelector(st.sel);if(q&&vs(q)){var qt=tx(q);var uniq=ds[i].querySelectorAll(st.sel).length===1;if(uniq||!st.text||!qt||qt.indexOf(st.text)>=0||st.text.indexOf(qt)>=0)return q;}}catch(e){}}}if(st.text){var best=null,bestL=999;var c1=qaAll(INTER_SEL+',summary,li');for(var j=0;j<c1.length;j++){var he=c1[j];if(!vs(he))continue;var ht=tx(he);if(!ht||ht.length>42)continue;if(ht===st.text||ht.indexOf(st.text)>=0){if(ht.length<bestL){bestL=ht.length;best=he;}}}if(best)return best;var c2=qaAll('div,span');for(var k=0;k<c2.length;k++){var de=c2[k];if(!vs(de)||de.children.length>3)continue;var dt=tx(de);if(dt&&dt.length<=32&&(dt===st.text||dt.indexOf(st.text)>=0)&&dt.length<bestL){bestL=dt.length;best=de;}}if(best)return best;}if(st.sel){for(var m=0;m<ds.length;m++){try{var q2=ds[m].querySelector(st.sel);if(q2&&vs(q2))return q2;}catch(e){}}}return null;}"
            + "var clickedNavs={},expandedSubs={},subExpCnt=0,clickedDrawers={},drawerOpened=0;"
            + "function sc(){var ds=allDocs();if(H&&H.sel){for(var di=0;di<ds.length;di++){try{var nl=ds[di].querySelectorAll(H.sel);var q=nl.length?nl[0]:null;if(q&&vs(q)){var qt=tx(q)||'';if(LOAD_RE.test(qt))return{c:null,a:null,loading:1};var qd=isDis(q);var normQt=qt.replace(/\\d+/g,'#'),normHt=String(H.text||'').replace(/\\d+/g,'#');var txtOk=(nl.length===1)||!H.text||!qt||qt.indexOf(H.text)>=0||normQt.indexOf(normHt)>=0||AL.test(qt);if(txtOk){if(qd||AL.test(qt))return{c:null,a:{e:q,t:qt||H.text||'已签到'}};if(!DEL_BD.test(qt.replace(/\\s+/g,'')))return{c:{e:q,t:qt||H.text||'custom',by:'sel',nav:0,inIf:di>0},a:null};}}}catch(e){}}}if(H&&H.text){var bestH=null,bestHL=999;var c1=qaAll(INTER_SEL);for(var j=0;j<c1.length;j++){var he=c1[j];if(!vs(he))continue;var ht=tx(he);if(!ht||ht.length>40)continue;if(ht.indexOf(H.text)>=0){var hd=isDis(he);if(hd||AL.test(ht))return{c:null,a:{e:he,t:ht}};if(ht.length<bestHL){bestHL=ht.length;bestH={e:he,t:ht,by:'text',nav:0,inIf:he.ownerDocument!==D};}}}if(bestH)return{c:bestH,a:null};var c2=qaAll('div,span');for(var j2=0;j2<c2.length;j2++){var he2=c2[j2];if(!vs(he2)||he2.children.length>2)continue;var ht2=tx(he2);if(ht2&&ht2.length<=30&&ht2.indexOf(H.text)>=0&&!AL.test(ht2)&&!isDis(he2)&&ht2.length<bestHL){bestHL=ht2.length;bestH={e:he2,t:ht2,by:'text',nav:0,inIf:he2.ownerDocument!==D};}}if(bestH)return{c:bestH,a:null};}var es=qaAll(INTER_SEL),best=null,bestP=-1,a=null;for(var i=0;i<es.length;i++){var e=es[i];if(!vs(e))continue;var t=tx(e),s=t.replace(/\\s+/g,'');if(!s||s.length>36||BD.test(s))continue;var d=isDis(e);if(AL.test(s)){if(!a)a={e:e,t:t};continue;}if(d&&EXACT.test(s)){if(!a)a={e:e,t:t+'(已不可点)'};continue;}if(!d&&CL.test(s)){var hr=String(e.getAttribute&&e.getAttribute('href')||'');var isLink=(e.tagName==='A'&&hr&&hr!=='#'&&hr.indexOf('javascript:')!==0);var nav=(inNav(e)||isLink)?1:0;if(nav&&clickedNavs[elKey(e)])continue;var p=nav?20:(EXACT.test(s)?95:(STRONG.test(s)?80:60));if(e.ownerDocument!==D)p+=5;if(p>bestP){bestP=p;best={e:e,t:t,by:nav?'nav':'btn',nav:nav,inIf:e.ownerDocument!==D};}}}if(!best&&!a){var dvs=qaAll('div,span');for(var k=0;k<dvs.length;k++){var de=dvs[k];if(!vs(de)||de.children.length>2||inNav(de))continue;var dt=tx(de),w=dt.replace(/\\s+/g,'');if(!w||w.length>16||BD.test(w))continue;var dw=(de.ownerDocument&&de.ownerDocument.defaultView)||window;var cur='';try{cur=dw.getComputedStyle(de).cursor||'';}catch(ex){}if(cur!=='pointer'&&!EXACT.test(w))continue;if(AL.test(w)||isDis(de)){if(AL.test(w)||EXACT.test(w)){a={e:de,t:dt};break;}continue;}if(CL.test(w)){best={e:de,t:dt,by:'div',nav:0,inIf:de.ownerDocument!==D};break;}}}return{c:best,a:a};}"
            + "function tryExpandMenu(){if(subExpCnt<2){var subs=qaAll('[aria-expanded=false],[data-state=closed],.ant-menu-submenu-title,.el-sub-menu__title,.semi-navigation-sub-title,.n-submenu>.n-menu-item-content');for(var i=0;i<subs.length;i++){var se=subs[i];if(!vs(se))continue;var st=tx(se),ss=st.replace(/\\s+/g,'');if(!ss||ss.length>24||BD.test(ss)||!SUB_P.test(ss))continue;var sk=elKey(se);if(expandedSubs[sk])continue;expandedSubs[sk]=1;subExpCnt++;safeClick(se);return 1;}}if(drawerOpened<2){var drs=qaAll('button[aria-label*=menu i],[role=button][aria-label*=menu i],button[aria-label*=菜单],[role=button][aria-label*=菜单],button[aria-label*=导航],[class*=hamburger i],[class*=menu-toggle i],[class*=menu-btn i],[class*=sidebar-toggle i],[class*=nav-toggle i],.semi-navigation-collapse-btn');for(var j=0;j<drs.length;j++){var de=drs[j];if(!vs(de)||isDis(de))continue;var dt=tx(de);if(dt&&BD.test(dt))continue;var dk='d:'+elKey(de)+':'+j;if(clickedDrawers[dk])continue;clickedDrawers[dk]=1;drawerOpened++;safeClick(de);return 1;}var hBtns=qaAll('header button,header [role=button],header a,nav button,nav [role=button],[class*=header i] button,[class*=header i] [role=button],[class*=topbar i] button,[class*=navbar i] button,[class*=navbar i] [role=button]');for(var k=0;k<hBtns.length;k++){var hb=hBtns[k];if(!vs(hb)||isDis(hb))continue;var ht=tx(hb);if(ht&&!/^[☰≡]+$/.test(ht))continue;if(!ht&&!hb.querySelector('svg,i,img'))continue;var r=hb.getBoundingClientRect();var ww=((hb.ownerDocument&&hb.ownerDocument.defaultView)||window).innerWidth||390;if(r.width>=18&&r.width<=68&&r.height>=18&&r.height<=68&&r.top<100&&(r.left<140||r.right>ww-140)){var hk='h:'+Math.round(r.left)+':'+Math.round(r.top);if(clickedDrawers[hk])continue;clickedDrawers[hk]=1;drawerOpened++;safeClick(hb);return 1;}}}return 0;}"
            + "var PUB_SFX={'com.cn':1,'net.cn':1,'org.cn':1,'gov.cn':1,'edu.cn':1,'co.uk':1,'org.uk':1,'com.hk':1,'com.tw':1,'co.jp':1,'com.au':1,'pages.dev':1,'workers.dev':1,'vercel.app':1,'netlify.app':1,'github.io':1,'onrender.com':1,'zeabur.app':1,'hf.space':1,'fly.dev':1,'railway.app':1};"
            + "function regDom(h){h=String(h||'').toLowerCase().replace(/^\\[|\\]$/g,'');if(!h)return '';if(/^(\\d+\\.){3}\\d+$/.test(h)||h.indexOf(':')>=0)return h;var ps=h.split('.');if(ps.length<=2)return h;var t2=ps.slice(-2).join('.');return PUB_SFX[t2]?ps.slice(-3).join('.'):t2;}"
            + "function sameSiteHost(u){try{var pu=new URL(u,location.href);var h1=(location.hostname||'').toLowerCase(),h2=(pu.hostname||'').toLowerCase();if(!h1||!h2)return 0;if(h1===h2)return 1;return regDom(h1)===regDom(h2)?1:0;}catch(e){return 0;}}"
            + "function findFrameUrl(){var bad=/challenges\\.cloudflare|turnstile|hcaptcha|recaptcha|captcha|google\\.com|youtube|about:|javascript:/i;var ifs=D.querySelectorAll('iframe[src]');for(var i=0;i<ifs.length;i++){var src=String(ifs[i].src||ifs[i].getAttribute('src')||'').trim();if(/^https?:\\/\\//i.test(src)&&!bad.test(src)&&src!==location.href&&sameSiteHost(src)){var accessible=0;try{var cd=ifs[i].contentDocument;if(cd&&cd.body&&tx(cd.body).length>20)accessible=1;}catch(e){}if(!accessible)return src;}}var ls=D.querySelectorAll('a[href]');for(var j=0;j<ls.length;j++){var a=ls[j],at=tx(a),hr=String(a.href||'').trim();if(/^https?:\\/\\//i.test(hr)&&!bad.test(hr)&&hr!==location.href&&sameSiteHost(hr)&&/新窗口打开|在新窗口打开|open\\s+in\\s+new/i.test(at))return hr;}return '';}"
            + "function pt(){var n=qaAll('[class*=toast],[class*=message],[class*=alert],[role=alert],[class*=notify],[class*=snack]'),o=[];for(var i=0;i<n.length;i++)if(vs(n[i])){var t=tx(n[i]);if(t)o.push(t);}return o.join(' · ');}"
            + "function mok(){var m=qaAll('[role=dialog] button,[class*=modal] button,[class*=dialog] button,[class*=popup] button');for(var i=0;i<m.length;i++){var b=m[i];if(!vs(b)||isDis(b))continue;if(/^(确认|确定|提交|继续|签到|立即签到|领取|验证|确认签到|confirm|submit|ok|verify)$/i.test(tx(b).replace(/\\s+/g,''))){safeClick(b);return 1;}}return 0;}"
            + "var armedClick=0;"
            + "var net={ok:0,al:0,exp:0,err:'',chErr:0,amt:null,quota:null,msg:'',hits:0,req:null};"
            + "var IGN=/cdn-cgi\\/|sentry|analytics|collect|telemetry|heartbeat|ping|gtag|clarity/i;"
            + "var CAP=/turnstile|captcha|cf_token|g-recaptcha|h-captcha/i;"
            + "var BADREQ=/\\/(logout|login|sign-?in|refresh|auth\\/|oauth|pay|order|delete|password|token|key|log|event|track|stat|profile|setting|upload|chat|completions|responses)/i;"
            + "var CKURL=/check[_-]?in|welfare|claim|reward|bonus|daily|clock|grant|qiandao|\\/sign(?:$|\\/|\\?|_in_reward)/i;"
            + "function absU(w,u){try{return new URL(String(u||''),(w&&w.location&&w.location.href)||location.href).href;}catch(e){return String(u||'');}}"
            + "function pathQ(w,u){try{var pu=new URL(String(u||''),(w&&w.location&&w.location.href)||location.href);return (pu.pathname+pu.search).toLowerCase();}catch(e){return String(u||'').toLowerCase();}}"
            + "function saveReq(w,u,m,rb,ct,isSem){if(net.req||chT0||cf()||net.chErr)return;if(m==='GET'&&!isSem)return;var au=absU(w,u),pq=pathQ(w,u);if(!/^https?:\\/\\//i.test(au))return;if(BADREQ.test(pq)&&!CKURL.test(pq))return;var bs=typeof rb==='string'?rb.slice(0,500):'';if(CAP.test(pq)||CAP.test(bs))return;if(!CKURL.test(pq)&&!isSem)return;if(m==='GET'&&!CKURL.test(pq))return;net.req={url:au,method:m,body:bs,ct:ct||''};}"
            + "function eatNet(w,u,m,st,body,rb,ct){if(!armedClick)return;var pq=pathQ(w,u),ml=String(m||'GET').toUpperCase();if(IGN.test(pq)||(BADREQ.test(pq)&&!CKURL.test(pq)))return;if(ml==='GET'&&!CKURL.test(pq))return;net.hits++;var j=null;try{j=JSON.parse(body||'');}catch(e){}var msg=(j&&(j.message||j.msg||(j.error&&j.error.message)))||'';var bStr=String(msg||body||'').slice(0,300);if(st===401||st===403){if(j||/unauth|login|登录|失效/i.test(bStr))net.exp=1;return;}if(st===409||/already|claimed|已签|已领|已补满|已满|重复签到|明天再来|明日再来/i.test(bStr)){net.al=1;net.msg=msg;if(ml!=='GET')saveReq(w,u,ml,rb,ct,1);return;}if(CH_ERR.test(bStr)){net.chErr=1;return;}if(st>=200&&st<300){if(j&&(j.success===false||(typeof j.code==='number'&&j.code!==0))){net.err=msg||('错误码 '+j.code);return;}var d=(j&&j.data&&typeof j.data==='object')?j.data:(j||{});var gotAmt=0;var qk=['quota_awarded','quota'];for(var qi=0;qi<qk.length;qi++)if(d[qk[qi]]!=null&&isFinite(Number(d[qk[qi]]))){net.quota=Number(d[qk[qi]]);gotAmt=1;break;}if(net.quota==null){var ak=['amount','reward','bonus','granted','added','claimed_amount','credit'];for(var ai=0;ai<ak.length;ai++)if(d[ak[ai]]!=null&&isFinite(Number(d[ak[ai]]))){net.amt=Number(d[ak[ai]]);gotAmt=1;break;}}if(ml==='GET'&&!gotAmt&&!OK.test(bStr))return;if(!CKURL.test(pq)&&!gotAmt&&!OK.test(bStr))return;net.ok=1;net.msg=msg;saveReq(w,u,ml,rb,ct,gotAmt||OK.test(bStr)||/success|claimed|ok/i.test(msg));return;}if(st>=400)net.err=msg||('HTTP '+st);}"
            + "function armWin(w){if(!w||w.__ACT_NET__)return;w.__ACT_NET__=1;try{var of=w.fetch;if(of)w.fetch=function(i,o){var u=(typeof i==='string')?i:(i&&i.url)||'',m=(o&&o.method)||(i&&i.method)||'GET',rb=(o&&typeof o.body==='string')?o.body:'',ct='';try{if(o&&o.headers){if(typeof o.headers.get==='function')ct=o.headers.get('content-type')||'';else ct=o.headers['Content-Type']||o.headers['content-type']||'';}}catch(e){}return of.apply(this,arguments).then(function(r){try{r.clone().text().then(function(t){eatNet(w,u,m,r.status,t,rb,ct);});}catch(e){}return r;});};}catch(e){}try{var xo=w.XMLHttpRequest.prototype.open,xs=w.XMLHttpRequest.prototype.send,xh=w.XMLHttpRequest.prototype.setRequestHeader;w.XMLHttpRequest.prototype.open=function(m,u){this.__am=m;this.__au=u;this.__act='';return xo.apply(this,arguments);};w.XMLHttpRequest.prototype.setRequestHeader=function(k,v){if(String(k||'').toLowerCase()==='content-type')this.__act=String(v||'');return xh.apply(this,arguments);};w.XMLHttpRequest.prototype.send=function(b){var rb=typeof b==='string'?b:'';this.addEventListener('load',function(){try{eatNet(w,this.__au,this.__am,this.status,this.responseText||'',rb,this.__act);}catch(e){}});return xs.apply(this,arguments);};}catch(e){}}"
            + "function armAll(){var ds=allDocs();for(var i=0;i<ds.length;i++){try{armWin(ds[i].defaultView);}catch(e){}}}"
            + "armAll();"
            + "var steps=(H&&Array.isArray(H.steps))?H.steps.slice(0,4):[];"
            + "var stKey='__act_st_'+CB,stepIdx=0,stepWait=0,stepsDone=0,stepTicks=0;"
            + "function readStepIdx(){var v=0;try{v=parseInt(sessionStorage.getItem(stKey)||'0',10)||0;}catch(e){}if(!v){try{var wn=String(window.name||'');if(wn.indexOf('__JZST_:'+CB+':')===0)v=parseInt(wn.split(':')[2]||'0',10)||0;}catch(e){}}return v;}"
            + "function saveStepIdx(v){try{sessionStorage.setItem(stKey,String(v));}catch(e){}try{window.name='__JZST_:'+CB+':'+v;}catch(e){}}"
            + "stepIdx=readStepIdx();stepsDone=stepIdx;"
            + "var tr=0,cw=0,navd=0;"
            + "function snapAlKeys(){var m={},es=qaAll(INTER_SEL+',div,span');for(var i=0;i<es.length;i++){var e=es[i];if(!vs(e))continue;var t=tx(e);if(t&&t.length<=36&&AL.test(t.replace(/\\s+/g,'')))m[elKey(e)]=1;}return m;}"
            + "function wt(ct,el0,preNum,inIf,preAlKeys){var pw=0,sc0=0,pc=0,cfW=0,preHits=net.hits,postCkW=0;function tk(){pw++;armAll();var t=pt(),b=bodyAll(),h=OK.test(t),s2=sc();var postNum=claimableNum(b);var dropped=(preNum!=null&&preNum>0&&postNum!=null&&postNum<=0.0001);var dis=!!(el0&&(!el0.isConnected||isDis(el0)));var newAl=!!(s2.a&&(!preAlKeys||!preAlKeys[elKey(s2.a.e)]||dis));var chPend=ch()||(CH_ERR.test(t)&&!cf());var hasTok=cf();var passed=!!(chDone||cw>0);if(net.exp){rp({found:true,clicked:true,needLogin:true,chPassed:passed,chMs:chMs,text:net.msg||t||ct});return;}if(net.al||(newAl&&!chPend&&!h&&!net.ok)){rp({found:true,clicked:true,already:true,netAlready:!!net.al,successHint:h||dropped,netAmt:net.amt||(dropped?preNum:null),netQuota:net.quota,netReq:(passed||net.chErr)?null:net.req,chPassed:passed,chMs:chMs,viaIframe:!!inIf,stepsUsed:stepsDone,navUsed:navd,text:net.msg||t||ct});return;}if(net.ok||h||dropped){rp({found:true,clicked:true,already:!!newAl,successHint:true,netOk:!!net.ok,netAmt:net.amt||(dropped?preNum:null),netQuota:net.quota,netMsg:net.msg,netReq:(passed||net.chErr)?null:net.req,btnDis:dis,chPassed:passed,chMs:chMs,viaIframe:!!inIf,stepsUsed:stepsDone,navUsed:navd,text:net.msg||t||ct});return;}if(net.err&&!chPend&&!net.chErr){rp({found:true,clicked:true,netErr:net.err,chPassed:passed,chMs:chMs,text:net.err||t||ct});return;}if(chPend){if(!sc0){sc0=1;preHits=net.hits;}if(pw<34){setTimeout(tk,1050);return;}rp({challenge:true,found:true,clicked:true,href:location.href,text:ct});return;}if(sc0||hasTok||net.chErr){cfW++;if(cfW<3&&net.hits<=preHits&&pw<36){setTimeout(tk,1100);return;}if(!pc&&net.hits<=preHits&&mok()){pc=1;postCkW=0;setTimeout(tk,1200);return;}if(postCkW<5&&pw<38){postCkW++;setTimeout(tk,900);return;}}if(pw>=2&&!pc&&net.hits<=preHits&&mok()){pc=1;setTimeout(tk,1000);return;}if(pw<(net.hits>preHits?8:12)){setTimeout(tk,680);return;}rp({found:true,clicked:true,already:false,successHint:false,netHits:net.hits,btnDis:dis,chPassed:passed,chMs:chMs,viaIframe:!!inIf,stepsUsed:stepsDone,navUsed:navd,text:t||ct});}setTimeout(tk,850);}"
            + "function go(){armAll();var pth=location.pathname||'/';"
            + "if(ch()){if(cw<32){cw++;setTimeout(go,1050);return;}rp({dry:DRY,triggerable:false,challenge:true,found:false,clicked:false,url:pth,href:location.href});return;}"
            + "if(stepIdx<steps.length&&stepTicks<28){stepTicks++;var curSt=steps[stepIdx],stEl=findStepEl(curSt);if(stEl){stepWait=0;stepIdx++;stepsDone++;saveStepIdx(stepIdx);safeClick(stEl);setTimeout(go,850);return;}stepWait++;var sChk=sc();if(stepWait>=4&&((stepIdx+1<steps.length&&findStepEl(steps[stepIdx+1]))||(sChk.c&&!sChk.c.nav)||sChk.a)){stepIdx++;stepWait=0;saveStepIdx(stepIdx);setTimeout(go,220);return;}if(stepWait<8){setTimeout(go,550);return;}stepIdx++;stepWait=0;saveStepIdx(stepIdx);}"
            + "tr++;"
            + "var s=sc();"
            + "if(s.loading||(hasLoadingBtn()&&!s.c&&!s.a)){if(tr<24){setTimeout(go,600);return;}}"
            + "if(s.c){if(s.c.nav&&navd<3){navd++;clickedNavs[elKey(s.c.e)]=1;safeClick(s.c.e);setTimeout(go,1200);return;}if(DRY){rp({dry:true,triggerable:true,found:true,clicked:false,matchedBy:s.c.by,viaIframe:!!s.c.inIf,stepsUsed:stepsDone,navUsed:navd,expanded:subExpCnt+drawerOpened,text:s.c.t,chPassed:!!(chDone||cw>0),chMs:chMs,url:pth});return;}var preN=claimableNum(bodyAll()),preAl=snapAlKeys();var targetE=s.c.e,targetT=s.c.t,targetIf=s.c.inIf;try{targetE.scrollIntoView({behavior:'instant',block:'center',inline:'center'});}catch(e){try{targetE.scrollIntoView(true);}catch(e2){}}setTimeout(function(){if(dn)return;net={ok:0,al:0,exp:0,err:'',chErr:0,amt:null,quota:null,msg:'',hits:0,req:null};armedClick=1;if(!safeClick(targetE)){rp({found:true,clicked:false,text:targetT});return;}wt(targetT,targetE,preN,targetIf,preAl);},350);return;}"
            + "if(s.a&&tr>=5){rp({dry:DRY,triggerable:true,found:true,already:true,clicked:false,stepsUsed:stepsDone,navUsed:navd,expanded:subExpCnt+drawerOpened,text:s.a.t,chPassed:!!(chDone||cw>0),chMs:chMs,url:pth});return;}"
            + "if(tr>=2&&tryExpandMenu()){setTimeout(go,850);return;}"
            + "if(tr>=2){var fu=findFrameUrl();var jk='__act_j_'+CB;var jumped=0;try{jumped=sessionStorage.getItem(jk)==='1'?1:0;}catch(e){}if(fu&&!jumped){try{sessionStorage.setItem(jk,'1');}catch(e){}location.href=fu;return;}}"
            + "if(isLg()&&tr>=3){rp({dry:DRY,triggerable:false,needLogin:true,found:false,clicked:false,url:pth});return;}"
            + "if(tr>=7){var bt=bodyAll();var cn0=claimableNum(bt);if(cn0!=null&&cn0<=0.0001){rp({dry:DRY,triggerable:true,found:true,already:true,clicked:false,text:'quota-zero',chPassed:!!(chDone||cw>0),chMs:chMs,url:pth});return;}}"
            + "if(tr<24){setTimeout(go,550);return;}"
            + "rp({dry:DRY,triggerable:false,found:false,clicked:false,stepsUsed:stepsDone,navUsed:navd,expanded:subExpCnt+drawerOpened,url:pth});}"
            + "setTimeout(go,220);})";
    // ==ACT-JS-END==

    /* v2.5.4 webLs state: a fifth off-screen WebView (same shared
     * CookieManager / DOM storage) that reads and writes a station
     * origin's localStorage directly. This is what makes the Sub2
     * token-refresh path safe: the page side reads the refresh token
     * the station's own frontend currently holds (read-current, never
     * a stale stored copy — presenting a stale token can get the whole
     * token family revoked upstream), and after a successful refresh
     * writes the new token pair back so the station's frontend and
     * this app never drift apart. Results via __museWebLsResult. */
    private WebView webLsView;
    private final ArrayDeque<String[]> webLsQueue = new ArrayDeque<String[]>();
    private String webLsCurrent = null;
    private String webLsNonce = null;
    private volatile String webLsExpectedOrigin = "";
    private volatile String webLsReqToken = "";
    private String webLsOp = "";
    private String webLsPairs = "";

    /** Receives results from the off-screen WebView used by webLs. */
    public class WebLsSink {
        @JavascriptInterface
        public void report(final String nonce, final String callbackId, final String payload) {
            runOnUiThread(new Runnable() {
                @Override public void run() {
                    if (callbackId == null || nonce == null || !callbackId.equals(webLsCurrent) || !nonce.equals(webLsNonce)) return;
                    webLsCurrent = null;
                    webLsNonce = null;
                    deliverWebLsResult(callbackId, payload);
                    pumpWebLs();
                }
            });
        }
    }

    private void deliverWebLsResult(final String callbackId, final String payload) {
        runOnUiThread(new Runnable() {
            @Override public void run() {
                if (webView != null) {
                    webView.evaluateJavascript(
                            "window.__museWebLsResult && window.__museWebLsResult("
                                    + JSONObject.quote(callbackId) + ", " + safeJsonObjectPayload(payload) + ")",
                            null);
                }
            }
        });
    }

    private void ensureWebLsView() {
        if (webLsView != null) return;
        webLsView = new WebView(this);
        WebSettings s = webLsView.getSettings();
        hardenRemoteWebSettings(s);
        CookieManager cm = CookieManager.getInstance();
        cm.setAcceptCookie(true);
        cm.setAcceptThirdPartyCookies(webLsView, true);
        webLsView.addJavascriptInterface(new WebLsSink(), "MuseWebLsSink");
        webLsView.setWebViewClient(new WebViewClient() {
            @Override
            public WebResourceResponse shouldInterceptRequest(WebView v, WebResourceRequest req) {
                try {
                    if (req != null && req.isForMainFrame() && req.getUrl() != null) {
                        String uStr = req.getUrl().toString();
                        String exp = webLsExpectedOrigin;
                        if (exp.length() > 0 && uStr.startsWith(exp + "/__muse_ls_sandbox")) {
                            Map<String, String> hdrs = new HashMap<String, String>();
                            hdrs.put("Cache-Control", "no-store, no-cache, must-revalidate");
                            return new WebResourceResponse("text/html", "UTF-8", 200, "OK", hdrs,
                                    new ByteArrayInputStream("<!doctype html><html><head><meta charset=\"utf-8\"></head><body></body></html>".getBytes("UTF-8")));
                        }
                    }
                } catch (Exception ignored) {}
                return super.shouldInterceptRequest(v, req);
            }
            @Override
            public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest req) {
                Uri u = req != null ? req.getUrl() : null;
                if (u == null || !MirrorNativeKit.isHttpOrHttpsUrl(u.toString())) return true;
                if (webLsExpectedOrigin.length() > 0 && !webLsExpectedOrigin.equals(originOfUrl(u.toString()))) {
                    return true;
                }
                return false;
            }
            @Override
            public boolean onRenderProcessGone(WebView v, RenderProcessGoneDetail detail) {
                boolean crashed = Build.VERSION.SDK_INT >= 26 && detail != null && detail.didCrash();
                MirrorNativeKit.appendDiagLogEx(MainActivity.this, "CRASH", "webview-crash", "webls", 0,
                        "localStorage 离屏 WebView 渲染进程退出 didCrash=" + crashed, true);
                WebView dead = webLsView;
                webLsView = null;
                if (dead != null) {
                    try {
                        if (dead.getParent() instanceof ViewGroup) ((ViewGroup) dead.getParent()).removeView(dead);
                        dead.destroy();
                    } catch (Exception ignored) {}
                }
                if (webLsCurrent != null) {
                    String cbId = webLsCurrent;
                    webLsCurrent = null;
                    webLsNonce = null;
                    deliverWebLsResult(cbId, "{\"error\":\"render process gone\"}");
                    pumpWebLs();
                }
                return true;
            }
            @Override
            public void onPageFinished(WebView v, String u) {
                if (webLsCurrent == null) return;
                if (u == null || u.startsWith("about:")) return;
                String reqTok = webLsReqToken;
                if (reqTok.length() > 0 && u.contains("/__muse_ls_sandbox") && !u.contains("r=" + reqTok)) {
                    return;
                }
                if (webLsExpectedOrigin.length() > 0 && !webLsExpectedOrigin.equals(originOfUrl(u))) {
                    String cbId = webLsCurrent;
                    webLsCurrent = null;
                    webLsNonce = null;
                    deliverWebLsResult(cbId, "{\"error\":\"origin mismatch\"}");
                    pumpWebLs();
                    return;
                }
                final String cbId = webLsCurrent;
                final String nonce = webLsNonce;
                final String op = webLsOp;
                final String pairs = webLsPairs;
                uiHandler.postDelayed(new Runnable() {
                    @Override public void run() {
                        if (!cbId.equals(webLsCurrent) || webLsView == null) return;
                        if (webLsExpectedOrigin.length() > 0 && !webLsExpectedOrigin.equals(originOfUrl(webLsView.getUrl()))) {
                            webLsCurrent = null;
                            webLsNonce = null;
                            deliverWebLsResult(cbId, "{\"error\":\"origin mismatch\"}");
                            pumpWebLs();
                            return;
                        }
                        try {
                            String callJs;
                            if ("capture".equals(op)) {
                                callJs = LS_CAPTURE_JS + "(" + JSONObject.quote(nonce) + "," + JSONObject.quote(cbId) + ")";
                            } else {
                                callJs = LS_WRITE_JS + "(" + JSONObject.quote(nonce) + "," + JSONObject.quote(cbId) + ","
                                        + JSONObject.quote(pairs == null ? "" : pairs) + ")";
                            }
                            webLsView.evaluateJavascript(callJs, null);
                        } catch (Exception e) {
                            webLsCurrent = null;
                            webLsNonce = null;
                            deliverWebLsResult(cbId, "{\"error\":\"ls eval failed\"}");
                            pumpWebLs();
                        }
                    }
                }, 50);
            }
            private void handleLsMainError() {
                if (webLsCurrent != null) {
                    String cbId = webLsCurrent;
                    webLsCurrent = null;
                    webLsNonce = null;
                    MirrorNativeKit.appendDiagLogEx(MainActivity.this, "ERR", "webls", webLsOp, 0, "localStorage 离屏页加载失败", false);
                    deliverWebLsResult(cbId, "{\"error\":\"ls load failed\"}");
                    pumpWebLs();
                }
            }
            @Override
            public void onReceivedError(WebView v, WebResourceRequest req, WebResourceError err) {
                if (req != null && !req.isForMainFrame()) return;
                handleLsMainError();
            }
            @Override
            public void onReceivedError(WebView v, int code, String desc, String failUrl) {
                if (Build.VERSION.SDK_INT >= 23) return;
                handleLsMainError();
            }
        });
    }

    private void pumpWebLs() {
        if (webLsCurrent != null) return;
        final String[] req = webLsQueue.poll();
        if (req == null) return;
        ensureWebLsView();
        webLsCurrent = req[3];
        webLsNonce = genNonce();
        webLsExpectedOrigin = originOfUrl(req[0]);
        webLsReqToken = String.valueOf(System.nanoTime());
        webLsOp = req[1];
        webLsPairs = req[2];
        final String cbId = req[3];
        final String targetUrl = (webLsExpectedOrigin.length() > 0)
                ? (webLsExpectedOrigin + "/__muse_ls_sandbox?r=" + webLsReqToken)
                : req[0];
        try {
            webLsView.loadUrl(targetUrl);
        } catch (Exception e) {
            webLsCurrent = null;
            webLsNonce = null;
            deliverWebLsResult(cbId, "{\"error\":\"ls load failed\"}");
            pumpWebLs();
            return;
        }
        uiHandler.postDelayed(new Runnable() {
            @Override public void run() {
                if (cbId.equals(webLsCurrent)) {
                    webLsCurrent = null;
                    webLsNonce = null;
                    if (webLsView != null) {
                        try { webLsView.stopLoading(); } catch (Exception ignored) {}
                    }
                    MirrorNativeKit.appendDiagLogEx(MainActivity.this, "WARN", "webls", req[0], 0, "localStorage 离屏读写超时 (20s)", false);
                    deliverWebLsResult(cbId, "{\"error\":\"ls timeout\"}");
                    pumpWebLs();
                }
            }
        }, 20000);
    }

    // ==LS-CAPTURE-JS-BEGIN==
    private static final String LS_CAPTURE_JS =
            "(function(__NONCE__,CB){"
            + "function ls(k){try{return localStorage.getItem(k)||'';}catch(e){return '';}}"
            + "var S={token:ls('auth_token'),refresh:ls('refresh_token'),userRaw:'',userId:'',bearer:''};var keys=['auth_user','user'];try{for(var i=0;i<localStorage.length;i++){var k=localStorage.key(i);if(k&&keys.indexOf(k)<0)keys.push(k);}}catch(e){}for(var j=0;j<keys.length;j++){var v=ls(keys[j]);if(!v)continue;var o=null;try{o=JSON.parse(v);}catch(e){}if(o&&typeof o==='object'){if(!S.userId&&o.id!==undefined&&o.id!==null&&o.id!==''&&String(o.id)!=='-1'&&(keys[j]==='auth_user'||keys[j]==='user'||o.username!==undefined||o.email!==undefined||o.quota!==undefined||o.balance!==undefined)){S.userId=String(o.id);S.userRaw=v;}var tk=o.token||o.access_token||'';if(tk&&!S.bearer)S.bearer=String(tk);}}if(!S.userRaw)S.userRaw=ls('auth_user')||ls('user');S.bearer=S.token||ls('access_token')||ls('token')||S.bearer||'';"
            + "try{MuseWebLsSink.report(__NONCE__,CB,JSON.stringify(S));}catch(e){}})";
    // ==LS-CAPTURE-JS-END==
    // ==LS-WRITE-JS-BEGIN==
    private static final String LS_WRITE_JS =
            "(function(__NONCE__,CB,__PAIRS__){var P={};try{P=JSON.parse(__PAIRS__||'{}');}catch(e){}var rb={},ok=true,ca=false,psWait=[];try{if(P.__clearAll){ca=true;try{localStorage.clear();}catch(e1){ok=false;}try{sessionStorage.clear();}catch(e2){}try{var cs=(document.cookie||'').split(';');var hn=location.hostname||'';var segs=hn.split('.');var doms=['',hn,'.'+hn];for(var si=1;si<=segs.length-2;si++){doms.push('.'+segs.slice(si).join('.'));}var ps=['/','/api','/api/user','/api/v1','/console','/auth','/login','/dashboard'];for(var ci=0;ci<cs.length;ci++){var cn=cs[ci].split('=')[0].trim();if(!cn)continue;for(var pi=0;pi<ps.length;pi++){for(var di=0;di<doms.length;di++){var dm=doms[di]?('; domain='+doms[di]):'';document.cookie=cn+'=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path='+ps[pi]+dm;document.cookie=cn+'=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path='+ps[pi]+dm+'; secure';}}}}catch(e3){}try{if(window.caches&&caches.keys)psWait.push(caches.keys().then(function(ks){return Promise.all(ks.map(function(k){return caches.delete(k).catch(function(){});}));}).catch(function(){}));}catch(e4){}try{if(window.indexedDB&&indexedDB.databases)psWait.push(indexedDB.databases().then(function(dbs){dbs.forEach(function(db){if(db&&db.name)try{indexedDB.deleteDatabase(db.name);}catch(e){}});}).catch(function(){}));}catch(e5){}rb.__cleared=localStorage.length;}if(P.__clearLsOnly){try{localStorage.clear();}catch(eL1){}try{sessionStorage.clear();}catch(eL2){}}for(var k in P){if(k==='__clearAll'||k==='__clearLsOnly')continue;if(k==='__clearSess'){try{sessionStorage.clear();}catch(se){}continue;}var v=P[k];if(v===null||v===''){localStorage.removeItem(k);rb[k]=localStorage.getItem(k);if(rb[k]!==null)ok=false;}else{localStorage.setItem(k,String(v));rb[k]=localStorage.getItem(k)||'';if(rb[k]!==String(v))ok=false;}}}catch(e){ok=false;}function done(){try{MuseWebLsSink.report(__NONCE__,CB,JSON.stringify({ok:ok,readback:rb}));}catch(e){}}if(psWait.length){var settled=0;function fin(){if(settled)return;settled=1;done();}Promise.all(psWait).then(fin,fin);setTimeout(fin,250);}else{done();}})";
    // ==LS-WRITE-JS-END==

    /* v2.5.1 webCopyKey state: a fourth off-screen WebView (same shared
     * CookieManager / DOM storage as the other three) that opens a
     * station's token-management page and captures full keys from the
     * page itself — for New API forks whose batch/keys answer cannot be
     * trusted (the page's own reveal/copy controls are the ground
     * truth). Capture order inside COPY_JS: key already visible in the
     * row's DOM text → click the row's reveal/eye control and re-read →
     * click the row's copy control with clipboard writes intercepted
     * in-page. If a copy click happened but the in-page hook saw no
     * write, COPY_JS reports clipboardPending and the sink performs the
     * one allowed system-clipboard read (this feature only, this
     * moment only) before delivering the final result. Before each run
     * the pump plants an anti-stale marker in the clipboard, and the
     * sink refuses any read that still equals the marker, so stale
     * clipboard content can never pose as a captured key. Requests are
     * pumped serially; results return via __museWebCopyResult. */
    private WebView webCopyView;
    private final ArrayDeque<String[]> webCopyQueue = new ArrayDeque<String[]>();
    private String webCopyCurrent = null;
    private String webCopyNonce = null;
    private Runnable webCopyEvalTask = null;
    private long webCopyStartedAt = 0L;

    /** Receives results from the off-screen WebView used by webCopyKey. */
    public class WebCopySink {
        @JavascriptInterface
        public void report(final String nonce, final String callbackId, final String payload) {
            runOnUiThread(new Runnable() {
                @Override public void run() {
                    if (callbackId == null || nonce == null || !callbackId.equals(webCopyCurrent) || !nonce.equals(webCopyNonce)) return;
                    boolean pending = false;
                    try { pending = new JSONObject(payload).optBoolean("clipboardPending", false); }
                    catch (Exception ignored) {}
                    webCopyCurrent = null;
                    webCopyNonce = null;
                    if (pending) {
                        deliverWebCopyResult(callbackId, clipboardAssistResult());
                    } else {
                        deliverWebCopyResult(callbackId, payload);
                    }
                    pumpWebCopy();
                }
            });
        }
    }

    private String clipboardAssistResult() {
        String clip = "";
        try {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null && cm.hasPrimaryClip() && cm.getPrimaryClip() != null
                    && cm.getPrimaryClip().getItemCount() > 0) {
                boolean fresh = true;
                if (Build.VERSION.SDK_INT >= 26 && cm.getPrimaryClipDescription() != null) {
                    long ts = cm.getPrimaryClipDescription().getTimestamp();
                    if (ts > 0L && ts < webCopyStartedAt - 1000L) fresh = false;
                }
                if (fresh) {
                    CharSequence t = cm.getPrimaryClip().getItemAt(0).getText();
                    if (t != null) clip = t.toString().trim();
                }
            }
        } catch (Exception ignored) {}
        try {
            if (clip.length() >= 16 && clip.length() <= 200 && !clip.contains("*")
                    && clip.matches("[A-Za-z0-9_\\-]+")) {
                JSONObject o = new JSONObject();
                o.put("ok", true);
                JSONArray arr = new JSONArray();
                arr.put(clip);
                o.put("keys", arr);
                o.put("via", "native-clipboard");
                o.put("rows", true);
                return o.toString();
            }
        } catch (Exception ignored) {}
        return "{\"ok\":false,\"rows\":true,\"reason\":\"nocapture\"}";
    }

    private void deliverWebCopyResult(final String callbackId, final String payload) {
        runOnUiThread(new Runnable() {
            @Override public void run() {
                if (webView != null) {
                    webView.evaluateJavascript(
                            "window.__museWebCopyResult && window.__museWebCopyResult("
                                    + JSONObject.quote(callbackId) + ", " + safeJsonObjectPayload(payload) + ")",
                            null);
                }
            }
        });
    }

    private void ensureWebCopyView() {
        if (webCopyView != null) return;
        webCopyView = new WebView(this);
        WebSettings s = webCopyView.getSettings();
        hardenRemoteWebSettings(s);
        CookieManager cm = CookieManager.getInstance();
        cm.setAcceptCookie(true);
        cm.setAcceptThirdPartyCookies(webCopyView, true);
        webCopyView.addJavascriptInterface(new WebCopySink(), "MuseWebCopySink");
        webCopyView.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest req) {
                Uri u = req != null ? req.getUrl() : null;
                return u == null || !MirrorNativeKit.isHttpOrHttpsUrl(u.toString());
            }
            @Override
            public boolean onRenderProcessGone(WebView v, RenderProcessGoneDetail detail) {
                boolean crashed = Build.VERSION.SDK_INT >= 26 && detail != null && detail.didCrash();
                MirrorNativeKit.appendDiagLogEx(MainActivity.this, "CRASH", "webview-crash", "webcopy", 0,
                        "密钥采集离屏 WebView 渲染进程退出 didCrash=" + crashed, true);
                WebView dead = webCopyView;
                webCopyView = null;
                if (dead != null) {
                    try {
                        if (dead.getParent() instanceof ViewGroup) ((ViewGroup) dead.getParent()).removeView(dead);
                        dead.destroy();
                    } catch (Exception ignored) {}
                }
                if (webCopyEvalTask != null) { uiHandler.removeCallbacks(webCopyEvalTask); webCopyEvalTask = null; }
                if (webCopyCurrent != null) {
                    String cbId = webCopyCurrent;
                    webCopyCurrent = null;
                    webCopyNonce = null;
                    deliverWebCopyResult(cbId, "{\"ok\":false,\"rows\":false,\"reason\":\"render-crash\"}");
                    pumpWebCopy();
                }
                return true;
            }
            @Override
            public void onPageFinished(WebView v, String u) {
                if (webCopyCurrent == null) return;
                if (u == null || u.startsWith("about:")) return;
                if (webCopyEvalTask != null) uiHandler.removeCallbacks(webCopyEvalTask);
                final String cbId = webCopyCurrent;
                final String nonce = webCopyNonce;
                webCopyEvalTask = new Runnable() {
                    @Override public void run() {
                        if (!cbId.equals(webCopyCurrent) || webCopyView == null) return;
                        try {
                            webCopyView.evaluateJavascript(
                                    COPY_JS + "(" + JSONObject.quote(nonce) + "," + JSONObject.quote(cbId) + ")", null);
                        } catch (Exception e) {
                            webCopyCurrent = null;
                            webCopyNonce = null;
                            deliverWebCopyResult(cbId,
                                    "{\"ok\":false,\"rows\":false,\"reason\":\"eval-failed\"}");
                            pumpWebCopy();
                        }
                    }
                };
                uiHandler.postDelayed(webCopyEvalTask, 1600);
            }
            private void handleCopyMainError() {
                if (webCopyCurrent != null) {
                    String cbId = webCopyCurrent;
                    webCopyCurrent = null;
                    webCopyNonce = null;
                    if (webCopyEvalTask != null) uiHandler.removeCallbacks(webCopyEvalTask);
                    deliverWebCopyResult(cbId, "{\"ok\":false,\"rows\":false,\"reason\":\"load-failed\"}");
                    pumpWebCopy();
                }
            }
            @Override
            public void onReceivedError(WebView v, WebResourceRequest req, WebResourceError err) {
                if (req != null && !req.isForMainFrame()) return;
                handleCopyMainError();
            }
            @Override
            public void onReceivedError(WebView v, int code, String desc, String failUrl) {
                if (Build.VERSION.SDK_INT >= 23) return;
                handleCopyMainError();
            }
        });
    }

    private void pumpWebCopy() {
        if (webCopyCurrent != null) return;
        final String[] req = webCopyQueue.poll();
        if (req == null) {
            if (webCopyView != null) { try { webCopyView.loadUrl("about:blank"); } catch (Exception ignored) {} }
            return;
        }
        ensureWebCopyView();
        webCopyCurrent = req[1];
        webCopyNonce = genNonce();
        webCopyStartedAt = System.currentTimeMillis();
        final String cbId = req[1];
        try {
            webCopyView.loadUrl(req[0]);
        } catch (Exception e) {
            webCopyCurrent = null;
            webCopyNonce = null;
            deliverWebCopyResult(cbId, "{\"ok\":false,\"rows\":false,\"reason\":\"load-failed\"}");
            pumpWebCopy();
            return;
        }
        uiHandler.postDelayed(new Runnable() {
            @Override public void run() {
                if (cbId.equals(webCopyCurrent)) {
                    if (webCopyEvalTask != null) { uiHandler.removeCallbacks(webCopyEvalTask); webCopyEvalTask = null; }
                    webCopyCurrent = null;
                    webCopyNonce = null;
                    if (webCopyView != null) { try { webCopyView.stopLoading(); } catch (Exception ignored) {} }
                    deliverWebCopyResult(cbId, "{\"timeout\":true}");
                    pumpWebCopy();
                }
            }
        }, 45000);
    }

    // ==COPY-JS-BEGIN==
    private static final String COPY_JS =
            "(function(__NONCE__,CB){var done=false;function report(o){if(done)return;done=true;try{MuseWebCopySink.report(__NONCE__,CB,JSON.stringify(o||{}));}catch(e){}}function vis(el){if(!el||el.nodeType!==1)return false;var p=el;while(p&&p.nodeType===1){if(p.hidden||p.getAttribute('aria-hidden')==='true')return false;try{var s=getComputedStyle(p);if(s.display==='none'||s.visibility==='hidden'||s.opacity==='0')return false;}catch(e){}if(p.tagName==='BODY')break;p=p.parentElement;}if(window.innerWidth>40){var r=el.getClientRects();if(!r||!r.length)return false;}return true;}function txt(el){var t=(el&&(el.innerText||el.textContent||el.value))||'';return String(t).replace(/\\s+/g,' ').trim();}function fullKeyIn(text){if(!text)return null;var m=String(text).match(/sk-[A-Za-z0-9_\\-]{12,}/);if(m)return m[0];m=String(text).match(/[A-Za-z0-9]{40,}/);return m?m[0]:null;}function hasMask(text){return /\\*{3,}/.test(text||'');}function findRows(){var out=[];var all=document.querySelectorAll('tr,li,[class*=row],[class*=Row],[class*=item],[class*=Item]');for(var i=0;i<all.length;i++){var el=all[i];if(!vis(el))continue;var t=txt(el);if(!t||t.length>500)continue;if(hasMask(t)||/sk-[A-Za-z0-9]/.test(t))out.push(el);}return out;}function isLogin(){if(/login|sign-?in/i.test(location.pathname))return true;var pw=document.querySelector('input[type=password]');return !!pw&&!findRows().length;}var REVEAL=/显示|查看|揭示|展开|show|reveal|eye|visible/i;var COPYRE=/复制|拷贝|copy/i;function findBtn(row,re){var els=row.querySelectorAll('button,a,[role=button],span,i,svg');for(var i=0;i<els.length;i++){var el=els[i];var lab=txt(el)+' '+(el.getAttribute('title')||'')+' '+(el.getAttribute('aria-label')||'');if(re.test(lab)){var host=el.closest?el.closest('button,a,[role=button]'):null;return host||el;}}return null;}var captured=null;function armCapture(){try{if(navigator.clipboard&&navigator.clipboard.writeText&&!navigator.clipboard.__museArmed){var orig=navigator.clipboard.writeText.bind(navigator.clipboard);navigator.clipboard.writeText=function(t){captured=String(t||'');try{return orig(t);}catch(e){return Promise.resolve();}};navigator.clipboard.__museArmed=true;}}catch(e){}try{if(!document.__museExecArmed){var oe=document.execCommand.bind(document);document.execCommand=function(cmd){if(String(cmd).toLowerCase()==='copy'){var ae=document.activeElement;var sel='';try{sel=String(window.getSelection()||'');}catch(e){}captured=(ae&&ae.value)?String(ae.value):sel;}return oe.apply(document,arguments);};document.__museExecArmed=true;}}catch(e){}}var tries=0;function attempt(){tries++;if(isLogin()){report({ok:false,login:true});return;}var rs=findRows();if(!rs.length){if(tries<7){setTimeout(attempt,900);return;}report({ok:false,rows:false,reason:'norows'});return;}var keys=[],via='',pendingCopy=false,idx=0;function finish(){if(keys.length){report({ok:true,keys:keys,via:via||'dom',rows:true});return;}if(pendingCopy){report({clipboardPending:true,rows:true});return;}report({ok:false,rows:true,reason:'nocapture'});}function tryCopy(row,cont){var cp=findBtn(row,COPYRE);if(!cp){cont();return;}armCapture();captured=null;try{cp.click();}catch(e){}setTimeout(function(){var k=captured?fullKeyIn(captured):null;if(k){if(keys.indexOf(k)<0)keys.push(k);via='clipboard';}else if(captured===null){pendingCopy=true;}cont();},600);}function nextRow(){if(idx>=rs.length||keys.length>=10){finish();return;}var row=rs[idx++];var k=fullKeyIn(txt(row));if(k){if(keys.indexOf(k)<0)keys.push(k);via=via||'dom';nextRow();return;}var rv=findBtn(row,REVEAL);if(rv){try{rv.click();}catch(e){}setTimeout(function(){var k2=fullKeyIn(txt(row));if(k2){if(keys.indexOf(k2)<0)keys.push(k2);via=via||'dom';tryCopy(row,nextRow);return;}tryCopy(row,nextRow);},700);return;}tryCopy(row,nextRow);}nextRow();}setTimeout(attempt,400);})";
    // ==COPY-JS-END==

/* v2.3.8 webLogin state: a third off-screen WebView (sharing the login
     * window's CookieManager / DOM storage — never a separate store) that
     * drives a station's login page by itself: clicks the GitHub button,
     * follows the OAuth return, clicks authorize, and captures what the
     * site stored, exactly like the login window's probe does. The moment
     * a human-only step appears (password / 2FA / Turnstile / unknown
     * page / timeout) it stops and reports stage:'human' with a reason —
     * the page side then marks the station 需本人重新登录 and leaves the
     * visible login window as the manual entry. Requests are pumped
     * serially; each terminal result returns via __museWebLoginResult.
     * NOTE: this only runs while the app is open — a fully closed app
     * does nothing; there is no system background service behind it. */
    private WebView webLoginView;
    private final ArrayDeque<String[]> webLoginQueue = new ArrayDeque<String[]>();
    private String webLoginCurrent = null;
    private String webLoginNonce = null;
    private String webLoginOriginHost = "";
    private int webLoginActed = 0;
    private int webLoginWaitCount = 0;
    private String webLoginLastWaitUrl = null;
    private Runnable webLoginEvalTask = null;
    private final ConcurrentHashMap<String, String[]> webLoginPwCreds =
            new ConcurrentHashMap<String, String[]>();

    private void attachWebLoginView() {
        if (webLoginView == null || offscreenHost == null) return;
        try {
            if (webLoginView.getParent() != offscreenHost) {
                if (webLoginView.getParent() instanceof ViewGroup) {
                    ((ViewGroup) webLoginView.getParent()).removeView(webLoginView);
                }
                offscreenHost.addView(webLoginView, new FrameLayout.LayoutParams(
                        FrameLayout.LayoutParams.MATCH_PARENT,
                        FrameLayout.LayoutParams.MATCH_PARENT));
            }
            webLoginView.setVisibility(View.VISIBLE);
            webLoginView.onResume();
        } catch (Exception ignored) {}
    }

    private void detachWebLoginView() {
        if (webLoginView == null) return;
        try { webLoginView.stopLoading(); } catch (Exception ignored) {}
        try { webLoginView.loadUrl("about:blank"); } catch (Exception ignored) {}
        try { webLoginView.onPause(); } catch (Exception ignored) {}
        try {
            if (webLoginView.getParent() instanceof ViewGroup) {
                ((ViewGroup) webLoginView.getParent()).removeView(webLoginView);
            }
        } catch (Exception ignored) {}
    }

    /* Keystore-backed encrypted vault operations are centralized in MirrorNativeKit. */
    private SharedPreferences vaultPrefs() {
        return getSharedPreferences("relay_vault", MODE_PRIVATE);
    }
    private void vaultWrite(String key, String value) {
        MirrorNativeKit.vaultWrite(this, key, value);
    }
    private String vaultRead(String key) {
        return MirrorNativeKit.vaultRead(this, key);
    }
    private void vaultRemove(String key) {
        MirrorNativeKit.vaultRemove(this, key);
    }

    /** Receives stage reports from the off-screen WebView used by webLogin. */
    public class WebLoginSink {
        @JavascriptInterface
        public void report(final String nonce, final String callbackId, final String payload) {
            runOnUiThread(new Runnable() {
                @Override public void run() {
                    if (callbackId == null || nonce == null || !callbackId.equals(webLoginCurrent) || !nonce.equals(webLoginNonce)) return;
                    String stage = "";
                    try { stage = new JSONObject(payload).optString("stage", ""); }
                    catch (Exception ignored) {}
                    if ("done".equals(stage) || "human".equals(stage)) {
                        if (webLoginEvalTask != null) {
                            uiHandler.removeCallbacks(webLoginEvalTask);
                            webLoginEvalTask = null;
                        }
                        try { CookieManager.getInstance().flush(); } catch (Exception ignored) {}
                        webLoginCurrent = null;
                        webLoginNonce = null;
                        deliverWebLoginResult(callbackId, payload);
                        pumpWebLogin();
                        return;
                    }
                    if ("acted".equals(stage)) {
                        webLoginActed++;
                        if (webLoginActed >= 10) {
                            webLoginCurrent = null;
                            webLoginNonce = null;
                            deliverWebLoginResult(callbackId,
                                    "{\"stage\":\"human\",\"reason\":\"stuck\"}");
                            pumpWebLogin();
                            return;
                        }
                        scheduleWebLoginEval(1400);
                        return;
                    }
                    String now = webLoginView != null ? webLoginView.getUrl() : null;
                    if (now != null && now.equals(webLoginLastWaitUrl)) {
                        webLoginWaitCount++;
                        if (webLoginWaitCount >= 3) {
                            webLoginCurrent = null;
                            webLoginNonce = null;
                            deliverWebLoginResult(callbackId,
                                    "{\"stage\":\"human\",\"reason\":\"unknown\"}");
                            pumpWebLogin();
                            return;
                        }
                    } else {
                        webLoginLastWaitUrl = now;
                        webLoginWaitCount = 1;
                    }
                    scheduleWebLoginEval(1400);
                }
            });
        }
    }

    private void deliverWebLoginResult(final String callbackId, final String payload) {
        if (callbackId != null) webLoginPwCreds.remove(callbackId);
        runOnUiThread(new Runnable() {
            @Override public void run() {
                if (webView != null) {
                    webView.evaluateJavascript(
                            "window.__museWebLoginResult && window.__museWebLoginResult("
                                    + JSONObject.quote(callbackId) + ", " + safeJsonObjectPayload(payload) + ")",
                            null);
                }
            }
        });
    }

    private void ensureWebLoginView() {
        if (webLoginView != null) return;
        webLoginView = new WebView(this);
        WebSettings s = webLoginView.getSettings();
        hardenRemoteWebSettings(s);
        s.setUseWideViewPort(true);
        s.setLoadWithOverviewMode(true);
        if (webUa != null && webUa.length() > 0) s.setUserAgentString(webUa);
        CookieManager cm = CookieManager.getInstance();
        cm.setAcceptCookie(true);
        cm.setAcceptThirdPartyCookies(webLoginView, true);
        webLoginView.addJavascriptInterface(new WebLoginSink(), "MuseWebLoginSink");
        webLoginView.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest req) {
                Uri u = req != null ? req.getUrl() : null;
                if (u == null || !MirrorNativeKit.isHttpOrHttpsUrl(u.toString())) return true;
                String cb = webLoginCurrent;
                if (cb != null && webLoginPwCreds.containsKey(cb) && webLoginOriginHost.length() > 0) {
                    String h = MirrorNativeKit.hostOfUrl(u.toString());
                    if (!webLoginOriginHost.equalsIgnoreCase(h)) {
                        return true;
                    }
                }
                return false;
            }
            @Override
            public boolean onRenderProcessGone(WebView v, RenderProcessGoneDetail detail) {
                boolean crashed = Build.VERSION.SDK_INT >= 26 && detail != null && detail.didCrash();
                MirrorNativeKit.appendDiagLogEx(MainActivity.this, "CRASH", "webview-crash", "weblogin", 0,
                        "自动重登离屏 WebView 渲染进程退出 didCrash=" + crashed, true);
                WebView dead = webLoginView;
                webLoginView = null;
                if (dead != null) {
                    try {
                        if (dead.getParent() instanceof ViewGroup) ((ViewGroup) dead.getParent()).removeView(dead);
                        dead.destroy();
                    } catch (Exception ignored) {}
                }
                if (webLoginEvalTask != null) { uiHandler.removeCallbacks(webLoginEvalTask); webLoginEvalTask = null; }
                if (webLoginCurrent != null) {
                    String cbId = webLoginCurrent;
                    webLoginCurrent = null;
                    webLoginNonce = null;
                    deliverWebLoginResult(cbId, "{\"stage\":\"human\",\"reason\":\"unknown\"}");
                    pumpWebLogin();
                }
                return true;
            }
            @Override
            public void onPageFinished(WebView v, String u) {
                if (u == null || u.startsWith("about:")) return;
                if (webLoginCurrent != null) scheduleWebLoginEval(1000);
            }
            private void handleLoginMainError() {
                if (webLoginCurrent != null) {
                    String cbId = webLoginCurrent;
                    webLoginCurrent = null;
                    webLoginNonce = null;
                    if (webLoginEvalTask != null) uiHandler.removeCallbacks(webLoginEvalTask);
                    webLoginPwCreds.remove(cbId);
                    MirrorNativeKit.appendDiagLogEx(MainActivity.this, "ERR", "weblogin", webLoginOriginHost, 0, "自动重登离屏页加载失败", false);
                    deliverWebLoginResult(cbId, "{\"stage\":\"human\",\"reason\":\"unknown\"}");
                    pumpWebLogin();
                }
            }
            @Override
            public void onReceivedError(WebView v, WebResourceRequest req, WebResourceError err) {
                if (req != null && !req.isForMainFrame()) return;
                handleLoginMainError();
            }
            @Override
            public void onReceivedError(WebView v, int code, String desc, String failUrl) {
                if (Build.VERSION.SDK_INT >= 23) return;
                handleLoginMainError();
            }
        });
    }

    private void scheduleWebLoginEval(long delayMs) {
        if (webLoginEvalTask != null) uiHandler.removeCallbacks(webLoginEvalTask);
        final String cbId = webLoginCurrent;
        final String nonce = webLoginNonce;
        if (cbId == null || nonce == null) return;
        webLoginEvalTask = new Runnable() {
            @Override public void run() {
                if (!cbId.equals(webLoginCurrent) || webLoginView == null) return;
                try {
                    String[] pwc = webLoginPwCreds.get(cbId);
                    String curUrl = webLoginView.getUrl();
                    if (pwc != null) {
                        String curHost = MirrorNativeKit.hostOfUrl(curUrl);
                        if (!MirrorNativeKit.isHttpOrHttpsUrl(curUrl)
                                || webLoginOriginHost.length() == 0
                                || !webLoginOriginHost.equalsIgnoreCase(curHost)) {
                            webLoginCurrent = null;
                            webLoginNonce = null;
                            MirrorNativeKit.appendDiagLogEx(MainActivity.this, "WARN", "weblogin", webLoginOriginHost, 0,
                                    "已拦截密码自动登录跨站跳转至 " + curHost, false);
                            deliverWebLoginResult(cbId, "{\"stage\":\"human\",\"reason\":\"redirect\"}");
                            pumpWebLogin();
                            return;
                        }
                        String callJs = LOGIN_PW_JS + "("
                                + JSONObject.quote(nonce) + ","
                                + JSONObject.quote(cbId) + ","
                                + JSONObject.quote(webLoginOriginHost) + ","
                                + JSONObject.quote(pwc[0]) + ","
                                + JSONObject.quote(pwc[1]) + ")";
                        webLoginView.evaluateJavascript(callJs, null);
                    } else {
                        String callJs = LOGIN_JS + "("
                                + JSONObject.quote(nonce) + ","
                                + JSONObject.quote(cbId) + ","
                                + JSONObject.quote(webLoginOriginHost) + ")";
                        webLoginView.evaluateJavascript(callJs, null);
                    }
                } catch (Exception e) {
                    webLoginCurrent = null;
                    webLoginNonce = null;
                    deliverWebLoginResult(cbId,
                            "{\"stage\":\"human\",\"reason\":\"unknown\"}");
                    pumpWebLogin();
                }
            }
        };
        uiHandler.postDelayed(webLoginEvalTask, delayMs);
    }

    private void pumpWebLogin() {
        if (webLoginCurrent != null) return;
        final String[] req = webLoginQueue.poll();
        if (req == null) {
            detachWebLoginView();
            return;
        }
        ensureWebLoginView();
        webLoginCurrent = req[1];
        webLoginNonce = genNonce();
        webLoginActed = 0;
        webLoginWaitCount = 0;
        webLoginLastWaitUrl = null;
        webLoginOriginHost = MirrorNativeKit.hostOfUrl(req[0]);
        final String cbId = req[1];
        if (req.length > 2 && req[2] != null) {
            if (!VAULT_PW_KEY_RE.matcher(req[2]).matches()) {
                webLoginCurrent = null;
                webLoginNonce = null;
                deliverWebLoginResult(cbId, "{\"stage\":\"human\",\"reason\":\"password\"}");
                pumpWebLogin();
                return;
            }
            String ent = vaultRead(req[2]);
            String u = null, p = null;
            if (ent != null) {
                try {
                    JSONObject o = new JSONObject(ent);
                    u = o.optString("u", "");
                    p = o.optString("p", "");
                } catch (Exception ignored) {}
            }
            if (u == null || u.length() == 0 || p == null || p.length() == 0) {
                webLoginCurrent = null;
                webLoginNonce = null;
                deliverWebLoginResult(cbId,
                        "{\"stage\":\"human\",\"reason\":\"password\"}");
                pumpWebLogin();
                return;
            }
            webLoginPwCreds.put(cbId, new String[]{u, p});
        }
        attachWebLoginView();
        try {
            webLoginView.loadUrl(req[0]);
        } catch (Exception e) {
            webLoginCurrent = null;
            webLoginNonce = null;
            deliverWebLoginResult(cbId, "{\"stage\":\"human\",\"reason\":\"unknown\"}");
            pumpWebLogin();
            return;
        }
        uiHandler.postDelayed(new Runnable() {
            @Override public void run() {
                if (cbId.equals(webLoginCurrent)) {
                    if (webLoginEvalTask != null) { uiHandler.removeCallbacks(webLoginEvalTask); webLoginEvalTask = null; }
                    webLoginCurrent = null;
                    webLoginNonce = null;
                    if (webLoginView != null) { try { webLoginView.stopLoading(); } catch (Exception ignored) {} }
                    MirrorNativeKit.appendDiagLogEx(MainActivity.this, "WARN", "weblogin", webLoginOriginHost, 0, "自动重登离屏流程超时", false);
                    deliverWebLoginResult(cbId,
                            "{\"stage\":\"human\",\"reason\":\"timeout\"}");
                    pumpWebLogin();
                }
            }
        }, webLoginPwCreds.containsKey(cbId) ? 80000 : 70000);
    }

    // ==LOGIN-JS-BEGIN==
    private static final String LOGIN_JS =
            "(function(__NONCE__,CB,OH){if(window.__JZ_WL_RUN__===CB)return;window.__JZ_WL_RUN__=CB;var MAX=28;var done=false;"
            + "function report(o){if(done)return;done=true;window.__JZ_WL_RUN__='';try{MuseWebLoginSink.report(__NONCE__,CB,JSON.stringify(o||{}));}catch(e){}}"
            + "if(!window.__WL_OPEN__){window.__WL_OPEN__=1;try{var _wo=window.open;window.open=function(u){if(u&&typeof u==='string'&&!/^javascript:/i.test(u)){location.href=u;return window;}return _wo?_wo.apply(this,arguments):null;};}catch(e){}}"
            + "function vis(el){if(!el||el.nodeType!==1)return false;var p=el;while(p&&p.nodeType===1){if(p.hidden||p.getAttribute('aria-hidden')==='true')return false;try{var s=getComputedStyle(p);if(s.display==='none'||s.visibility==='hidden'||s.opacity==='0')return false;}catch(e){}if(p.tagName==='BODY')break;p=p.parentElement;}if(window.innerWidth>40){var r=el.getClientRects();if(!r||!r.length)return false;}return true;}"
            + "function txt(el){var t=el&&(el.innerText||el.textContent||el.value)||'';return String(t).replace(/\\s+/g,' ').trim();}"
            + "function cfDone(){var rs=document.querySelectorAll('input[name*=turnstile],textarea[name*=turnstile],input[name*=captcha-response],textarea[name*=captcha-response]');for(var i=0;i<rs.length;i++){if(String(rs[i].value||'').trim().length>=10)return true;}return false;}"
            + "function challenge(){var b=(document.body&&document.body.innerText)||'';var bt=/请验证您是真人|请完成验证|人机验证|Verify you are human|Checking your browser/i.test(b);if(cfDone()&&!bt)return false;var cf=document.querySelector(\"iframe[src*='challenges.cloudflare.com'],iframe[src*='turnstile'],.cf-turnstile,[data-sitekey]\");if(cf&&vis(cf))return true;var ifs=document.querySelectorAll('iframe');for(var ci=0;ci<ifs.length;ci++){var cs=(ifs[ci].getAttribute('src')||'').toLowerCase();if(vis(ifs[ci])&&(cs.indexOf('captcha')>=0||cs.indexOf('recaptcha')>=0||cs.indexOf('hcaptcha')>=0||cs.indexOf('turnstile')>=0||cs.indexOf('challenges.cloudflare')>=0))return true;}return bt;}"
            + "function findBtn(re,notRe){var els=document.querySelectorAll('button,a,[role=button],input[type=button],input[type=submit]');for(var i=0;i<els.length;i++){var el=els[i];if(!vis(el)||el.disabled)continue;var t=txt(el);if(!t||t.length>60)continue;if(re.test(t)&&!(notRe&&notRe.test(t)))return el;}return null;}"
            + "function tickAgree(){var cbs=document.querySelectorAll('input[type=checkbox]');for(var i=0;i<cbs.length;i++){var c=cbs[i];if(c.checked||c.disabled)continue;var lb=txt(c.parentElement)||'';if(/同意|协议|条款|agree|terms|privacy/i.test(lb)){try{c.click();}catch(e){}}}}"
            + "var GH_PATH=/12 0C5\\.37|8 0C3\\.58|12 \\.297|12 2C6\\.477|12 0c-6\\.626|12 1\\.27|12 2\\.247|511\\.6 76\\.3|165\\.9 397\\.4|M15 22v-4a4\\.8|M9 19c-5 1\\.5|12 0\\.297/;"
            + "function findGh(){var b=findBtn(/github/i,null);if(b)return b;var els=document.querySelectorAll('button,a,[role=button],[class*=github i],[class*=oauth i],[aria-label*=github i],[title*=github i]');for(var i=0;i<els.length;i++){var el=els[i];if(!vis(el)||el.disabled)continue;var meta=(el.getAttribute('href')||'')+' '+(el.getAttribute('aria-label')||'')+' '+(el.getAttribute('title')||'')+' '+(typeof el.className==='string'?el.className:'')+' '+(el.id||'');if(/github/i.test(meta))return el;var ih=(el.innerHTML||'');if(ih.length<5000&&(/github/i.test(ih)||GH_PATH.test(ih)))return el;}var ic=document.querySelector('[class*=github i],[aria-label*=github i],img[alt*=github i],img[src*=github i]');if(ic&&vis(ic)){return (ic.closest&&ic.closest('button,a,[role=button]'))||ic;}return null;}"
            + "function ls(k){try{return localStorage.getItem(k)||'';}catch(e){return '';}}"
            + "function scanCapture(){var S={token:ls('auth_token'),refresh:ls('refresh_token'),userRaw:'',userId:'',bearer:''};var keys=['auth_user','user'];try{for(var i=0;i<localStorage.length;i++){var k=localStorage.key(i);if(k&&keys.indexOf(k)<0)keys.push(k);}}catch(e){}for(var j=0;j<keys.length;j++){var v=ls(keys[j]);if(!v)continue;var o=null;try{o=JSON.parse(v);}catch(e){}if(o&&typeof o==='object'){if(!S.userId&&o.id!==undefined&&o.id!==null&&o.id!==''&&String(o.id)!=='-1'&&(keys[j]==='auth_user'||keys[j]==='user'||o.username!==undefined||o.email!==undefined||o.quota!==undefined||o.balance!==undefined)){S.userId=String(o.id);S.userRaw=v;}var tk=o.token||o.access_token||'';if(tk&&!S.bearer)S.bearer=String(tk);}}if(!S.userRaw)S.userRaw=ls('auth_user')||ls('user');S.bearer=S.token||ls('access_token')||ls('token')||S.bearer||'';return S;}"
            + "var apiOauthTried=0;"
            + "function tryApiOAuth(){if(apiOauthTried||window.__WL_OAUTH_GO__)return false;apiOauthTried=1;window.__WL_OAUTH_GO__=1;fetch('/api/status',{credentials:'include'}).then(function(r){return r.json();}).then(function(sj){var d=sj&&sj.data;if(!d||!d.github_oauth||!d.github_client_id){window.__WL_OAUTH_GO__=0;return;}var cid=d.github_client_id;return fetch('/api/oauth/state',{credentials:'include'}).then(function(r2){return r2.json();}).then(function(stj){var st=stj&&stj.data;if(!st){window.__WL_OAUTH_GO__=0;return;}try{sessionStorage.setItem('__wl_oauth_'+CB,'1');}catch(e){}window.__WL_ACT_AT__=Date.now();location.href='https://github.com/login/oauth/authorize?client_id='+encodeURIComponent(cid)+'&state='+encodeURIComponent(st)+'&scope=user:email';report({stage:'acted',what:'github-api'});});}).catch(function(){window.__WL_OAUTH_GO__=0;});return true;}"
            + "var vBusy=0,vState=0,vUser=null,vHits=[],vVia='cookie';"
            + "function fg(p,hd){return fetch(p,{credentials:'include',headers:hd}).then(function(r){return r.text().then(function(t){return{path:p.split('?')[0],status:r.status,body:(r.status>=200&&r.status<300)?t.slice(0,20000):''};});}).catch(function(){return{path:p.split('?')[0],status:0,body:''};});}"
            + "function okNewApi(x,u,hd,via){vUser=u;vVia=via;var hd2=Object.assign({},hd);if(u.id!=null&&!hd2['New-Api-User']){hd2['New-Api-User']=String(u.id);hd2['Veloera-User']=String(u.id);}var t0=new Date();t0.setHours(0,0,0,0);var ds=Math.floor(t0.getTime()/1000),ns=Math.floor(Date.now()/1000);return Promise.all([fg('/api/status',hd2),fg('/api/log/self/stat?type=2&start_timestamp='+ds+'&end_timestamp='+ns,hd2)]).then(function(ex){vHits=[x];for(var i=0;i<ex.length;i++)if(ex[i]&&ex[i].status>=200&&ex[i].status<300&&ex[i].body)vHits.push(ex[i]);vState=1;vBusy=0;});}"
            + "function parseNewApiU(body){var j=null;try{j=JSON.parse(body||'');}catch(e){}return (j&&j.success!==false&&j.data&&typeof j.data==='object'&&(j.data.id!=null||j.data.username||j.data.email))?j.data:null;}"
            + "function verifyOnHome(S){if(vBusy)return;vBusy=1;var hdC={};if(S.userId){hdC['New-Api-User']=S.userId;hdC['Veloera-User']=S.userId;}function tryCookieRefresh(){return fetch('/api/user/auth/refresh',{method:'POST',credentials:'include',headers:hdC}).then(function(rr){return rr.text().then(function(rt){var rj=null;try{rj=JSON.parse(rt||'');}catch(e){}var bd=(rj&&rj.data&&typeof rj.data==='object')?rj.data:rj;if(rr.status>=200&&rr.status<300&&bd&&typeof bd.access_token==='string'&&bd.access_token){var hd3=Object.assign({},hdC,{'Authorization':'Bearer '+bd.access_token});return fg('/api/user/self',hd3).then(function(xs){var us=(xs.status>=200&&xs.status<300?parseNewApiU(xs.body):null)||(bd.user&&typeof bd.user==='object'?bd.user:null);if(us&&(us.id!=null||us.username||us.email)){vUser=us;vVia='cookie';if(xs.status>=200&&xs.status<300&&xs.body)vHits=[xs];vState=1;vBusy=0;return;}vState=-1;vBusy=0;});}vState=-1;vBusy=0;});}).catch(function(){vState=-1;vBusy=0;});}fg('/api/user/self',hdC).then(function(x){var u=x.status>=200&&x.status<300?parseNewApiU(x.body):null;if(u)return okNewApi(x,u,hdC,'cookie');if(S.bearer){var sh={'Authorization':'Bearer '+S.bearer};var hdB=Object.assign({},hdC,sh);return fg('/api/user/self',hdB).then(function(xb){var ub=xb.status>=200&&xb.status<300?parseNewApiU(xb.body):null;if(ub)return okNewApi(xb,ub,hdB,'bearer');return fg('/api/v1/auth/me',sh).then(function(x2){var j2=null;try{j2=JSON.parse(x2.body||'');}catch(e){}var u2=(j2&&j2.data&&typeof j2.data==='object')?j2.data:j2;if(x2.status>=200&&x2.status<300&&u2&&(u2.id!=null||u2.email||u2.balance!=null)){vUser=u2;vVia='bearer';return fg('/api/v1/usage/dashboard/stats',sh).then(function(x3){vHits=[x2];if(x3&&x3.status>=200&&x3.status<300&&x3.body)vHits.push(x3);vState=1;vBusy=0;});}return fg('/api/user/info',sh).then(function(xv){var jv=null;try{jv=JSON.parse(xv.body||'');}catch(e){}var uv=(jv&&jv.code===0&&jv.data&&typeof jv.data==='object')?jv.data:null;if(xv.status>=200&&xv.status<300&&uv&&(uv.id!=null||uv.email||uv.username||uv.basicBalance!=null)){vUser=uv;vVia='bearer';vHits=[xv];vState=1;vBusy=0;return;}if(S.token&&S.token.length>=10&&(S.userId||S.refresh)){vVia='bearer';vState=1;vBusy=0;return;}return tryCookieRefresh();});});});}return tryCookieRefresh();}).catch(function(){vState=-1;vBusy=0;});}"
            + "var LOGINPATH=/\\/(login|sign-?in|register|oauth|auth\\/)/i;"
            + "function isLoginLoc(){return LOGINPATH.test((location.pathname||'')+' '+(location.hash||''));}"
            + "var steps=0,chWait=0,landedUrl='',landedSteps=0,homeGoLogin=0,vRetries=0;"
            + "function step(){if(done)return;steps++;if(challenge()){if(chWait<15){chWait++;setTimeout(step,900);return;}report({stage:'human',reason:'challenge'});return;}var host=(location.hostname||'').toLowerCase();var pth=location.pathname||'';if(host==='github.com'||/\\.github\\.com$/.test(host)){if(document.querySelector('input[type=password]')){report({stage:'human',reason:'github-password'});return;}if(document.querySelector('input[autocomplete=one-time-code],input[name*=otp],input[id*=otp],input[name*=totp]')){report({stage:'human',reason:'github-2fa'});return;}if(/verified-device|device-verification|two-factor|sessions\\/webauthn/i.test(pth)){report({stage:'human',reason:'github-device'});return;}if(window.__WL_AUTH_AT__&&Date.now()-window.__WL_AUTH_AT__<12000){if(steps<MAX){setTimeout(step,500);return;}report({stage:'wait'});return;}var az=document.querySelector('button#js-oauth-authorize-btn,button[name=authorize],input[name=authorize]');if(!az||!vis(az))az=findBtn(/authorize|授权|允许/i,null);if(az){if(az.disabled){if(steps<MAX){setTimeout(step,600);return;}}window.__WL_AUTH_AT__=Date.now();try{az.click();}catch(e){}report({stage:'acted',what:'authorize'});return;}if(steps<MAX){setTimeout(step,500);return;}report({stage:'wait'});return;}if(OH&&host===OH.toLowerCase()&&/\\/(oauth|auth\\/)/i.test(pth+' '+(location.hash||''))){try{sessionStorage.setItem('__wl_oauth_'+CB,'1');}catch(e){}if(steps<MAX){setTimeout(step,500);return;}report({stage:'wait'});return;}if(OH&&host===OH.toLowerCase()&&!isLoginLoc()){if(landedUrl!==location.href){landedUrl=location.href;landedSteps=0;vState=0;vUser=null;vHits=[];vRetries=0;}landedSteps++;var S=scanCapture();if(vState===1){var uid=S.userId||(vUser&&vUser.id!=null?String(vUser.id):'');var ur=S.userRaw||(vUser?JSON.stringify(vUser):'');var oa=0;try{oa=sessionStorage.getItem('__wl_oauth_'+CB)==='1'?1:0;}catch(e){}report({stage:'done',verified:true,oauth:!!oa,via:vVia,token:S.token,refresh:S.refresh,user:ur,userId:uid,bearer:S.bearer,hits:vHits});return;}if(vState===0&&landedSteps>=1){verifyOnHome(S);}if(vState===-1){if(vRetries<5){vRetries++;vState=0;if(steps<MAX){setTimeout(step,1000);return;}}if(!homeGoLogin){homeGoLogin=1;var glk='__wl_gl_'+CB,glc=0;try{glc=parseInt(sessionStorage.getItem(glk)||'0',10)||0;sessionStorage.setItem(glk,String(glc+1));}catch(e){}if(glc>=2){report({stage:'human',reason:'oauth-fail'});return;}if(glc===1){try{localStorage.clear();}catch(e){}}location.href='/login';report({stage:'acted',what:'goto-login'});return;}if(steps>=12){report({stage:'human',reason:'oauth-fail'});return;}}if(steps<MAX){setTimeout(step,500);return;}report({stage:'wait'});return;}if(window.__WL_ACT_AT__&&Date.now()-window.__WL_ACT_AT__<3500){if(steps<MAX){setTimeout(step,500);return;}report({stage:'wait'});return;}tickAgree();if(OH&&host===OH.toLowerCase()&&window.__WL_GH_CLICKED__&&!apiOauthTried){tryApiOAuth();if(steps<MAX){setTimeout(step,700);return;}report({stage:'wait'});return;}var gh=findGh();if(gh&&!window.__WL_GH_CLICKED__){window.__WL_GH_CLICKED__=1;window.__WL_ACT_AT__=Date.now();try{sessionStorage.setItem('__wl_oauth_'+CB,'1');}catch(e){}try{gh.click();}catch(e){}report({stage:'acted',what:'github'});return;}if(OH&&host===OH.toLowerCase()&&steps>=2&&!apiOauthTried){tryApiOAuth();}var pw=document.querySelector('input[type=password]');var un=document.querySelector('input[autocomplete=username],input[type=email],input[name*=user],input[name*=email]');var lb=findBtn(/登录|登入|sign\\s?in|log\\s?in/i,/github/i);if(lb&&(!pw||pw.value)&&(!un||!vis(un)||un.value)){window.__WL_ACT_AT__=Date.now();try{lb.click();}catch(e){}report({stage:'acted',what:'form'});return;}if(pw&&!pw.value&&!window.__WL_OAUTH_GO__&&steps>=5){report({stage:'human',reason:'password'});return;}if(steps<MAX){setTimeout(step,500);return;}report({stage:'wait'});}setTimeout(step,200);})";
    // ==LOGIN-JS-END==

    // ==LOGIN-PW-JS-BEGIN==
    private static final String LOGIN_PW_JS =
            "(function(__NONCE__,CB,OH,U,P){if(window.__JZ_PW_RUN__===CB)return;window.__JZ_PW_RUN__=CB;var MAX=32;var done=false;"
            + "function report(o){if(done)return;done=true;window.__JZ_PW_RUN__='';try{MuseWebLoginSink.report(__NONCE__,CB,JSON.stringify(o||{}));}catch(e){}}"
            + "function vis(el){if(!el||el.nodeType!==1)return false;var p=el;while(p&&p.nodeType===1){if(p.hidden||p.getAttribute('aria-hidden')==='true')return false;try{var s=getComputedStyle(p);if(s.display==='none'||s.visibility==='hidden'||s.opacity==='0')return false;}catch(e){}if(p.tagName==='BODY')break;p=p.parentElement;}if(window.innerWidth>40){var r=el.getClientRects();if(!r||!r.length)return false;}return true;}"
            + "function txt(el){var t=el&&(el.innerText||el.textContent||el.value)||'';return String(t).replace(/\\s+/g,' ').trim();}"
            + "function cfDone(){var rs=document.querySelectorAll('input[name*=turnstile],textarea[name*=turnstile],input[name*=captcha-response],textarea[name*=captcha-response]');for(var i=0;i<rs.length;i++){if(String(rs[i].value||'').trim().length>=10)return true;}return false;}"
            + "function challenge(){var b=(document.body&&document.body.innerText)||'';var bt=/请验证您是真人|请完成验证|人机验证|Verify you are human|Checking your browser/i.test(b);if(cfDone()&&!bt)return false;var cf=document.querySelector(\"iframe[src*='challenges.cloudflare.com'],iframe[src*='turnstile'],.cf-turnstile,[data-sitekey]\");if(cf&&vis(cf))return true;var ifs=document.getElementsByTagName('iframe');for(var ci=0;ci<ifs.length;ci++){var cs=(ifs[ci].getAttribute('src')||'').toLowerCase();if(vis(ifs[ci])&&(cs.indexOf('captcha')>=0||cs.indexOf('recaptcha')>=0||cs.indexOf('hcaptcha')>=0||cs.indexOf('turnstile')>=0||cs.indexOf('challenges.cloudflare')>=0))return true;}return bt;}"
            + "var BAD_LOGIN_BTN=/github|google|linux|oidc|wechat|微信|qq|注册|register|sign\\s?up|忘记|forgot|找回|重置|reset/i;"
            + "function findSubmitBtn(pwEl){var root=(pwEl&&pwEl.form)||document;var sub=root.querySelectorAll('button[type=submit],input[type=submit]');for(var s=0;s<sub.length;s++){if(vis(sub[s])&&!sub[s].disabled&&!BAD_LOGIN_BTN.test(txt(sub[s])))return sub[s];}var els=root.querySelectorAll('button,a,[role=button],input[type=button],input[type=submit]');for(var i=0;i<els.length;i++){var el=els[i];if(!vis(el)||el.disabled)continue;var t=txt(el);if(!t||t.length>40)continue;if(/登录|登入|sign\\s?in|log\\s?in|submit/i.test(t)&&!BAD_LOGIN_BTN.test(t))return el;}if(root!==document){var all=document.querySelectorAll('button,input[type=submit],[role=button]');for(var j=0;j<all.length;j++){var e2=all[j];if(!vis(e2)||e2.disabled)continue;var t2=txt(e2);if(!t2||t2.length>40)continue;if(/^(登录|登入|立即登录|sign\\s?in|log\\s?in|submit)$/i.test(t2)&&!BAD_LOGIN_BTN.test(t2))return e2;}}return null;}"
            + "function findVisPw(){var pws=document.querySelectorAll('input[type=password]');for(var i=0;i<pws.length;i++){if(vis(pws[i])&&!pws[i].disabled&&!pws[i].readOnly)return pws[i];}return null;}"
            + "function findVisUser(pwEl){var sels='input[autocomplete=username],input[autocomplete=email],input[type=email],input[name*=user i],input[name*=email i],input[name*=account i],input[id*=user i],input[id*=email i],input[id*=account i]';var root=(pwEl&&pwEl.form)||document;var cands=root.querySelectorAll(sels);for(var i=0;i<cands.length;i++){if(vis(cands[i])&&!cands[i].disabled&&!cands[i].readOnly)return cands[i];}var texts=root.querySelectorAll('input[type=text],input:not([type])');for(var j=0;j<texts.length;j++){var el=texts[j];if(!vis(el)||el.disabled||el.readOnly)continue;var ph=String(el.getAttribute('placeholder')||'')+' '+String(el.getAttribute('aria-label')||'');if(/邮箱|用户|账号|帐号|手机|email|user|account/i.test(ph))return el;}if(pwEl&&pwEl.form){var ins=pwEl.form.querySelectorAll('input');for(var k=0;k<ins.length;k++){if(ins[k]===pwEl)break;var tp=(ins[k].type||'text').toLowerCase();if((tp==='text'||tp==='email'||tp==='tel')&&vis(ins[k])&&!ins[k].disabled)return ins[k];}}if(root!==document){var g=document.querySelectorAll(sels);for(var m=0;m<g.length;m++){if(vis(g[m])&&!g[m].disabled&&!g[m].readOnly)return g[m];}}return null;}"
            + "function tickAgree(){var cbs=document.querySelectorAll('input[type=checkbox]');for(var i=0;i<cbs.length;i++){var c=cbs[i];if(c.checked||c.disabled)continue;var lb=txt(c.parentElement)||'';if(/同意|协议|条款|agree|terms|privacy/i.test(lb)){try{c.click();}catch(e){}}}}"
            + "function ls(k){try{return localStorage.getItem(k)||'';}catch(e){return '';}}"
            + "function scanCapture(){var S={token:ls('auth_token'),refresh:ls('refresh_token'),userRaw:'',userId:'',bearer:''};var keys=['auth_user','user'];try{for(var i=0;i<localStorage.length;i++){var k=localStorage.key(i);if(k&&keys.indexOf(k)<0)keys.push(k);}}catch(e){}for(var j=0;j<keys.length;j++){var v=ls(keys[j]);if(!v)continue;var o=null;try{o=JSON.parse(v);}catch(e){}if(o&&typeof o==='object'){if(!S.userId&&o.id!==undefined&&o.id!==null&&o.id!==''&&String(o.id)!=='-1'&&(keys[j]==='auth_user'||keys[j]==='user'||o.username!==undefined||o.email!==undefined||o.quota!==undefined||o.balance!==undefined)){S.userId=String(o.id);S.userRaw=v;}var tk=o.token||o.access_token||'';if(tk&&!S.bearer)S.bearer=String(tk);}}if(!S.userRaw)S.userRaw=ls('auth_user')||ls('user');S.bearer=S.token||ls('access_token')||ls('token')||S.bearer||'';return S;}"
            + "function setVal(el,v){try{el.focus();}catch(e){}try{var proto=el.constructor&&el.constructor.prototype;var d=proto&&Object.getOwnPropertyDescriptor(proto,'value');if(d&&d.set)d.set.call(el,v);else el.value=v;el.dispatchEvent(new Event('input',{bubbles:true}));el.dispatchEvent(new Event('change',{bubbles:true}));}catch(e){try{el.value=v;}catch(e2){}}}"
            + "function subCount(){try{return parseInt(sessionStorage.getItem('__pwSubCnt_'+CB)||'0',10)||0;}catch(e){return 0;}}"
            + "function markSub(){try{sessionStorage.setItem('__pwSubCnt_'+CB,String(subCount()+1));sessionStorage.setItem('__pwSubAt_'+CB,String(Date.now()));}catch(e){}}"
            + "function lastSubAt(){try{return parseInt(sessionStorage.getItem('__pwSubAt_'+CB)||'0',10)||0;}catch(e){return 0;}}"
            + "var vBusy=0,vState=0,vUser=null,vHits=[],vVia='cookie';"
            + "function fg(p,hd){return fetch(p,{credentials:'include',headers:hd}).then(function(r){return r.text().then(function(t){return{path:p.split('?')[0],status:r.status,body:(r.status>=200&&r.status<300)?t.slice(0,20000):''};});}).catch(function(){return{path:p.split('?')[0],status:0,body:''};});}"
            + "function okNewApi(x,u,hd,via){vUser=u;vVia=via;var hd2=Object.assign({},hd);if(u.id!=null&&!hd2['New-Api-User']){hd2['New-Api-User']=String(u.id);hd2['Veloera-User']=String(u.id);}var t0=new Date();t0.setHours(0,0,0,0);var ds=Math.floor(t0.getTime()/1000),ns=Math.floor(Date.now()/1000);return Promise.all([fg('/api/status',hd2),fg('/api/log/self/stat?type=2&start_timestamp='+ds+'&end_timestamp='+ns,hd2)]).then(function(ex){vHits=[x];for(var i=0;i<ex.length;i++)if(ex[i]&&ex[i].status>=200&&ex[i].status<300&&ex[i].body)vHits.push(ex[i]);vState=1;vBusy=0;});}"
            + "function parseNewApiU(body){var j=null;try{j=JSON.parse(body||'');}catch(e){}return (j&&j.success!==false&&j.data&&typeof j.data==='object'&&(j.data.id!=null||j.data.username||j.data.email))?j.data:null;}"
            + "function verifyOnHome(S){if(vBusy)return;vBusy=1;var hdC={};if(S.userId){hdC['New-Api-User']=S.userId;hdC['Veloera-User']=S.userId;}function tryCookieRefresh(){return fetch('/api/user/auth/refresh',{method:'POST',credentials:'include',headers:hdC}).then(function(rr){return rr.text().then(function(rt){var rj=null;try{rj=JSON.parse(rt||'');}catch(e){}var bd=(rj&&rj.data&&typeof rj.data==='object')?rj.data:rj;if(rr.status>=200&&rr.status<300&&bd&&typeof bd.access_token==='string'&&bd.access_token){var hd3=Object.assign({},hdC,{'Authorization':'Bearer '+bd.access_token});return fg('/api/user/self',hd3).then(function(xs){var us=(xs.status>=200&&xs.status<300?parseNewApiU(xs.body):null)||(bd.user&&typeof bd.user==='object'?bd.user:null);if(us&&(us.id!=null||us.username||us.email)){vUser=us;vVia='cookie';if(xs.status>=200&&xs.status<300&&xs.body)vHits=[xs];vState=1;vBusy=0;return;}vState=-1;vBusy=0;});}vState=-1;vBusy=0;});}).catch(function(){vState=-1;vBusy=0;});}fg('/api/user/self',hdC).then(function(x){var u=x.status>=200&&x.status<300?parseNewApiU(x.body):null;if(u)return okNewApi(x,u,hdC,'cookie');if(S.bearer){var sh={'Authorization':'Bearer '+S.bearer};var hdB=Object.assign({},hdC,sh);return fg('/api/user/self',hdB).then(function(xb){var ub=xb.status>=200&&xb.status<300?parseNewApiU(xb.body):null;if(ub)return okNewApi(xb,ub,hdB,'bearer');return fg('/api/v1/auth/me',sh).then(function(x2){var j2=null;try{j2=JSON.parse(x2.body||'');}catch(e){}var u2=(j2&&j2.data&&typeof j2.data==='object')?j2.data:j2;if(x2.status>=200&&x2.status<300&&u2&&(u2.id!=null||u2.email||u2.balance!=null)){vUser=u2;vVia='bearer';return fg('/api/v1/usage/dashboard/stats',sh).then(function(x3){vHits=[x2];if(x3&&x3.status>=200&&x3.status<300&&x3.body)vHits.push(x3);vState=1;vBusy=0;});}return fg('/api/user/info',sh).then(function(xv){var jv=null;try{jv=JSON.parse(xv.body||'');}catch(e){}var uv=(jv&&jv.code===0&&jv.data&&typeof jv.data==='object')?jv.data:null;if(xv.status>=200&&xv.status<300&&uv&&(uv.id!=null||uv.email||uv.username||uv.basicBalance!=null)){vUser=uv;vVia='bearer';vHits=[xv];vState=1;vBusy=0;return;}if(S.token&&S.token.length>=10&&(S.userId||S.refresh)){vVia='bearer';vState=1;vBusy=0;return;}return tryCookieRefresh();});});});}return tryCookieRefresh();}).catch(function(){vState=-1;vBusy=0;});}"
            + "var LOGINPATH=/\\/(login|sign-?in|register|oauth|auth\\/)/i;"
            + "function isLoginLoc(){return LOGINPATH.test((location.pathname||'')+' '+(location.hash||''));}"
            + "var steps=0,chWait=0,landedUrl='',landedSteps=0,homeGoLogin=0,vRetries=0,submitting=0;"
            + "function step(){if(done)return;steps++;var host=(location.hostname||'').toLowerCase();if(!OH||host!==OH.toLowerCase()){report({stage:'human',reason:'redirect'});return;}if(challenge()){if(chWait<14){chWait++;setTimeout(step,900);return;}report({stage:'human',reason:'challenge'});return;}if(!isLoginLoc()){if(landedUrl!==location.href){landedUrl=location.href;landedSteps=0;vState=0;vUser=null;vHits=[];vRetries=0;}landedSteps++;var S=scanCapture();if(vState===1){var uid=S.userId||(vUser&&vUser.id!=null?String(vUser.id):'');var ur=S.userRaw||(vUser?JSON.stringify(vUser):'');report({stage:'done',verified:true,via:vVia,token:S.token,refresh:S.refresh,user:ur,userId:uid,bearer:S.bearer,hits:vHits});return;}if(vState===0&&landedSteps>=1){verifyOnHome(S);}if(vState===-1){if(vRetries<5){vRetries++;vState=0;if(steps<MAX){setTimeout(step,1000);return;}}if(!homeGoLogin){homeGoLogin=1;var glk='__pw_gl_'+CB,glc=0;try{glc=parseInt(sessionStorage.getItem(glk)||'0',10)||0;sessionStorage.setItem(glk,String(glc+1));}catch(e){}if(glc>=2){report({stage:'human',reason:'password'});return;}if(glc===1){try{localStorage.clear();}catch(e){}}location.href='/login';report({stage:'acted',what:'goto-login'});return;}if(steps>=12){report({stage:'human',reason:'password'});return;}}if(steps<MAX){setTimeout(step,500);return;}report({stage:'wait'});return;}tickAgree();var pw=findVisPw();var un=findVisUser(pw);if(pw&&!submitting){var sc=subCount(),lat=lastSubAt();if(sc>=2&&Date.now()-lat>3500){report({stage:'human',reason:'password'});return;}if(sc===0||(Date.now()-lat>=4500&&sc<2)){if(P){submitting=1;if(un&&U&&un.value!==U)setVal(un,U);if(pw.value!==P)setVal(pw,P);markSub();setTimeout(function(){submitting=0;if(done)return;var lb=findSubmitBtn(pw);if(lb){try{lb.click();}catch(e){}}else if(pw.form){try{if(pw.form.requestSubmit)pw.form.requestSubmit();else pw.form.submit();}catch(e){}}report({stage:'acted',what:'pwform'});},260);return;}}if(steps>=14){report({stage:'human',reason:'password'});return;}}if(steps<MAX){setTimeout(step,550);return;}report({stage:'wait'});}setTimeout(step,220);})";
    // ==LOGIN-PW-JS-END==

    /** JS bridge: page buttons call AndroidBridge.showTip(...) -> native Toast. */
    public class Bridge {
        @JavascriptInterface
        public void showTip(final String msg) {
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    Toast.makeText(MainActivity.this, msg, Toast.LENGTH_SHORT).show();
                }
            });
        }
    }

    /**
     * v2.1 data bridge (exposed to the page as "MuseBridge"):
     *  - httpFetch: async HTTP via HttpURLConnection on a worker pool, so the
     *    page can call station APIs without CORS limits. The result is pushed
     *    back as window.__museHttpResult(callbackId, {status, body|error}).
     *  - storePut/storeGet/storeDel: the app's private SharedPreferences —
     *    the ONLY place station credentials are kept. They never enter the
     *    page's localStorage or the station list JSON.
     */
    public class MuseBridge {
        private final ExecutorService pool = createBoundedPool();
        private final SharedPreferences prefs =
                getSharedPreferences("relay_store", MODE_PRIVATE);

        private ExecutorService createBoundedPool() {
            ThreadPoolExecutor ex = new ThreadPoolExecutor(
                    16, 24, 30L, TimeUnit.SECONDS, new LinkedBlockingQueue<Runnable>());
            ex.allowCoreThreadTimeOut(true);
            return ex;
        }

        @JavascriptInterface
        public void httpFetch(final String url, final String method,
                              final String headersJson, final String body,
                              final String callbackId) {
            fetchInternal(url, method, headersJson, body, callbackId, false, null, 15000);
        }

        @JavascriptInterface
        public void httpFetchEx(final String url, final String method,
                                final String headersJson, final String body,
                                final int timeoutMs, final String callbackId) {
            fetchInternal(url, method, headersJson, body, callbackId, false, null, timeoutMs);
        }

        /**
         * v2.2: same fetch, but carrying the station's saved login session.
         */
        @JavascriptInterface
        public void sessionFetch(final String url, final String method,
                                 final String headersJson, final String body,
                                 final String callbackId) {
            fetchInternal(url, method, headersJson, body, callbackId, true, null, 15000);
        }

        /**
         * v3.9.37: per-account isolated sessionFetch using AccountCookieVault.
         */
        @JavascriptInterface
        public void sessionFetchEx(final String url, final String method,
                                   final String headersJson, final String body,
                                   final String acctKey, final String callbackId) {
            fetchInternal(url, method, headersJson, body, callbackId, true, acctKey, 15000);
        }

        @JavascriptInterface
        public void sessionFetchEx2(final String url, final String method,
                                    final String headersJson, final String body,
                                    final String acctKey, final int timeoutMs,
                                    final String callbackId) {
            String ak = (acctKey != null && acctKey.length() > 0) ? acctKey : null;
            fetchInternal(url, method, headersJson, body, callbackId, true, ak, timeoutMs);
        }

        @JavascriptInterface
        public void acctSessionSave(final String origin, final String acctKey) {
            saveOriginCookieSnapshot(MainActivity.this, origin, acctKey);
        }

        @JavascriptInterface
        public void acctSessionSwitch(final String origin, final String acctKey) {
            switchOriginCookieSnapshot(origin, acctKey);
        }

        @JavascriptInterface
        public void acctSessionPrepareBlank(final String origin, final String acctKey) {
            prepareBlankOriginForAcct(origin, acctKey);
        }

        @JavascriptInterface
        public void acctSessionClear(final String origin, final String acctKey) {
            clearAcctCookieSnapshot(origin, acctKey);
        }

        @JavascriptInterface
        public void httpCancelAll() {
            cancelAllHttpInternal();
        }

        @JavascriptInterface
        public void webCloseActive() {
            LoginActivity.closeActiveIfAny();
        }

        /**
         * v2.2.3: webview transport. The request is executed inside an
         * off-screen WebView parked on the target origin, sharing the login
         * window's CookieManager and DOM storage — for stations whose
         * session the native HttpURLConnection path cannot reproduce
         * (real-device: AgentRouter stayed 401 after a fresh login).
         * Result returns through the same __museHttpResult channel.
         */
        @JavascriptInterface
        public void webFetch(final String url, final String method,
                             final String headersJson, final String body,
                             final String callbackId) {
            if (!MirrorNativeKit.isHttpOrHttpsUrl(url)) {
                deliverHttpResult(callbackId, "{\"status\":0,\"error\":\"invalid url scheme\"}");
                return;
            }
            runOnUiThread(new Runnable() {
                @Override public void run() {
                    webFetchQueue.add(new String[]{url,
                            (method == null || method.length() == 0) ? "GET" : method,
                            headersJson == null ? "{}" : headersJson,
                            body == null ? "" : body,
                            callbackId});
                    pumpWebFetch();
                }
            });
        }

        /**
         * v2.3.0: page action transport for one-tap batch check-in. Opens the
         * given check-in page in an off-screen WebView that shares the login
         * window's session, waits for the page to settle, then finds and
         * clicks the check-in control in page context (see ACT_JS). The
         * report says what actually happened — clicked / already claimed /
         * human-verification challenge / nothing found — and the page side
         * verifies the effect by re-reading the balance before claiming
         * success. Result returns via __museWebActResult.
         */
        @JavascriptInterface
        public void webAct(final String url, final String callbackId) {
            webActEx(url, null, callbackId);
        }

        @JavascriptInterface
        public void webActEx(final String url, final String hintJson, final String callbackId) {
            if (!MirrorNativeKit.isHttpOrHttpsUrl(url)) {
                deliverWebActResult(callbackId, "{\"error\":\"invalid url scheme\"}");
                return;
            }
            runOnUiThread(new Runnable() {
                @Override public void run() {
                    webActQueue.add(new String[]{url, callbackId, hintJson});
                    pumpWebAct();
                }
            });
        }

        @JavascriptInterface
        public void webActCancelAll() {
            runOnUiThread(new Runnable() {
                @Override public void run() {
                    cancelAllWebActInternal();
                }
            });
        }

        /**
         * v2.3.8: silent auto re-login. Opens the station's login page in an
         * off-screen WebView sharing the login window's session and drives
         * it (GitHub button / authorize / prefilled form) until the flow
         * lands back on the station, then reports what the site stored.
         * Human-only steps stop the drive and report stage:'human' with a
         * reason instead of retrying. Result via __museWebLoginResult.
         */
        @JavascriptInterface
        public void webLogin(final String url, final String callbackId) {
            if (!MirrorNativeKit.isHttpOrHttpsUrl(url)) {
                deliverWebLoginResult(callbackId, "{\"stage\":\"human\",\"reason\":\"unknown\"}");
                return;
            }
            runOnUiThread(new Runnable() {
                @Override public void run() {
                    webLoginQueue.add(new String[]{url, callbackId});
                    pumpWebLogin();
                }
            });
        }

        /**
         * v2.5.4: password re-login. Same pump and result channel as
         * webLogin, but the request carries a vault key instead of
         * credentials: the pump reads the station's saved password
         * from the Keystore vault on the native side and drives the
         * login form with LOGIN_PW_JS. Page JS never sees the
         * password — it only learns the stage outcome.
         */
        @JavascriptInterface
        public void webLoginPw(final String url, final String vaultKey,
                               final String callbackId) {
            if (!MirrorNativeKit.isHttpOrHttpsUrl(url)) {
                deliverWebLoginResult(callbackId, "{\"stage\":\"human\",\"reason\":\"unknown\"}");
                return;
            }
            runOnUiThread(new Runnable() {
                @Override public void run() {
                    webLoginQueue.add(new String[]{url, callbackId, vaultKey});
                    pumpWebLogin();
                }
            });
        }

        @JavascriptInterface
        public void webLoginSkip(final String callbackId) {
            runOnUiThread(new Runnable() {
                @Override public void run() {
                    String cur = webLoginCurrent;
                    if (cur != null && (callbackId == null || callbackId.length() == 0 || callbackId.equals(cur))) {
                        if (webLoginEvalTask != null) {
                            uiHandler.removeCallbacks(webLoginEvalTask);
                            webLoginEvalTask = null;
                        }
                        webLoginCurrent = null;
                        webLoginPwCreds.remove(cur);
                        if (webLoginView != null) {
                            try {
                                webLoginView.stopLoading();
                                webLoginView.loadUrl("about:blank");
                            } catch (Exception ignored) {}
                        }
                        deliverWebLoginResult(cur, "{\"stage\":\"human\",\"reason\":\"skipped\"}");
                        pumpWebLogin();
                        return;
                    }
                    if (callbackId != null && callbackId.length() > 0 && !webLoginQueue.isEmpty()) {
                        int sz = webLoginQueue.size();
                        for (int k = 0; k < sz; k++) {
                            String[] item = webLoginQueue.poll();
                            if (item == null) break;
                            if (item.length > 1 && callbackId.equals(item[1])) {
                                deliverWebLoginResult(callbackId, "{\"stage\":\"human\",\"reason\":\"skipped\"}");
                            } else {
                                webLoginQueue.add(item);
                            }
                        }
                    }
                }
            });
        }

        /**
         * v2.5.4: direct localStorage access on a station origin
         * (op "capture" reads the token/user material the station's
         * own frontend stored; op "write" stores the given pairs
         * and reads them back). Backs the Sub2 refresh-token path:
         * read-current at use time, write-back of the rotated pair.
         * Result via __museWebLsResult.
         */
        @JavascriptInterface
        public void webLs(final String url, final String op,
                          final String pairsJson, final String callbackId) {
            if (!MirrorNativeKit.isHttpOrHttpsUrl(url)) {
                deliverWebLsResult(callbackId, "{\"error\":\"invalid url scheme\"}");
                return;
            }
            runOnUiThread(new Runnable() {
                @Override public void run() {
                    webLsQueue.add(new String[]{url,
                            op == null ? "capture" : op,
                            pairsJson == null ? "" : pairsJson,
                            callbackId});
                    pumpWebLs();
                }
            });
        }

        /**
         * v2.5.1: web page copy-flow fallback for key fetching. Opens the
         * station's token-management page in an off-screen WebView sharing
         * the login session and captures full keys the API path could not
         * produce (see COPY_JS): revealed DOM text first, in-page
         * clipboard-write interception second, and — only when the page
         * reports a copy click the in-page hook could not see — one read
         * of the system clipboard by the sink. Result via
         * __museWebCopyResult. Read-only with respect to the account:
         * it never creates, edits or deletes a token.
         */
        @JavascriptInterface
        public void webCopyKey(final String url, final String callbackId) {
            if (!MirrorNativeKit.isHttpOrHttpsUrl(url)) {
                deliverWebCopyResult(callbackId, "{\"ok\":false,\"rows\":false,\"reason\":\"invalid-url\"}");
                return;
            }
            runOnUiThread(new Runnable() {
                @Override public void run() {
                    webCopyQueue.add(new String[]{url, callbackId});
                    pumpWebCopy();
                }
            });
        }

        private void fetchInternal(final String url, final String method,
                                   final String headersJson, final String body,
                                   final String callbackId, final boolean withSession,
                                   final String acctKey, final int reqTimeoutMs) {
            pool.execute(new Runnable() {
                @Override
                public void run() {
                    JSONObject result = new JSONObject();
                    HttpURLConnection conn = null;
                    boolean hadError = false;
                    boolean truncated = false;
                    String reqHost = MirrorNativeKit.hostOfUrl(url);
                    try {
                        if (reqHost.length() > 0) {
                            Long expAt = dnsFailHosts.get(reqHost);
                            if (expAt != null) {
                                if (System.currentTimeMillis() < expAt.longValue()) {
                                    result.put("status", 0);
                                    result.put("dnsFail", true);
                                    result.put("error", "DNS_FAIL: Unable to resolve host \"" + reqHost + "\"");
                                    deliverHttpResult(callbackId, result.toString());
                                    return;
                                } else {
                                    dnsFailHosts.remove(reqHost);
                                }
                            }
                        }
                        String curUrl = url;
                        String origOrigin = originOfUrl(curUrl);
                        String curMethod = (method == null || method.trim().length() == 0)
                                ? "GET" : method.trim().toUpperCase(Locale.US);
                        String curBody = body;
                        int status = 0;
                        boolean callerSetCookie = false;
                        JSONObject parsedHeaders = null;
                        if (headersJson != null && headersJson.length() > 0) {
                            parsedHeaders = new JSONObject(headersJson);
                            Iterator<String> hk = parsedHeaders.keys();
                            while (hk.hasNext()) {
                                if ("cookie".equalsIgnoreCase(hk.next())) callerSetCookie = true;
                            }
                        }
                        for (int hop = 0; hop < 4; hop++) {
                            conn = MirrorNativeKit.openConnection(MainActivity.this, curUrl);
                            conn.setInstanceFollowRedirects(false);
                            activeHttpConns.add(conn);
                            final int effTimeout = (reqTimeoutMs >= 2000 && reqTimeoutMs <= 60000) ? reqTimeoutMs : 15000;
                            conn.setConnectTimeout(Math.min(6000, effTimeout));
                            conn.setReadTimeout(effTimeout);
                            conn.setRequestMethod(curMethod);
                            boolean sameOriginHop = origOrigin.length() > 0 && origOrigin.equals(originOfUrl(curUrl));
                            if (parsedHeaders != null) {
                                Iterator<String> keys = parsedHeaders.keys();
                                while (keys.hasNext()) {
                                    String k = keys.next();
                                    String kl = k.toLowerCase(Locale.US);
                                    if (!sameOriginHop && ("authorization".equals(kl) || "cookie".equals(kl)
                                            || "new-api-user".equals(kl) || "veloera-user".equals(kl)
                                            || "x-auth-session".equals(kl))) {
                                        continue;
                                    }
                                    conn.setRequestProperty(k, parsedHeaders.getString(k));
                                }
                            }
                            if (withSession && !callerSetCookie && sameOriginHop) {
                                String cookie = (acctKey != null && acctKey.length() > 0)
                                        ? getAcctCookieHeader(curUrl, acctKey)
                                        : CookieManager.getInstance().getCookie(curUrl);
                                if (cookie != null && cookie.length() > 0) {
                                    conn.setRequestProperty("Cookie", cookie);
                                }
                            }
                            if (webUa != null && conn.getRequestProperty("User-Agent") == null) {
                                conn.setRequestProperty("User-Agent", webUa);
                            }
                            if (curBody != null && curBody.length() > 0 && !"GET".equals(curMethod) && !"HEAD".equals(curMethod)) {
                                conn.setDoOutput(true);
                                byte[] bytes = curBody.getBytes("UTF-8");
                                OutputStream os = conn.getOutputStream();
                                try {
                                    os.write(bytes);
                                    os.flush();
                                } finally {
                                    try { os.close(); } catch (Exception ignored) {}
                                }
                            }
                            status = conn.getResponseCode();
                            if (withSession && sameOriginHop) {
                                Map<String, List<String>> fields = conn.getHeaderFields();
                                if (fields != null) {
                                    if (acctKey != null && acctKey.length() > 0) {
                                        for (Map.Entry<String, List<String>> ent : fields.entrySet()) {
                                            if (ent.getKey() != null && "set-cookie".equalsIgnoreCase(ent.getKey()) && ent.getValue() != null) {
                                                mergeAcctSetCookies(curUrl, acctKey, ent.getValue());
                                            }
                                        }
                                    } else {
                                        CookieManager cm = CookieManager.getInstance();
                                        boolean wroteCookie = false;
                                        for (Map.Entry<String, List<String>> ent : fields.entrySet()) {
                                            if (ent.getKey() != null && "set-cookie".equalsIgnoreCase(ent.getKey()) && ent.getValue() != null) {
                                                for (String sc : ent.getValue()) {
                                                    if (sc != null) { cm.setCookie(curUrl, sc); wroteCookie = true; }
                                                }
                                            }
                                        }
                                        if (wroteCookie) cm.flush();
                                    }
                                }
                            }
                            if (status == 301 || status == 302 || status == 303 || status == 307 || status == 308) {
                                String loc = conn.getHeaderField("Location");
                                activeHttpConns.remove(conn);
                                try { conn.disconnect(); } catch (Exception ignored) {}
                                conn = null;
                                if (loc == null || loc.length() == 0) break;
                                String nextUrl = new URL(new URL(curUrl), loc).toString();
                                if (!MirrorNativeKit.isHttpOrHttpsUrl(nextUrl)) {
                                    throw new Exception("已拦截非法重定向协议");
                                }
                                boolean nextSame = origOrigin.length() > 0 && origOrigin.equals(originOfUrl(nextUrl));
                                if (withSession && !nextSame) {
                                    throw new Exception("已拦截带会话跨源重定向 (" + originOfUrl(nextUrl) + ")");
                                }
                                curUrl = nextUrl;
                                if (status == 303 || ((status == 301 || status == 302) && "POST".equals(curMethod))) {
                                    curMethod = "GET";
                                    curBody = null;
                                }
                                continue;
                            }
                            break;
                        }
                        if (conn == null) {
                            throw new Exception("重定向次数过多 (HTTP " + status + ")");
                        }
                        if (reqHost.length() > 0) dnsFailHosts.remove(reqHost);
                        InputStream is = status >= 400
                                ? conn.getErrorStream() : conn.getInputStream();
                        String text = "";
                        if (is != null) {
                            ByteArrayOutputStream bos = new ByteArrayOutputStream();
                            try {
                                byte[] buf = new byte[8192];
                                int n;
                                int totalBytes = 0;
                                while ((n = is.read(buf)) != -1) {
                                    totalBytes += n;
                                    if (totalBytes > MAX_HTTP_BODY_BYTES) { truncated = true; break; }
                                    bos.write(buf, 0, n);
                                }
                                if (truncated) {
                                    MirrorNativeKit.appendDiagLogEx(MainActivity.this, "WARN", "http-trunc", url, status,
                                            "响应体超过 4MB 上限已安全截断", false);
                                }
                            } finally {
                                try { is.close(); } catch (Exception ignored) {}
                            }
                            text = new String(bos.toByteArray(), "UTF-8");
                        }
                        if (status == 400 || status == 401 || status == 403 || status == 408 || status == 429 || status >= 500) {
                            MirrorNativeKit.appendDiagLogEx(MainActivity.this, status >= 500 ? "ERR" : "WARN", "http", url, status, text, false);
                        }
                        result.put("status", status);
                        result.put("body", text);
                        if (truncated) result.put("truncated", true);
                        /* v2.5.4: surface the response Date header so the
                         * page can keep a per-station server-clock signal
                         * (check-in "today" determination). */
                        String dateHdr = conn.getHeaderField("Date");
                        if (dateHdr != null) result.put("date", dateHdr);
                    } catch (Exception e) {
                        hadError = true;
                        boolean isDns = (e instanceof UnknownHostException)
                                || (e.getCause() instanceof UnknownHostException)
                                || String.valueOf(e).contains("UnknownHostException");
                        if (isDns && reqHost.length() > 0) {
                            Long prevExp = dnsFailHosts.put(reqHost, System.currentTimeMillis() + DNS_FAIL_TTL_MS);
                            if (prevExp == null || System.currentTimeMillis() >= prevExp.longValue()) {
                                MirrorNativeKit.appendDiagLogEx(MainActivity.this, "WARN", "dns-err", reqHost, 0, String.valueOf(e), false);
                            }
                        } else if ((e instanceof SocketTimeoutException) || (e.getCause() instanceof SocketTimeoutException)) {
                            int effToLog = (reqTimeoutMs >= 2000 && reqTimeoutMs <= 60000) ? reqTimeoutMs : 15000;
                            MirrorNativeKit.appendDiagLogEx(MainActivity.this, "WARN", "http-timeout", url, 0,
                                    "请求超时 (" + effToLog + "ms)", false);
                        } else {
                            MirrorNativeKit.appendDiagLogEx(MainActivity.this, "ERR", "http-err", url, 0, MirrorNativeKit.formatThrowableBrief(e), false);
                        }
                        try {
                            result.put("status", 0);
                            if (isDns) result.put("dnsFail", true);
                            boolean isTo = (e instanceof SocketTimeoutException) || (e.getCause() instanceof SocketTimeoutException);
                            result.put("error", isTo ? "timeout" : String.valueOf(e));
                        } catch (Exception ignored) {
                        }
                    } finally {
                        if (conn != null) {
                            activeHttpConns.remove(conn);
                            if (hadError || truncated) {
                                try { conn.disconnect(); } catch (Exception ignored) {}
                            }
                        }
                    }
                    final String safePayload = result.toString()
                            .replace("\u2028", "\\u2028")
                            .replace("\u2029", "\\u2029");
                    runOnUiThread(new Runnable() {
                        @Override
                        public void run() {
                            if (webView != null) {
                                webView.evaluateJavascript(
                                        "window.__museHttpResult && window.__museHttpResult("
                                                + JSONObject.quote(callbackId) + ", " + safePayload + ")",
                                        null);
                            }
                        }
                    });
                }
            });
        }

        /**
         * v2.2: open a station page in the full-screen login window.
         * The result comes back through onActivityResult and is pushed to
         * the page as window.__museWebDone(callbackId, {...}).
         */
        void shutdownPool() {
            try { pool.shutdownNow(); } catch (Exception ignored) {}
        }

        @JavascriptInterface
        public void setChromeDark(final boolean dark) {
            runOnUiThread(new Runnable() {
                @Override public void run() { applyChrome(dark); }
            });
        }

        @JavascriptInterface
        public void openWeb(final String url, final String mode,
                            final String title, final String callbackId) {
            openWebEx(url, mode, title, null, callbackId);
        }

        @JavascriptInterface
        public void openWebEx(final String url, final String mode,
                              final String title, final String hintJson,
                              final String callbackId) {
            openWebAcct(url, mode, title, hintJson, null, callbackId);
        }

        @JavascriptInterface
        public void openWebAcct(final String url, final String mode,
                                final String title, final String hintJson,
                                final String acctKey, final String callbackId) {
            if (!MirrorNativeKit.isHttpOrHttpsUrl(url)) {
                runOnUiThread(new Runnable() {
                    @Override public void run() {
                        if (webView != null) {
                            webView.evaluateJavascript(
                                    "window.__museWebDone && window.__museWebDone("
                                            + JSONObject.quote(callbackId) + ",{\"ok\":false,\"error\":\"invalid url\"})", null);
                        }
                    }
                });
                return;
            }
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    if (pendingWebCb != null && !pendingWebCb.equals(callbackId)) {
                        String staleCb = pendingWebCb;
                        if (webView != null) {
                            webView.evaluateJavascript(
                                    "window.__museWebDone && window.__museWebDone("
                                            + JSONObject.quote(staleCb) + ",{\"ok\":false,\"replaced\":true})", null);
                        }
                    }
                    pendingWebCb = callbackId;
                    Intent i = new Intent(MainActivity.this, LoginActivity.class);
                    i.putExtra(LoginActivity.EXTRA_URL, url);
                    i.putExtra(LoginActivity.EXTRA_MODE, mode);
                    i.putExtra(LoginActivity.EXTRA_TITLE, title);
                    i.putExtra(LoginActivity.EXTRA_DARK, currentDark ? 1 : 0);
                    if (hintJson != null && hintJson.length() > 0) {
                        i.putExtra(LoginActivity.EXTRA_HINT, hintJson);
                    }
                    if (acctKey != null && acctKey.length() > 0) {
                        i.putExtra(LoginActivity.EXTRA_ACCT_KEY, acctKey);
                    }
                    startActivityForResult(i, REQ_WEB);
                }
            });
        }

        @JavascriptInterface
        public void clearSessionFor(final String url) {
            if (!MirrorNativeKit.isHttpOrHttpsUrl(url)) return;
            synchronized (MirrorNativeKit.COOKIE_VAULT_LOCK) {
                clearCookiesForUrlStatic(url);
                invalidateWebFetchOrigin(originOfUrl(url), true);
            }
        }

        @JavascriptInterface
        public void storePut(String key, String value) {
            MirrorNativeKit.storePut(MainActivity.this, key, value);
        }

        @JavascriptInterface
        public String storeGet(String key) {
            return MirrorNativeKit.storeGet(MainActivity.this, key);
        }

        @JavascriptInterface
        public void storeDel(String key) {
            MirrorNativeKit.storeDel(MainActivity.this, key);
        }

        @JavascriptInterface
        public void vaultPut(String key, String value) {
            if (key != null && value != null && VAULT_PW_KEY_RE.matcher(key).matches()) {
                vaultWrite(key, value);
            }
        }

        @JavascriptInterface
        public void vaultDel(String key) {
            if (key != null && VAULT_PW_KEY_RE.matcher(key).matches()) {
                vaultRemove(key);
            }
        }

        // ================= v4.0.17 Native Capabilities Bridge =================
        @JavascriptInterface
        public int getNativeApiLevel() {
            return 4018;
        }

        @JavascriptInterface
        public String getDeviceDiagInfo() {
            return MirrorNativeKit.getDeviceDiagInfoJson(MainActivity.this);
        }

        @JavascriptInterface
        public String getThemeMode() {
            return MirrorNativeKit.getThemeMode(MainActivity.this);
        }

        @JavascriptInterface
        public void setThemeMode(final String mode) {
            MirrorNativeKit.setThemeMode(MainActivity.this, mode);
            runOnUiThread(new Runnable() {
                @Override public void run() {
                    applyChrome(resolveEffectiveDark());
                }
            });
        }

        @JavascriptInterface
        public void clearDnsCache() {
            dnsFailHosts.clear();
        }

        @JavascriptInterface
        public void haptic(final String kind) {
            MirrorNativeKit.haptic(MainActivity.this, kind);
        }

        @JavascriptInterface
        public boolean isHapticsEnabled() {
            return MirrorNativeKit.isHapticsEnabled(MainActivity.this);
        }

        @JavascriptInterface
        public void setHapticsEnabled(final boolean on) {
            MirrorNativeKit.setHapticsEnabled(MainActivity.this, on);
        }

        @JavascriptInterface
        public void setProxyMap(final String json) {
            dnsFailHosts.clear();
            MirrorNativeKit.setProxyMapJson(MainActivity.this, json);
        }

        @JavascriptInterface
        public String getProxyMap() {
            return MirrorNativeKit.getProxyMapJson(MainActivity.this);
        }

        @JavascriptInterface
        public void acctLsSave(final String origin, final String acctKey, final String pairsJson) {
            MirrorNativeKit.saveAcctLs(MainActivity.this, origin, acctKey, pairsJson);
        }

        @JavascriptInterface
        public String acctLsGet(final String origin, final String acctKey) {
            return MirrorNativeKit.getAcctLs(MainActivity.this, origin, acctKey);
        }

        @JavascriptInterface
        public void acctLsClear(final String origin, final String acctKey) {
            MirrorNativeKit.clearAcctLs(MainActivity.this, origin, acctKey);
        }

        @JavascriptInterface
        public void logDiag(final String cat, final String target, final int status, final String msg) {
            MirrorNativeKit.appendDiagLog(MainActivity.this, cat, target, status, msg);
        }

        @JavascriptInterface
        public void logDiagEx(final String lvl, final String cat, final String target, final int status, final String msg) {
            boolean sync = "CRASH".equalsIgnoreCase(lvl);
            MirrorNativeKit.appendDiagLogEx(MainActivity.this, lvl, cat, target, status, msg, sync);
        }

        @JavascriptInterface
        public String getDiagLogs() {
            return MirrorNativeKit.getDiagLogsJson(MainActivity.this);
        }

        @JavascriptInterface
        public void clearDiagLogs() {
            MirrorNativeKit.clearDiagLogs(MainActivity.this);
        }

        @JavascriptInterface
        public String getLockMode() {
            return MirrorNativeKit.getLockMode(MainActivity.this);
        }

        @JavascriptInterface
        public void setLockMode(final String mode) {
            String prev = MirrorNativeKit.getLockMode(MainActivity.this);
            String target = ("sensitive".equals(mode) || "launch".equals(mode)) ? mode : "off";
            if (!"off".equals(prev) && "off".equals(target) && isBiometricReady()) {
                if (System.currentTimeMillis() - lastNativeBioAuthAt > 120000L) {
                    return;
                }
            }
            MirrorNativeKit.setLockMode(MainActivity.this, target);
            runOnUiThread(new Runnable() {
                @Override public void run() { applyFlagSecure(); }
            });
        }

        @JavascriptInterface
        public boolean isBiometricReady() {
            try {
                KeyguardManager km = (KeyguardManager) getSystemService(Context.KEYGUARD_SERVICE);
                return km != null && km.isDeviceSecure();
            } catch (Exception e) {
                return false;
            }
        }

        @JavascriptInterface
        public void requestBiometricAuth(final String title, final String subtitle, final String callbackId) {
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    startBiometricPrompt(title, subtitle, callbackId);
                }
            });
        }

        @JavascriptInterface
        public boolean hasNotificationPermission() {
            return MirrorNativeKit.canPostNotifications(MainActivity.this);
        }

        @JavascriptInterface
        public void requestNotificationPermission() {
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    MirrorNativeKit.ensureNotificationChannels(MainActivity.this);
                    if (Build.VERSION.SDK_INT >= 33 && !MirrorNativeKit.canPostNotifications(MainActivity.this)) {
                        try {
                            requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, REQ_NOTIF_PERM);
                        } catch (Exception ignored) {}
                    }
                }
            });
        }

        @JavascriptInterface
        public void syncNativeMeta(final String bgMetaJson, final String widgetSnapJson) {
            MirrorNativeKit.syncNativeMeta(MainActivity.this, bgMetaJson, widgetSnapJson);
        }

        @JavascriptInterface
        public void setBgSchedule(final String cfgJson) {
            MirrorNativeKit.saveBgScheduleConfig(MainActivity.this, cfgJson);
        }

        @JavascriptInterface
        public String getBgSchedule() {
            return MirrorNativeKit.getBgScheduleConfigJson(MainActivity.this);
        }

        @JavascriptInterface
        public void runBgCheckinNow() {
            MirrorNativeKit.enqueueImmediateBgJob(MainActivity.this, true, true, true, true);
        }

        @JavascriptInterface
        public String peekBgUpdates() {
            return MirrorNativeKit.peekBgUpdatesJson(MainActivity.this);
        }

        @JavascriptInterface
        public void ackBgUpdates(final long maxAt) {
            MirrorNativeKit.ackBgUpdates(MainActivity.this, maxAt);
        }

        @JavascriptInterface
        public String consumeBgUpdates() {
            return MirrorNativeKit.consumeBgUpdatesJson(MainActivity.this);
        }

        @JavascriptInterface
        public String consumePendingShortcut() {
            String act = pendingShortcutAction.getAndSet(null);
            return act == null ? "" : act;
        }

        @JavascriptInterface
        public void saveWebDavConfig(final String url, final String user, final String pass,
                                     final String remoteFile, final boolean autoDaily, final String encPass) {
            MirrorNativeKit.saveWebDavConfig(MainActivity.this, url, user, pass, remoteFile, autoDaily, encPass, false);
        }

        @JavascriptInterface
        public void saveWebDavConfigEx(final String url, final String user, final String pass,
                                       final String remoteFile, final boolean autoDaily,
                                       final String encPass, final boolean clearEncPass) {
            MirrorNativeKit.saveWebDavConfig(MainActivity.this, url, user, pass, remoteFile, autoDaily, encPass, clearEncPass);
        }

        @JavascriptInterface
        public String getWebDavConfig() {
            return MirrorNativeKit.getWebDavConfigJson(MainActivity.this);
        }

        @JavascriptInterface
        public void webdavTest(final String url, final String user, final String pass, final String callbackId) {
            pool.execute(new Runnable() {
                @Override
                public void run() {
                    JSONObject r = MirrorNativeKit.webdavTest(MainActivity.this, url, user, pass);
                    deliverBackupResult("__museWebDavResult", callbackId, r.toString());
                }
            });
        }

        @JavascriptInterface
        public void webdavUpload(final String baseJson, final boolean includeVault,
                                 final String vaultKeysJson, final boolean includeCookies,
                                 final String callbackId) {
            pool.execute(new Runnable() {
                @Override
                public void run() {
                    try {
                        String encPass = vaultRead("sys:webdav_enc");
                        if ((includeVault || includeCookies) && (encPass == null || encPass.length() == 0)) {
                            JSONObject err = new JSONObject();
                            err.put("ok", false);
                            err.put("message", "含密码或 Cookie 的云端备份必须先设置加密口令");
                            deliverBackupResult("__museWebDavResult", callbackId, err.toString());
                            return;
                        }
                        JSONObject root = enrichBackupJson(baseJson, includeVault, vaultKeysJson, includeCookies);
                        root.remove("_metaVaultCount");
                        root.remove("_metaCookieCount");
                        JSONObject r = MirrorNativeKit.webdavUpload(MainActivity.this, root.toString(2));
                        deliverBackupResult("__museWebDavResult", callbackId, r.toString());
                    } catch (Exception e) {
                        JSONObject err = new JSONObject();
                        try {
                            err.put("ok", false);
                            err.put("message", String.valueOf(e.getMessage() != null ? e.getMessage() : e));
                        } catch (Exception ignored) {}
                        deliverBackupResult("__museWebDavResult", callbackId, err.toString());
                    }
                }
            });
        }

        @JavascriptInterface
        public void webdavDownload(final String overrideEncPass, final String callbackId) {
            pool.execute(new Runnable() {
                @Override
                public void run() {
                    JSONObject r = MirrorNativeKit.webdavDownload(MainActivity.this, overrideEncPass);
                    if (r != null && r.optBoolean("ok", false) && r.has("content")) {
                        try {
                            r.put("content", stageVaultFromBackupJson(r.optString("content", "")));
                        } catch (Exception ignored) {}
                    }
                    deliverBackupResult("__museWebDavResult", callbackId, r != null ? r.toString() : "{}");
                }
            });
        }

        @JavascriptInterface
        public void decryptBackupText(final String encryptedJson, final String password, final String callbackId) {
            pool.execute(new Runnable() {
                @Override
                public void run() {
                    JSONObject res = new JSONObject();
                    try {
                        String plain = MirrorNativeKit.decryptWithPassword(encryptedJson, password);
                        res.put("ok", true);
                        res.put("content", stageVaultFromBackupJson(plain));
                    } catch (Exception e) {
                        MirrorNativeKit.appendDiagLogEx(MainActivity.this, "WARN", "backup", "decrypt", 0,
                                "备份解密失败: " + MirrorNativeKit.formatThrowableBrief(e), false);
                        try {
                            res.put("ok", false);
                            res.put("error", "口令错误或文件已损坏");
                        } catch (Exception ignored) {}
                    }
                    deliverBackupResult("__museBackupDecrypted", callbackId, res.toString());
                }
            });
        }

        @JavascriptInterface
        public int applyStagedVault(final String stageId, final String remapJson) {
            if (stageId == null || stageId.length() == 0) return 0;
            JSONObject vaultObj = stagedVaultImports.remove(stageId);
            stagedVaultTimes.remove(stageId);
            if (vaultObj == null) return 0;
            int restored = 0;
            try {
                JSONObject remap = (remapJson != null && remapJson.length() > 2) ? new JSONObject(remapJson) : new JSONObject();
                Iterator<String> it = remap.keys();
                while (it.hasNext()) {
                    String srcKey = it.next();
                    String dstKey = remap.optString(srcKey, "");
                    if (!VAULT_PW_KEY_RE.matcher(dstKey).matches()) continue;
                    JSONObject pwObj = vaultObj.optJSONObject(srcKey);
                    if (pwObj != null && pwObj.optString("u", "").length() > 0 && pwObj.optString("p", "").length() > 0) {
                        JSONObject clean = new JSONObject();
                        clean.put("u", pwObj.optString("u", ""));
                        clean.put("p", pwObj.optString("p", ""));
                        vaultWrite(dstKey, clean.toString());
                        restored++;
                    }
                }
            } catch (Exception ignored) {}
            return restored;
        }

        @JavascriptInterface
        public void exportBackupFile(final String filename,
                                     final String baseJson,
                                     final boolean includeVault,
                                     final String vaultKeysJson,
                                     final boolean includeCookies,
                                     final String callbackId) {
            exportBackupFileEx(filename, baseJson, includeVault, vaultKeysJson, includeCookies, "", callbackId);
        }

        @JavascriptInterface
        public void exportBackupFileEx(final String filename,
                                       final String baseJson,
                                       final boolean includeVault,
                                       final String vaultKeysJson,
                                       final boolean includeCookies,
                                       final String encryptPassword,
                                       final String callbackId) {
            pool.execute(new Runnable() {
                @Override
                public void run() {
                    JSONObject res = new JSONObject();
                    try {
                        boolean isEnc = encryptPassword != null && encryptPassword.length() > 0;
                        if ((includeVault || includeCookies) && !isEnc) {
                            res.put("ok", false);
                            res.put("error", "导出含密码或 Cookie 的备份必须设置加密口令");
                            deliverBackupResult("__museBackupSaved", callbackId, res.toString());
                            return;
                        }
                        String safeName = (filename == null || filename.trim().length() == 0)
                                ? ("jingzhan-backup-" + System.currentTimeMillis() + ".json")
                                : filename.trim().replaceAll("[\\\\/:*?\"<>|]", "_");
                        if (!safeName.endsWith(".json")) safeName = safeName + ".json";
                        JSONObject enriched = enrichBackupJson(baseJson, includeVault, vaultKeysJson, includeCookies);
                        int vaultCount = enriched.optInt("_metaVaultCount", 0);
                        int cookieCount = enriched.optInt("_metaCookieCount", 0);
                        enriched.remove("_metaVaultCount");
                        enriched.remove("_metaCookieCount");
                        final String outStr = isEnc
                                ? MirrorNativeKit.encryptWithPassword(enriched.toString(2), encryptPassword)
                                : enriched.toString(2);
                        final byte[] bytes = outStr.getBytes("UTF-8");
                        String savedPath = null;
                        if (Build.VERSION.SDK_INT >= 29) {
                            ContentValues cv = new ContentValues();
                            cv.put(MediaStore.MediaColumns.DISPLAY_NAME, safeName);
                            cv.put(MediaStore.MediaColumns.MIME_TYPE, "application/json");
                            cv.put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS);
                            Uri uri = getContentResolver().insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, cv);
                            if (uri != null) {
                                OutputStream os = null;
                                try {
                                    os = getContentResolver().openOutputStream(uri);
                                    if (os != null) {
                                        os.write(bytes);
                                        os.flush();
                                        savedPath = "Download/" + safeName;
                                    } else {
                                        getContentResolver().delete(uri, null, null);
                                    }
                                } catch (Exception writeEx) {
                                    try { getContentResolver().delete(uri, null, null); } catch (Exception ignored) {}
                                    throw writeEx;
                                } finally {
                                    if (os != null) try { os.close(); } catch (Exception ignored) {}
                                }
                            }
                        } else {
                            try {
                                File dir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS);
                                if (dir != null && (dir.exists() || dir.mkdirs())) {
                                    File outF = new File(dir, safeName);
                                    FileOutputStream fos = new FileOutputStream(outF);
                                    try {
                                        fos.write(bytes);
                                        fos.flush();
                                    } finally {
                                        try { fos.close(); } catch (Exception ignored) {}
                                    }
                                    savedPath = outF.getAbsolutePath();
                                }
                            } catch (Exception ignored) {}
                            if (savedPath == null) {
                                final String fName = safeName;
                                final int fVc = vaultCount;
                                final int fCc = cookieCount;
                                final boolean fEnc = isEnc;
                                runOnUiThread(new Runnable() {
                                    @Override
                                    public void run() {
                                        if (pendingCreateBackupCb != null && !pendingCreateBackupCb.equals(callbackId)) {
                                            deliverBackupResult("__museBackupSaved", pendingCreateBackupCb,
                                                    "{\"ok\":false,\"error\":\"已被新保存请求取代\"}");
                                        }
                                        pendingCreateBackupCb = callbackId;
                                        pendingCreateBackupContent = outStr;
                                        pendingCreateBackupName = fName;
                                        pendingCreateVaultCount = fVc;
                                        pendingCreateCookieCount = fCc;
                                        pendingCreateEncrypted = fEnc;
                                        try {
                                            Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
                                            intent.addCategory(Intent.CATEGORY_OPENABLE);
                                            intent.setType("application/json");
                                            intent.putExtra(Intent.EXTRA_TITLE, fName);
                                            startActivityForResult(intent, REQ_CREATE_BACKUP);
                                        } catch (Exception eSaf) {
                                            pendingCreateBackupCb = null;
                                            pendingCreateBackupContent = null;
                                            deliverBackupResult("__museBackupSaved", callbackId,
                                                    "{\"ok\":false,\"error\":\"无法打开保存对话框\"}");
                                        }
                                    }
                                });
                                return;
                            }
                        }
                        if (savedPath != null) {
                            res.put("ok", true);
                            res.put("filename", safeName);
                            res.put("path", savedPath);
                            res.put("encrypted", isEnc);
                            res.put("vaultCount", vaultCount);
                            res.put("cookieCount", cookieCount);
                        } else {
                            MirrorNativeKit.appendDiagLogEx(MainActivity.this, "ERR", "backup", safeName, 0, "写入下载目录返回空路径", false);
                            res.put("ok", false);
                            res.put("error", "写入下载目录失败");
                        }
                    } catch (Exception e) {
                        MirrorNativeKit.appendDiagLogEx(MainActivity.this, "ERR", "backup", "export", 0,
                                MirrorNativeKit.formatThrowableBrief(e), false);
                        try {
                            res.put("ok", false);
                            res.put("error", String.valueOf(e.getMessage() != null ? e.getMessage() : e));
                        } catch (Exception ignored) {}
                    }
                    deliverBackupResult("__museBackupSaved", callbackId, res.toString());
                }
            });
        }

        @JavascriptInterface
        public void pickBackupFile(final String callbackId) {
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    if (pendingPickBackupCb != null && !pendingPickBackupCb.equals(callbackId)) {
                        deliverBackupResult("__museBackupPicked", pendingPickBackupCb, "{\"ok\":false,\"cancelled\":true}");
                    }
                    pendingPickBackupCb = callbackId;
                    try {
                        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                        intent.addCategory(Intent.CATEGORY_OPENABLE);
                        intent.setType("*/*");
                        intent.putExtra(Intent.EXTRA_MIME_TYPES,
                                new String[]{"application/json", "text/plain", "application/octet-stream"});
                        startActivityForResult(intent, REQ_PICK_BACKUP);
                    } catch (Exception e) {
                        pendingPickBackupCb = null;
                        MirrorNativeKit.appendDiagLogEx(MainActivity.this, "ERR", "backup", "pick", 0,
                                MirrorNativeKit.formatThrowableBrief(e), false);
                        deliverBackupResult("__museBackupPicked", callbackId,
                                "{\"ok\":false,\"error\":\"无法打开系统文件选择器\"}");
                    }
                }
            });
        }

        @JavascriptInterface
        public void importSensitiveCookies(final String cookiesJson) {
            if (cookiesJson == null || cookiesJson.length() <= 2) return;
            synchronized (MirrorNativeKit.COOKIE_VAULT_LOCK) {
                try {
                    JSONObject wrap = new JSONObject(cookiesJson);
                    JSONObject acctObj = wrap.optJSONObject("acct");
                    if (acctObj != null) {
                        SharedPreferences sp = getSharedPreferences(ACCT_COOKIE_PREFS, MODE_PRIVATE);
                        SharedPreferences.Editor ed = sp.edit();
                        Iterator<String> it = acctObj.keys();
                        while (it.hasNext()) {
                            String k = it.next();
                            String v = acctObj.optString(k, "");
                            if (k != null && k.startsWith("ck|") && v.length() > 2) {
                                try {
                                    JSONObject valid = new JSONObject(v);
                                    ed.putString(k, MirrorNativeKit.encryptPrefValue(MainActivity.this, valid.toString()));
                                } catch (Exception ignored) {}
                            }
                        }
                        ed.commit();
                    }
                    JSONObject liveObj = wrap.optJSONObject("live");
                    if (liveObj != null) {
                        CookieManager cm = CookieManager.getInstance();
                        Iterator<String> it2 = liveObj.keys();
                        while (it2.hasNext()) {
                            String org = it2.next();
                            String ckStr = liveObj.optString(org, "");
                            if (!MirrorNativeKit.isHttpOrHttpsUrl(org) || ckStr.length() == 0) continue;
                            String normOrg = originOfUrl(org);
                            if (normOrg.length() == 0) continue;
                            clearWebViewCookiesForOrigin(normOrg);
                            boolean isHttps = normOrg.startsWith("https://");
                            String[] parts = ckStr.split(";");
                            for (String p : parts) {
                                int eq = p.indexOf('=');
                                if (eq <= 0) continue;
                                String name = p.substring(0, eq).trim();
                                String val = p.substring(eq + 1).trim();
                                if (name.length() > 0) {
                                    cm.setCookie(normOrg, name + "=" + val + "; Path=/; Max-Age=2592000" + (isHttps ? "; Secure" : ""));
                                }
                            }
                            invalidateWebFetchOrigin(normOrg, true);
                        }
                        cm.flush();
                    }
                } catch (Exception e) {
                    MirrorNativeKit.appendDiagLogEx(MainActivity.this, "ERR", "backup", "importCookies", 0,
                            MirrorNativeKit.formatThrowableBrief(e), false);
                }
            }
        }

        // ================= v4.0.14 In-App APK Downloader & Installer =================
        @JavascriptInterface
        public boolean canInstallPackages() {
            if (Build.VERSION.SDK_INT >= 26) {
                try {
                    return getPackageManager().canRequestPackageInstalls();
                } catch (Exception ignored) {
                    return false;
                }
            }
            return true;
        }

        @JavascriptInterface
        public String getDownloadedApkInfo() {
            JSONObject info = inspectDownloadedApkJson();
            return info.toString();
        }

        @JavascriptInterface
        public void cancelApkDownload() {
            cancelApkDownloadInternal();
        }

        @JavascriptInterface
        public void installDownloadedApk(final String callbackId) {
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    launchVerifiedApkInstaller(callbackId != null ? callbackId : "inst");
                }
            });
        }

        @JavascriptInterface
        public void downloadAndInstallApk(final String url, final String expectedSha256, final String callbackId) {
            final String cb = (callbackId != null && callbackId.length() > 0) ? callbackId : "upd";
            if (!isSafeApkDownloadUrl(url)) {
                JSONObject err = new JSONObject();
                try {
                    err.put("phase", "error");
                    err.put("error", "仅允许通过 HTTPS 安全链接下载安装包");
                } catch (Exception ignored) {}
                deliverUpdateProgress(cb, err);
                return;
            }
            cancelApkDownloadInternal();
            final int mySeq = apkDlSeq.incrementAndGet();
            apkDlCancelled.set(false);
            pool.execute(new Runnable() {
                @Override
                public void run() {
                    runApkDownloadAndInstall(url.trim(), expectedSha256 == null ? "" : expectedSha256.trim(), cb, mySeq);
                }
            });
        }
    }

    private void deliverUpdateProgress(final String callbackId, final JSONObject payload) {
        final String safe = safeJsonObjectPayload(payload != null ? payload.toString() : "{}");
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                if (webView != null) {
                    webView.evaluateJavascript(
                            "window.__museUpdateProgress && window.__museUpdateProgress("
                                    + JSONObject.quote(callbackId) + ", " + safe + ")",
                            null);
                }
            }
        });
    }

    private static boolean isSafeApkDownloadUrl(String url) {
        if (url == null || url.trim().length() == 0) return false;
        String s = url.trim();
        if (!MirrorNativeKit.isHttpOrHttpsUrl(s)) return false;
        try {
            Uri u = Uri.parse(s);
            String scheme = u.getScheme() == null ? "" : u.getScheme().toLowerCase(Locale.US);
            if ("https".equals(scheme)) return u.getHost() != null && u.getHost().length() > 0;
            if ("http".equals(scheme)) {
                String h = u.getHost() == null ? "" : u.getHost().toLowerCase(Locale.US);
                return "127.0.0.1".equals(h) || "localhost".equals(h) || "::1".equals(h);
            }
        } catch (Exception ignored) {}
        return false;
    }

    private static String bytesToHex(byte[] bytes) {
        if (bytes == null) return "";
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            int v = b & 0xFF;
            if (v < 16) sb.append('0');
            sb.append(Integer.toHexString(v));
        }
        return sb.toString();
    }

    @SuppressWarnings("deprecation")
    private String extractCertSha256(PackageInfo pi) {
        if (pi == null) return "";
        try {
            Signature[] sigs = null;
            if (Build.VERSION.SDK_INT >= 28 && pi.signingInfo != null) {
                sigs = pi.signingInfo.hasMultipleSigners()
                        ? pi.signingInfo.getApkContentsSigners()
                        : pi.signingInfo.getSigningCertificateHistory();
            }
            if ((sigs == null || sigs.length == 0) && pi.signatures != null) {
                sigs = pi.signatures;
            }
            if (sigs != null && sigs.length > 0 && sigs[0] != null) {
                MessageDigest md = MessageDigest.getInstance("SHA-256");
                return bytesToHex(md.digest(sigs[0].toByteArray()));
            }
        } catch (Exception ignored) {}
        return "";
    }

    @SuppressWarnings("deprecation")
    private long getCurrentInstalledVersionCode() {
        try {
            PackageInfo cur = getPackageManager().getPackageInfo(getPackageName(), 0);
            if (cur != null) {
                return Build.VERSION.SDK_INT >= 28 ? cur.getLongVersionCode() : cur.versionCode;
            }
        } catch (Exception ignored) {}
        return 4018L;
    }

    @SuppressWarnings("deprecation")
    private String getInstalledSigningSha256() {
        try {
            int flags = Build.VERSION.SDK_INT >= 28
                    ? (PackageManager.GET_SIGNING_CERTIFICATES | PackageManager.GET_SIGNATURES)
                    : PackageManager.GET_SIGNATURES;
            PackageInfo cur = getPackageManager().getPackageInfo(getPackageName(), flags);
            return extractCertSha256(cur);
        } catch (Exception ignored) {}
        return "";
    }

    @SuppressWarnings("deprecation")
    private JSONObject verifyDownloadedApkFile(File apkFile) {
        JSONObject res = new JSONObject();
        try {
            res.put("valid", false);
            if (apkFile == null || !apkFile.exists() || !apkFile.isFile() || apkFile.length() < 65536L) {
                res.put("error", "安装包文件不完整或不存在");
                return res;
            }
            // Verify ZIP magic header (PK\x03\x04)
            byte[] magic = new byte[4];
            java.io.FileInputStream fis = new java.io.FileInputStream(apkFile);
            int readN;
            try { readN = fis.read(magic); } finally { try { fis.close(); } catch (Exception ignored) {} }
            if (readN < 4 || magic[0] != 0x50 || magic[1] != 0x4B || magic[2] != 0x03 || magic[3] != 0x04) {
                res.put("error", "下载的文件不是有效的 APK 安装包");
                return res;
            }
            int flags = Build.VERSION.SDK_INT >= 28
                    ? (PackageManager.GET_SIGNING_CERTIFICATES | PackageManager.GET_SIGNATURES)
                    : PackageManager.GET_SIGNATURES;
            PackageInfo pi = getPackageManager().getPackageArchiveInfo(apkFile.getAbsolutePath(), flags);
            if (pi == null) {
                res.put("error", "无法解析安装包结构（可能已损坏）");
                return res;
            }
            if (!getPackageName().equals(pi.packageName)) {
                res.put("error", "安装包包名不匹配（" + String.valueOf(pi.packageName) + "），已拦截");
                return res;
            }
            String installedSig = getInstalledSigningSha256();
            String archiveSig = extractCertSha256(pi);
            if (installedSig.length() == 0 || archiveSig.length() == 0 || !installedSig.equalsIgnoreCase(archiveSig)) {
                res.put("error", "安装包签名证书校验失败或与当前应用不一致，已拦截安装");
                return res;
            }
            long vc = Build.VERSION.SDK_INT >= 28 ? pi.getLongVersionCode() : pi.versionCode;
            res.put("valid", true);
            res.put("versionName", pi.versionName == null ? "" : pi.versionName);
            res.put("versionCode", vc);
            res.put("size", apkFile.length());
        } catch (Exception e) {
            try {
                res.put("valid", false);
                res.put("error", "校验安装包失败: " + MirrorNativeKit.formatThrowableBrief(e));
            } catch (Exception ignored) {}
        }
        return res;
    }

    private JSONObject inspectDownloadedApkJson() {
        JSONObject out = new JSONObject();
        try {
            File apk = ApkUpdateProvider.getApkFile(this);
            if (!apk.exists() || !apk.isFile()) {
                out.put("exists", false);
                out.put("valid", false);
                return out;
            }
            JSONObject v = verifyDownloadedApkFile(apk);
            long curVc = getCurrentInstalledVersionCode();
            long apkVc = v.optLong("versionCode", 0L);
            if (!v.optBoolean("valid", false) || (apkVc > 0L && apkVc <= curVc)) {
                try { apk.delete(); } catch (Exception ignored) {}
                out.put("exists", false);
                out.put("valid", false);
                return out;
            }
            out.put("exists", true);
            out.put("valid", true);
            out.put("versionName", v.optString("versionName", ""));
            out.put("versionCode", apkVc);
            out.put("size", apk.length());
        } catch (Exception ignored) {}
        return out;
    }

    private void cleanupStaleDownloadedApk() {
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    File part = ApkUpdateProvider.getPartFile(MainActivity.this);
                    if (part.exists()) part.delete();
                    inspectDownloadedApkJson();
                } catch (Exception ignored) {}
            }
        }).start();
    }

    private void cancelApkDownloadInternal() {
        apkDlCancelled.set(true);
        apkDlSeq.incrementAndGet();
        HttpURLConnection c = activeApkDlConn.getAndSet(null);
        if (c != null) {
            try { c.disconnect(); } catch (Exception ignored) {}
        }
    }

    private void runApkDownloadAndInstall(final String startUrl, final String expectedSha256, final String cbId, final int mySeq) {
        HttpURLConnection conn = null;
        File partFile = new File(ApkUpdateProvider.getUpdateDir(this), "update-" + mySeq + ".tmp.apk");
        File apkFile = ApkUpdateProvider.getApkFile(this);
        boolean promoted = false;
        try {
            if (partFile.exists()) partFile.delete();
            JSONObject startMsg = new JSONObject();
            startMsg.put("phase", "connecting");
            startMsg.put("loaded", 0);
            startMsg.put("total", 0);
            startMsg.put("pct", 0);
            deliverUpdateProgress(cbId, startMsg);

            String curUrl = startUrl;
            int status = 0;
            for (int hop = 0; hop < 6; hop++) {
                if (apkDlCancelled.get() || apkDlSeq.get() != mySeq) {
                    JSONObject cMsg = new JSONObject();
                    cMsg.put("phase", "cancelled");
                    deliverUpdateProgress(cbId, cMsg);
                    return;
                }
                if (!isSafeApkDownloadUrl(curUrl)) {
                    throw new Exception("重定向地址不安全（仅支持 HTTPS）");
                }
                conn = MirrorNativeKit.openConnection(this, curUrl);
                if (apkDlCancelled.get() || apkDlSeq.get() != mySeq) {
                    try { conn.disconnect(); } catch (Exception ignored) {}
                    conn = null;
                    JSONObject cMsg = new JSONObject();
                    cMsg.put("phase", "cancelled");
                    deliverUpdateProgress(cbId, cMsg);
                    return;
                }
                activeApkDlConn.set(conn);
                conn.setInstanceFollowRedirects(false);
                conn.setConnectTimeout(12000);
                conn.setReadTimeout(25000);
                conn.setRequestMethod("GET");
                conn.setRequestProperty("Accept", "application/octet-stream, application/vnd.android.package-archive, */*");
                if (webUa != null && webUa.length() > 0) {
                    conn.setRequestProperty("User-Agent", webUa);
                }
                status = conn.getResponseCode();
                if (status == 301 || status == 302 || status == 303 || status == 307 || status == 308) {
                    String loc = conn.getHeaderField("Location");
                    activeApkDlConn.compareAndSet(conn, null);
                    try { conn.disconnect(); } catch (Exception ignored) {}
                    conn = null;
                    if (loc == null || loc.length() == 0) {
                        throw new Exception("下载重定向缺少目标地址");
                    }
                    curUrl = new URL(new URL(curUrl), loc).toString();
                    continue;
                }
                break;
            }
            if (conn == null || status < 200 || status >= 300) {
                throw new Exception("下载失败 (HTTP " + status + ")");
            }
            long totalLen = conn.getContentLengthLong();
            if (totalLen > MAX_APK_BYTES) {
                throw new Exception("安装包体积超过安全上限 (64MB)");
            }
            InputStream is = conn.getInputStream();
            FileOutputStream fos = new FileOutputStream(partFile);
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            long loaded = 0L;
            long startedAt = System.currentTimeMillis();
            long lastEmitAt = 0L;
            try {
                byte[] buf = new byte[16384];
                int n;
                while ((n = is.read(buf)) != -1) {
                    if (apkDlCancelled.get() || apkDlSeq.get() != mySeq) {
                        JSONObject cMsg = new JSONObject();
                        cMsg.put("phase", "cancelled");
                        deliverUpdateProgress(cbId, cMsg);
                        return;
                    }
                    loaded += n;
                    if (loaded > MAX_APK_BYTES) {
                        throw new Exception("安装包体积超过安全上限 (64MB)");
                    }
                    fos.write(buf, 0, n);
                    md.update(buf, 0, n);
                    long now = System.currentTimeMillis();
                    if (now - lastEmitAt >= 180L) {
                        lastEmitAt = now;
                        long elapsedMs = Math.max(1L, now - startedAt);
                        long speedBps = (loaded * 1000L) / elapsedMs;
                        int pct = totalLen > 0 ? (int) Math.min(99L, (loaded * 100L) / totalLen) : 0;
                        JSONObject prog = new JSONObject();
                        prog.put("phase", "downloading");
                        prog.put("loaded", loaded);
                        prog.put("total", totalLen > 0 ? totalLen : 0);
                        prog.put("pct", pct);
                        prog.put("speedBps", speedBps);
                        deliverUpdateProgress(cbId, prog);
                    }
                }
                fos.flush();
            } finally {
                try { fos.close(); } catch (Exception ignored) {}
                try { is.close(); } catch (Exception ignored) {}
            }
            if (apkDlCancelled.get() || apkDlSeq.get() != mySeq) {
                JSONObject cMsg = new JSONObject();
                cMsg.put("phase", "cancelled");
                deliverUpdateProgress(cbId, cMsg);
                return;
            }
            String actualSha = bytesToHex(md.digest());
            if (expectedSha256.length() > 0 && (expectedSha256.length() != 64 || !expectedSha256.equalsIgnoreCase(actualSha))) {
                throw new Exception("SHA-256 校验未通过，安装包可能被篡改或下载受损");
            }
            JSONObject ver = verifyDownloadedApkFile(partFile);
            if (!ver.optBoolean("valid", false)) {
                throw new Exception(ver.optString("error", "安装包完整性或签名校验失败"));
            }
            if (apkDlCancelled.get() || apkDlSeq.get() != mySeq) {
                JSONObject cMsg = new JSONObject();
                cMsg.put("phase", "cancelled");
                deliverUpdateProgress(cbId, cMsg);
                return;
            }
            if (apkFile.exists()) apkFile.delete();
            if (!partFile.renameTo(apkFile)) {
                throw new Exception("无法保存下载的安装包");
            }
            promoted = true;
            JSONObject doneProg = new JSONObject();
            doneProg.put("phase", "verified");
            doneProg.put("loaded", loaded);
            doneProg.put("total", loaded);
            doneProg.put("pct", 100);
            doneProg.put("versionName", ver.optString("versionName", ""));
            doneProg.put("versionCode", ver.optLong("versionCode", 0L));
            doneProg.put("sha256", actualSha);
            deliverUpdateProgress(cbId, doneProg);

            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    launchVerifiedApkInstaller(cbId);
                }
            });
        } catch (Exception e) {
            if (apkDlCancelled.get() || apkDlSeq.get() != mySeq) {
                JSONObject cMsg = new JSONObject();
                try { cMsg.put("phase", "cancelled"); } catch (Exception ignored) {}
                deliverUpdateProgress(cbId, cMsg);
            } else {
                MirrorNativeKit.appendDiagLogEx(this, "WARN", "update", startUrl, 0,
                        "更新包下载失败: " + MirrorNativeKit.formatThrowableBrief(e), false);
                JSONObject err = new JSONObject();
                try {
                    err.put("phase", "error");
                    err.put("error", e.getMessage() != null ? e.getMessage() : "下载失败");
                } catch (Exception ignored) {}
                deliverUpdateProgress(cbId, err);
            }
        } finally {
            activeApkDlConn.compareAndSet(conn, null);
            if (conn != null) {
                try { conn.disconnect(); } catch (Exception ignored) {}
            }
            if (!promoted && partFile.exists()) {
                try { partFile.delete(); } catch (Exception ignored) {}
            }
        }
    }

    private void launchVerifiedApkInstaller(final String cbId) {
        File apkFile = ApkUpdateProvider.getApkFile(this);
        JSONObject ver = verifyDownloadedApkFile(apkFile);
        if (!ver.optBoolean("valid", false)) {
            JSONObject err = new JSONObject();
            try {
                err.put("phase", "error");
                err.put("error", ver.optString("error", "未找到有效安装包，请重新下载"));
            } catch (Exception ignored) {}
            deliverUpdateProgress(cbId, err);
            return;
        }
        if (Build.VERSION.SDK_INT >= 26) {
            boolean canInst = false;
            try { canInst = getPackageManager().canRequestPackageInstalls(); } catch (Exception ignored) {}
            if (!canInst) {
                pendingInstallCb = cbId;
                JSONObject needP = new JSONObject();
                try {
                    needP.put("phase", "need_perm");
                    needP.put("versionName", ver.optString("versionName", ""));
                    needP.put("versionCode", ver.optLong("versionCode", 0L));
                } catch (Exception ignored) {}
                deliverUpdateProgress(cbId, needP);
                try {
                    Intent permIntent = new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                            Uri.parse("package:" + getPackageName()));
                    startActivityForResult(permIntent, REQ_INSTALL_UNKNOWN_APP);
                } catch (Exception e) {
                    pendingInstallCb = null;
                    JSONObject err = new JSONObject();
                    try {
                        err.put("phase", "error");
                        err.put("error", "无法打开「安装未知应用」权限设置，请到系统设置手动开启");
                    } catch (Exception ignored) {}
                    deliverUpdateProgress(cbId, err);
                }
                return;
            }
        }
        try {
            Intent installIntent = new Intent(Intent.ACTION_VIEW);
            installIntent.setDataAndType(ApkUpdateProvider.APK_URI, "application/vnd.android.package-archive");
            installIntent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_ACTIVITY_NEW_TASK);
            startActivity(installIntent);
            JSONObject inst = new JSONObject();
            inst.put("phase", "installing");
            inst.put("versionName", ver.optString("versionName", ""));
            inst.put("versionCode", ver.optLong("versionCode", 0L));
            deliverUpdateProgress(cbId, inst);
        } catch (Exception e) {
            MirrorNativeKit.appendDiagLogEx(this, "ERR", "update", "install", 0,
                    MirrorNativeKit.formatThrowableBrief(e), false);
            JSONObject err = new JSONObject();
            try {
                err.put("phase", "error");
                err.put("error", "无法拉起系统安装器: " + String.valueOf(e.getMessage()));
            } catch (Exception ignored) {}
            deliverUpdateProgress(cbId, err);
        }
    }

    private String stageVaultFromBackupJson(String plainJson) {
        try {
            long now = System.currentTimeMillis();
            for (Map.Entry<String, Long> ent : stagedVaultTimes.entrySet()) {
                if (now - ent.getValue().longValue() > 120000L) {
                    stagedVaultImports.remove(ent.getKey());
                    stagedVaultTimes.remove(ent.getKey());
                }
            }
            JSONObject root = new JSONObject(plainJson);
            JSONObject vaultObj = root.optJSONObject("vault");
            if (vaultObj != null && vaultObj.length() > 0) {
                String stageId = "vs_" + genNonce();
                stagedVaultImports.put(stageId, vaultObj);
                stagedVaultTimes.put(stageId, now);
                JSONArray keyList = new JSONArray();
                Iterator<String> it = vaultObj.keys();
                while (it.hasNext()) {
                    keyList.put(it.next());
                }
                root.remove("vault");
                root.put("vaultStageId", stageId);
                root.put("vaultKeys", keyList);
                return root.toString();
            }
        } catch (Exception ignored) {}
        return plainJson;
    }

    private JSONObject enrichBackupJson(String baseJson, boolean includeVault,
                                        String vaultKeysJson, boolean includeCookies) throws Exception {
        JSONObject root = new JSONObject(baseJson == null ? "{}" : baseJson);
        int vaultCount = 0;
        int cookieCount = 0;
        if (includeVault) {
            JSONObject vaultObj = new JSONObject();
            LinkedHashSet<String> keysToRead = new LinkedHashSet<String>();
            if (vaultKeysJson != null && vaultKeysJson.length() > 2) {
                try {
                    JSONArray ka = new JSONArray(vaultKeysJson);
                    for (int i = 0; i < ka.length(); i++) {
                        String k = ka.optString(i, "");
                        if (k != null && VAULT_PW_KEY_RE.matcher(k).matches()) keysToRead.add(k);
                    }
                } catch (Exception ignored) {}
            }
            for (String vk : keysToRead) {
                String plain = vaultRead(vk);
                if (plain != null && plain.length() > 0) {
                    try {
                        vaultObj.put(vk, new JSONObject(plain));
                        vaultCount++;
                    } catch (Exception ignored) {}
                }
            }
            if (vaultCount > 0) root.put("vault", vaultObj);
        }
        if (includeCookies) {
            JSONObject cookiesWrap = new JSONObject();
            JSONObject acctCkObj = new JSONObject();
            JSONObject liveCkObj = new JSONObject();
            synchronized (MirrorNativeKit.COOKIE_VAULT_LOCK) {
                try {
                    SharedPreferences sp = getSharedPreferences(ACCT_COOKIE_PREFS, MODE_PRIVATE);
                    Map<String, ?> allC = sp.getAll();
                    if (allC != null) {
                        for (Map.Entry<String, ?> ent : allC.entrySet()) {
                            String k = ent.getKey();
                            Object v = ent.getValue();
                            if (k != null && k.startsWith("ck|") && v instanceof String && ((String) v).length() > 2) {
                                String dec = MirrorNativeKit.decryptPrefValue(MainActivity.this, (String) v);
                                if (dec != null && dec.length() > 2) {
                                    acctCkObj.put(k, dec);
                                    cookieCount++;
                                }
                            }
                        }
                    }
                } catch (Exception ignored) {}
            }
            try {
                JSONArray stArr = root.optJSONArray("stations");
                if (stArr != null) {
                    CookieManager cm = CookieManager.getInstance();
                    cm.flush();
                    LinkedHashSet<String> orgs = new LinkedHashSet<String>();
                    for (int i = 0; i < stArr.length(); i++) {
                        JSONObject so = stArr.optJSONObject(i);
                        if (so == null) continue;
                        String o1 = originOfUrl(so.optString("siteUrl", ""));
                        if (o1.length() > 0) orgs.add(o1);
                        String o2 = originOfUrl(so.optString("apiHost", ""));
                        if (o2.length() > 0) orgs.add(o2);
                    }
                    for (String org : orgs) {
                        String ck = cm.getCookie(org);
                        if (ck != null && ck.length() > 0) {
                            liveCkObj.put(org, ck);
                            cookieCount++;
                        }
                    }
                }
            } catch (Exception ignored) {}
            cookiesWrap.put("acct", acctCkObj);
            cookiesWrap.put("live", liveCkObj);
            if (cookieCount > 0) root.put("cookies", cookiesWrap);
        }
        root.put("_metaVaultCount", vaultCount);
        root.put("_metaCookieCount", cookieCount);
        return root;
    }

    private void applyFlagSecure() {
        try {
            String lm = MirrorNativeKit.getLockMode(this);
            if ("launch".equals(lm) || "sensitive".equals(lm)) {
                getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
            } else {
                getWindow().clearFlags(WindowManager.LayoutParams.FLAG_SECURE);
            }
        } catch (Exception ignored) {}
    }

    @SuppressWarnings("deprecation")
    private boolean launchDeviceCredentialFallback(final String title, final String subtitle, final String callbackId) {
        try {
            KeyguardManager km = (KeyguardManager) getSystemService(Context.KEYGUARD_SERVICE);
            if (km != null && km.isDeviceSecure()) {
                Intent i = km.createConfirmDeviceCredentialIntent(title, subtitle);
                if (i != null) {
                    if (pendingBiometricCb != null && !pendingBiometricCb.equals(callbackId)) {
                        deliverBackupResult("__museBiometricResult", pendingBiometricCb, "{\"ok\":false,\"cancelled\":true}");
                    }
                    pendingBiometricCb = callbackId;
                    startActivityForResult(i, REQ_AUTH_CRED);
                    return true;
                }
            }
        } catch (Exception ignored) {}
        return false;
    }

    @SuppressWarnings("deprecation")
    private void startBiometricPrompt(final String title, final String subtitle, final String callbackId) {
        final String t = (title != null && title.length() > 0) ? title : "身份验证";
        final String sub = (subtitle != null && subtitle.length() > 0) ? subtitle : "请验证指纹、面容或锁屏密码";
        if (activeBioCancel != null) {
            try { activeBioCancel.cancel(); } catch (Exception ignored) {}
            activeBioCancel = null;
        }
        if (Build.VERSION.SDK_INT >= 28) {
            try {
                BiometricPrompt.Builder b = new BiometricPrompt.Builder(this)
                        .setTitle(t)
                        .setSubtitle(sub);
                if (Build.VERSION.SDK_INT >= 30) {
                    b.setAllowedAuthenticators(
                            BiometricManager.Authenticators.BIOMETRIC_STRONG
                                    | BiometricManager.Authenticators.DEVICE_CREDENTIAL);
                } else if (Build.VERSION.SDK_INT == 29) {
                    b.setDeviceCredentialAllowed(true);
                } else {
                    b.setNegativeButton("取消", getMainExecutor(), new DialogInterface.OnClickListener() {
                        @Override
                        public void onClick(DialogInterface dialog, int which) {
                            deliverBackupResult("__museBiometricResult", callbackId, "{\"ok\":false,\"cancelled\":true}");
                        }
                    });
                }
                BiometricPrompt bp = b.build();
                CancellationSignal cs = new CancellationSignal();
                activeBioCancel = cs;
                bp.authenticate(cs, getMainExecutor(), new BiometricPrompt.AuthenticationCallback() {
                    @Override
                    public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                        if (activeBioCancel == cs) activeBioCancel = null;
                        lastNativeBioAuthAt = System.currentTimeMillis();
                        MirrorNativeKit.haptic(MainActivity.this, "success");
                        deliverBackupResult("__museBiometricResult", callbackId, "{\"ok\":true}");
                    }
                    @Override
                    public void onAuthenticationError(int errorCode, CharSequence errString) {
                        if (activeBioCancel == cs) activeBioCancel = null;
                        if (Build.VERSION.SDK_INT < 30 && (errorCode == 1 || errorCode == 7 || errorCode == 9
                                || errorCode == 11 || errorCode == 12 || errorCode == 14)) {
                            if (launchDeviceCredentialFallback(t, sub, callbackId)) return;
                        }
                        JSONObject o = new JSONObject();
                        try {
                            o.put("ok", false);
                            o.put("error", errString != null ? errString.toString() : "验证取消");
                        } catch (Exception ignored) {}
                        deliverBackupResult("__museBiometricResult", callbackId, o.toString());
                    }
                });
                return;
            } catch (Exception ignored) {}
        }
        if (launchDeviceCredentialFallback(t, sub, callbackId)) return;
        boolean confirmedUnsecured = false;
        try {
            KeyguardManager km = (KeyguardManager) getSystemService(Context.KEYGUARD_SERVICE);
            confirmedUnsecured = (km != null && !km.isDeviceSecure());
        } catch (Exception ignored) {}
        boolean lockEnabled = !"off".equals(MirrorNativeKit.getLockMode(this));
        if (confirmedUnsecured && !lockEnabled) {
            deliverBackupResult("__museBiometricResult", callbackId, "{\"ok\":true,\"unsupported\":true}");
        } else {
            deliverBackupResult("__museBiometricResult", callbackId, "{\"ok\":false,\"error\":\"身份验证组件不可用\"}");
        }
    }

    private void handleShortcutIntent(Intent intent, boolean dispatchImmediately) {
        if (intent == null) return;
        Uri data = intent.getData();
        if (data == null) return;
        if (!"mirror".equals(data.getScheme()) || !"action".equals(data.getHost())) return;
        String path = data.getPath();
        if (path == null) return;
        String act = path.startsWith("/") ? path.substring(1) : path;
        if (!"checkin".equals(act) && !"conn".equals(act) && !"add".equals(act)) return;
        if (dispatchImmediately && mainPageLoaded && webView != null && webView.getProgress() >= 100) {
            pendingShortcutAction.set(null);
            final String fAct = act;
            uiHandler.postDelayed(new Runnable() {
                @Override
                public void run() {
                    if (webView != null) {
                        webView.evaluateJavascript(
                                "window.__mirrorShortcutAction && window.__mirrorShortcutAction("
                                        + JSONObject.quote(fAct) + ")",
                                null);
                    }
                }
            }, 220);
        } else {
            pendingShortcutAction.set(act);
        }
    }

    private void deliverBackupResult(final String fnName, final String callbackId, final String payload) {
        final String safePayload = safeJsonObjectPayload(payload);
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                if (webView != null) {
                    webView.evaluateJavascript(
                            "window." + fnName + " && window." + fnName + "("
                                    + JSONObject.quote(callbackId) + ", " + safePayload + ")",
                            null);
                }
            }
        });
    }

    private String queryDisplayName(Uri uri) {
        if (uri == null) return "";
        Cursor cursor = null;
        try {
            cursor = getContentResolver().query(uri, new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null);
            if (cursor != null && cursor.moveToFirst()) {
                int idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (idx >= 0) {
                    String n = cursor.getString(idx);
                    if (n != null) return n;
                }
            }
        } catch (Exception ignored) {
        } finally {
            if (cursor != null) {
                try { cursor.close(); } catch (Exception ignored) {}
            }
        }
        String last = uri.getLastPathSegment();
        return last != null ? last : "";
    }

    /** System night mode from current configuration. */
    private boolean isNightMode() {
        int mask = getResources().getConfiguration().uiMode
                & Configuration.UI_MODE_NIGHT_MASK;
        return mask == Configuration.UI_MODE_NIGHT_YES;
    }

    /** Effective dark state honoring the user's persisted in-app preference. */
    private boolean resolveEffectiveDark() {
        String tm = MirrorNativeKit.getThemeMode(this);
        if ("dark".equals(tm)) return true;
        if ("light".equals(tm)) return false;
        return isNightMode();
    }

    /** Keep native chrome (window bg, root, cover, status/nav bars) in step with the mode,
     *  so nothing flashes black or the wrong color around the WebView. */
    private void applyChrome(boolean night) {
        currentDark = night;
        int bg = night ? BG_DARK : BG_LIGHT;
        Window w = getWindow();
        w.setBackgroundDrawable(new ColorDrawable(bg));
        w.setStatusBarColor(bg);
        if (night || Build.VERSION.SDK_INT >= 26) {
            w.setNavigationBarColor(bg);
        } else {
            w.setNavigationBarColor(BG_DARK);
        }
        View decor = w.getDecorView();
        int vis = decor.getSystemUiVisibility();
        if (night) {
            vis &= ~View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR;
            if (Build.VERSION.SDK_INT >= 26) {
                vis &= ~View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
            }
        } else {
            vis |= View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR;
            if (Build.VERSION.SDK_INT >= 26) {
                vis |= View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
            }
        }
        decor.setSystemUiVisibility(vis);
        if (rootContainer != null) rootContainer.setBackgroundColor(bg);
        if (offscreenHost != null) offscreenHost.setBackgroundColor(bg);
        if (launchCover != null && !launchCoverDismissed) launchCover.setBackgroundColor(bg);
        if (webView != null) webView.setBackgroundColor(bg);
    }

    private void dismissLaunchCover() {
        if (launchCoverDismissed) return;
        launchCoverDismissed = true;
        final View cover = launchCover;
        if (cover == null) return;
        try {
            cover.animate().cancel();
            cover.animate()
                    .alpha(0f)
                    .setDuration(90L)
                    .withEndAction(new Runnable() {
                        @Override public void run() {
                            try {
                                cover.setVisibility(View.GONE);
                                if (cover.getParent() instanceof ViewGroup) {
                                    ((ViewGroup) cover.getParent()).removeView(cover);
                                }
                            } catch (Exception ignored) {}
                            if (launchCover == cover) launchCover = null;
                        }
                    })
                    .start();
        } catch (Exception e) {
            try { cover.setVisibility(View.GONE); } catch (Exception ignored) {}
            launchCover = null;
        }
    }

    /** Push system mode into the page; page resolves against user's themeMode. */
    private void injectNight() {
        if (webView == null) return;
        webView.evaluateJavascript(
                "window.__nativeDark&&window.__nativeDark(" + isNightMode() + ")",
                null);
    }

    private void syncNight() {
        applyChrome(resolveEffectiveDark());
        injectNight();
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        MirrorNativeKit.installCrashHandler(this);
        cleanupStaleDownloadedApk();
        applyFlagSecure();
        final boolean initDark = resolveEffectiveDark();
        final int initBg = initDark ? BG_DARK : BG_LIGHT;
        applyChrome(initDark);

        webView = new WebView(this);
        webView.setBackgroundColor(initBg);

        WebSettings settings = webView.getSettings();
        /* Same default UA the login window's WebView will present (neither
         * activity overrides it) — captured once for the bridge requests. */
        webUa = settings.getUserAgentString();
        MirrorNativeKit.setWebUa(this, webUa);
        settings.setJavaScriptEnabled(true);
        // DOM storage ON: the page persists custom station names in localStorage.
        settings.setDomStorageEnabled(true);
        settings.setAllowFileAccess(true);
        settings.setAllowContentAccess(false);
        settings.setAllowFileAccessFromFileURLs(false);
        settings.setAllowUniversalAccessFromFileURLs(false);
        // Page carries its own viewport meta (width=device-width); keep WebView
        // at 1:1 so the 390px design renders as designed, no overview zoom-out.
        settings.setLoadWithOverviewMode(false);
        settings.setUseWideViewPort(false);
        /* v2.3.7：主界面禁止双指放大——原生层三关全关（页面层另有
           viewport maximum-scale=1/user-scalable=no 与 touch-action 兜底）。
           只改主 WebView；登录窗 LoginActivity 的站点页可能需要缩放，不动。
           离屏的 webFetch/webAct WebView 用户摸不到，不在此列。 */
        settings.setSupportZoom(false);
        settings.setBuiltInZoomControls(false);
        settings.setDisplayZoomControls(false);
        /* v2.3.8：关掉主 WebView 自带的 overscroll 拉伸/光晕——纵向回弹
           由页面自研橡皮筋接管（design-final.html 的 .wrap 回弹层，
           SPRING_PAGE 弹簧归位），两套效果同开会出双影。只改主界面；
           登录窗 LoginActivity 不动。 */
        webView.setOverScrollMode(View.OVER_SCROLL_NEVER);

        // External http(s) links (each station's "官方网站" entry) must open in
        // the system browser, not inside this WebView.
        webView.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                Uri uri = request != null ? request.getUrl() : null;
                if (uri == null) return true;
                String url = uri.toString();
                if ("file:///android_asset/design-final.html".equals(url)
                        || url.startsWith("file:///android_asset/design-final.html#")) {
                    return false;
                }
                if (MirrorNativeKit.isHttpOrHttpsUrl(url)) {
                    try {
                        startActivity(new Intent(Intent.ACTION_VIEW, uri));
                    } catch (ActivityNotFoundException ignored) {
                    }
                    return true;
                }
                return true;
            }

            @Override
            public void onReceivedError(WebView view, WebResourceRequest request, WebResourceError error) {
                if (request != null && !request.isForMainFrame()) return;
                String u = (request != null && request.getUrl() != null) ? request.getUrl().toString() : "main";
                String msg = (Build.VERSION.SDK_INT >= 23 && error != null)
                        ? ("code=" + error.getErrorCode() + " " + String.valueOf(error.getDescription()))
                        : "main webview error";
                MirrorNativeKit.appendDiagLogEx(MainActivity.this, "ERR", "webview-err", u, 0, msg, false);
            }

            @Override
            public boolean onRenderProcessGone(WebView view, RenderProcessGoneDetail detail) {
                boolean crashed = Build.VERSION.SDK_INT >= 26 && detail != null && detail.didCrash();
                MirrorNativeKit.appendDiagLogEx(MainActivity.this, "CRASH", "webview-crash", "main", 0,
                        "主界面 WebView 渲染进程崩溃 didCrash=" + crashed, true);
                return false;
            }

            @Override
            public void onPageCommitVisible(WebView view, String url) {
                super.onPageCommitVisible(view, url);
                uiHandler.postDelayed(new Runnable() {
                    @Override public void run() { dismissLaunchCover(); }
                }, 40L);
            }

            @Override
            public void onPageFinished(WebView view, String url) {
                mainPageLoaded = true;
                injectNight();
                dismissLaunchCover();
            }
        });

        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onConsoleMessage(ConsoleMessage cm) {
                if (cm != null && cm.messageLevel() == ConsoleMessage.MessageLevel.ERROR) {
                    String src = (cm.sourceId() != null ? cm.sourceId() : "page") + ":" + cm.lineNumber();
                    MirrorNativeKit.appendDiagLogEx(MainActivity.this, "ERR", "js-console", src, 0,
                            cm.message() != null ? cm.message() : "console.error", false);
                }
                return super.onConsoleMessage(cm);
            }

            @Override
            public boolean onShowFileChooser(WebView view, ValueCallback<Uri[]> filePathCallback,
                                             FileChooserParams fileChooserParams) {
                if (pendingFileChooserCb != null) {
                    try { pendingFileChooserCb.onReceiveValue(null); } catch (Exception ignored) {}
                    pendingFileChooserCb = null;
                }
                pendingFileChooserCb = filePathCallback;
                try {
                    Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                    intent.addCategory(Intent.CATEGORY_OPENABLE);
                    intent.setType("*/*");
                    startActivityForResult(intent, REQ_FILE_CHOOSER);
                    return true;
                } catch (Exception e) {
                    pendingFileChooserCb = null;
                    return false;
                }
            }
        });

        webView.addJavascriptInterface(new Bridge(), "AndroidBridge");
        museBridge = new MuseBridge();
        webView.addJavascriptInterface(museBridge, "MuseBridge");
        rootContainer = new FrameLayout(this);
        rootContainer.setBackgroundColor(initBg);
        offscreenHost = new FrameLayout(this);
        offscreenHost.setBackgroundColor(initBg);
        offscreenHost.setClickable(false);
        offscreenHost.setFocusable(false);
        if (Build.VERSION.SDK_INT >= 19) {
            offscreenHost.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS);
        }
        launchCover = new View(this);
        launchCover.setBackgroundColor(initBg);
        launchCover.setClickable(false);
        launchCover.setFocusable(false);
        rootContainer.addView(offscreenHost, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT));
        rootContainer.addView(webView, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT));
        rootContainer.addView(launchCover, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT));
        setContentView(rootContainer);
        MirrorNativeKit.ensureNotificationChannels(this);
        handleShortcutIntent(getIntent(), false);
        applyChrome(initDark);
        webView.loadUrl("file:///android_asset/design-final.html");
        uiHandler.postDelayed(new Runnable() {
            @Override public void run() { dismissLaunchCover(); }
        }, 700L);
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleShortcutIntent(intent, true);
        if (webView != null && webView.getProgress() >= 100) {
            dismissLaunchCover();
        }
    }

    @Override
    public void onConfigurationChanged(Configuration newConfig) {
        super.onConfigurationChanged(newConfig);
        // configChanges="uiMode": system dark/light toggled while the app is
        // alive — refresh in place instead of recreating the WebView.
        syncNight();
    }

    @Override
    protected void onResume() {
        super.onResume();
        applyFlagSecure();
        if (webView != null) {
            try { webView.onResume(); } catch (Exception ignored) {}
            try { webView.resumeTimers(); } catch (Exception ignored) {}
            if (webView.getProgress() >= 100) {
                dismissLaunchCover();
            }
            try { webView.invalidate(); } catch (Exception ignored) {}
        }
        for (int i = 0; i < WEB_FETCH_POOL_SIZE; i++) {
            if (webFetchViews[i] != null) {
                try { webFetchViews[i].onResume(); } catch (Exception ignored) {}
            }
        }
        syncNight();
        if (webView != null && mainPageLoaded) {
            webView.evaluateJavascript("window.__mirrorOnNativeResume && window.__mirrorOnNativeResume()", null);
        }
    }

    @Override
    protected void onPause() {
        if (activeBioCancel != null) {
            try { activeBioCancel.cancel(); } catch (Exception ignored) {}
            activeBioCancel = null;
        }
        if (webView != null) {
            try { webView.onPause(); } catch (Exception ignored) {}
        }
        for (int i = 0; i < WEB_FETCH_POOL_SIZE; i++) {
            if (webFetchViews[i] != null && webFetchCurrents[i] == null && !webFetchLoading[i]) {
                try { webFetchViews[i].onPause(); } catch (Exception ignored) {}
            }
        }
        try { CookieManager.getInstance().flush(); } catch (Exception ignored) {}
        super.onPause();
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQ_NOTIF_PERM && webView != null) {
            boolean granted = MirrorNativeKit.canPostNotifications(this);
            webView.evaluateJavascript(
                    "window.__museNotifPermResult && window.__museNotifPermResult(" + granted + ")", null);
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_INSTALL_UNKNOWN_APP) {
            String cb = pendingInstallCb;
            pendingInstallCb = null;
            if (cb != null) {
                boolean granted = Build.VERSION.SDK_INT < 26 || getPackageManager().canRequestPackageInstalls();
                if (granted) {
                    launchVerifiedApkInstaller(cb);
                } else {
                    JSONObject err = new JSONObject();
                    try {
                        err.put("phase", "perm_denied");
                        err.put("error", "未开启「允许安装未知应用」权限 · 开启后点「立即安装」即可");
                    } catch (Exception ignored) {}
                    deliverUpdateProgress(cb, err);
                }
            }
            return;
        }
        if (requestCode == REQ_AUTH_CRED) {
            String cb = pendingBiometricCb;
            pendingBiometricCb = null;
            if (resultCode == RESULT_OK) {
                lastNativeBioAuthAt = System.currentTimeMillis();
            }
            if (cb != null) {
                deliverBackupResult("__museBiometricResult", cb,
                        resultCode == RESULT_OK ? "{\"ok\":true}" : "{\"ok\":false,\"cancelled\":true}");
            }
            return;
        }
        if (requestCode == REQ_FILE_CHOOSER) {
            ValueCallback<Uri[]> cb = pendingFileChooserCb;
            pendingFileChooserCb = null;
            if (cb != null) {
                Uri[] resUris = (resultCode == RESULT_OK && data != null && data.getData() != null)
                        ? new Uri[]{data.getData()} : null;
                try { cb.onReceiveValue(resUris); } catch (Exception ignored) {}
            }
            return;
        }
        if (requestCode == REQ_PICK_BACKUP) {
            final String cb = pendingPickBackupCb;
            pendingPickBackupCb = null;
            if (cb == null) return;
            if (resultCode != RESULT_OK || data == null || data.getData() == null) {
                deliverBackupResult("__museBackupPicked", cb, "{\"ok\":false,\"cancelled\":true}");
                return;
            }
            final Uri uri = data.getData();
            new Thread(new Runnable() {
                @Override
                public void run() {
                    JSONObject res = new JSONObject();
                    InputStream is = null;
                    try {
                        is = getContentResolver().openInputStream(uri);
                        if (is == null) throw new Exception("无法打开所选文件");
                        ByteArrayOutputStream bos = new ByteArrayOutputStream();
                        byte[] buf = new byte[8192];
                        int n;
                        int total = 0;
                        while ((n = is.read(buf)) != -1) {
                            total += n;
                            if (total > 8 * 1024 * 1024) {
                                throw new Exception("文件过大（超过 8MB）");
                            }
                            bos.write(buf, 0, n);
                        }
                        res.put("ok", true);
                        res.put("name", queryDisplayName(uri));
                        res.put("content", stageVaultFromBackupJson(new String(bos.toByteArray(), "UTF-8")));
                    } catch (Exception e) {
                        try {
                            res.put("ok", false);
                            res.put("error", String.valueOf(e.getMessage() != null ? e.getMessage() : e));
                        } catch (Exception ignored) {}
                    } finally {
                        if (is != null) try { is.close(); } catch (Exception ignored) {}
                    }
                    deliverBackupResult("__museBackupPicked", cb, res.toString());
                }
            }).start();
            return;
        }
        if (requestCode == REQ_CREATE_BACKUP) {
            final String cb = pendingCreateBackupCb;
            final String content = pendingCreateBackupContent;
            final String fname = pendingCreateBackupName;
            final int vc = pendingCreateVaultCount;
            final int cc = pendingCreateCookieCount;
            final boolean fEnc = pendingCreateEncrypted;
            pendingCreateBackupCb = null;
            pendingCreateBackupContent = null;
            pendingCreateBackupName = null;
            if (cb == null) return;
            if (resultCode != RESULT_OK || data == null || data.getData() == null || content == null) {
                deliverBackupResult("__museBackupSaved", cb, "{\"ok\":false,\"error\":\"已取消保存\"}");
                return;
            }
            final Uri uri = data.getData();
            new Thread(new Runnable() {
                @Override
                public void run() {
                    JSONObject res = new JSONObject();
                    OutputStream os = null;
                    try {
                        os = getContentResolver().openOutputStream(uri);
                        if (os == null) throw new Exception("无法写入目标文件");
                        os.write(content.getBytes("UTF-8"));
                        os.flush();
                        String dName = queryDisplayName(uri);
                        res.put("ok", true);
                        res.put("filename", dName.length() > 0 ? dName : fname);
                        res.put("path", dName.length() > 0 ? dName : fname);
                        res.put("encrypted", fEnc);
                        res.put("vaultCount", vc);
                        res.put("cookieCount", cc);
                    } catch (Exception e) {
                        try {
                            res.put("ok", false);
                            res.put("error", String.valueOf(e.getMessage() != null ? e.getMessage() : e));
                        } catch (Exception ignored) {}
                    } finally {
                        if (os != null) try { os.close(); } catch (Exception ignored) {}
                    }
                    deliverBackupResult("__museBackupSaved", cb, res.toString());
                }
            }).start();
            return;
        }
        if (requestCode != REQ_WEB || pendingWebCb == null) return;
        String cb = pendingWebCb;
        pendingWebCb = null;
        JSONObject res = new JSONObject();
        try {
            res.put("ok", resultCode == RESULT_OK);
            if (data != null) {
                String t = data.getStringExtra(LoginActivity.RESULT_TOKEN);
                String r = data.getStringExtra(LoginActivity.RESULT_REFRESH);
                String u = data.getStringExtra(LoginActivity.RESULT_USER);
                if (t != null) res.put("token", t);
                if (r != null) res.put("refresh", r);
                if (u != null) res.put("user", u);
                /* v2.2.4: user id the probe read from the site's stored
                 * user object (drives the New-Api-User header page-side). */
                String uid = data.getStringExtra(LoginActivity.RESULT_USER_ID);
                if (uid != null && uid.length() > 0) res.put("userId", uid);
                /* v2.5.3: 「设为签到页」捕获的当前地址，页面侧存 ckPage */
                String cku = data.getStringExtra(LoginActivity.RESULT_CK_URL);
                if (cku != null && cku.length() > 0) res.put("ckUrl", cku);
                String ckSel = data.getStringExtra(LoginActivity.RESULT_CK_BTN_SEL);
                if (ckSel != null && ckSel.length() > 0) res.put("ckBtnSelector", ckSel);
                String ckTxt = data.getStringExtra(LoginActivity.RESULT_CK_BTN_TEXT);
                if (ckTxt != null && ckTxt.length() > 0) res.put("ckBtnText", ckTxt);
                String ckSteps = data.getStringExtra(LoginActivity.RESULT_CK_STEPS);
                if (ckSteps != null && ckSteps.length() > 0) {
                    try { res.put("ckSteps", new JSONArray(ckSteps)); }
                    catch (Exception ignored) {}
                }
                /* v2.2.3: the login window's in-page probe report (which
                 * transport worked + response bodies already read). */
                String pr = data.getStringExtra(LoginActivity.RESULT_PROBE);
                if (pr != null && pr.length() > 0) {
                    try { res.put("probe", new JSONObject(pr)); }
                    catch (Exception ignored) {}
                }
                String ckr = data.getStringExtra(LoginActivity.RESULT_CK_RESULT);
                if (ckr != null && ckr.length() > 0) {
                    try { res.put("ckResult", new JSONObject(ckr)); }
                    catch (Exception ignored) {}
                }
                String lsSnap = data.getStringExtra(LoginActivity.RESULT_LS_SNAP);
                if (lsSnap != null && lsSnap.length() > 0) {
                    try { res.put("lsSnap", new JSONObject(lsSnap)); }
                    catch (Exception ignored) {}
                }
            }
        } catch (Exception ignored) {
        }
        if (webView != null) {
            webView.evaluateJavascript(
                    "window.__museWebDone && window.__museWebDone("
                            + JSONObject.quote(cb) + ", " + safeJsonObjectPayload(res.toString()) + ")",
                    null);
        }
    }

    @Override
    public void onBackPressed() {
        if (webView == null || !mainPageLoaded) {
            exitOnBack();
            return;
        }
        final boolean[] handled = new boolean[]{false};
        final Runnable watchdog = new Runnable() {
            @Override public void run() {
                if (!handled[0]) {
                    handled[0] = true;
                    exitOnBack();
                }
            }
        };
        uiHandler.postDelayed(watchdog, 500L);
        webView.evaluateJavascript(
                "(function(){try{return !!(window.handleNativeBack&&window.handleNativeBack());}catch(e){return false;}})()",
                new ValueCallback<String>() {
                    @Override
                    public void onReceiveValue(String value) {
                        if (handled[0]) return;
                        handled[0] = true;
                        uiHandler.removeCallbacks(watchdog);
                        if (!"true".equals(value)) exitOnBack();
                    }
                });
    }

    private void exitOnBack() {
        if (isFinishing() || isDestroyed()) return;
        super.onBackPressed();
    }

    private static void safeDestroyWebView(WebView wv) {
        if (wv == null) return;
        try { wv.stopLoading(); } catch (Exception ignored) {}
        try {
            if (wv.getParent() instanceof ViewGroup) {
                ((ViewGroup) wv.getParent()).removeView(wv);
            }
        } catch (Exception ignored) {}
        try { wv.destroy(); } catch (Exception ignored) {}
    }

    @Override
    protected void onDestroy() {
        if (activeBioCancel != null) {
            try { activeBioCancel.cancel(); } catch (Exception ignored) {}
            activeBioCancel = null;
        }
        uiHandler.removeCallbacksAndMessages(null);
        webLoginPwCreds.clear();
        stagedVaultImports.clear();
        stagedVaultTimes.clear();
        webActQueue.clear();
        webLoginQueue.clear();
        webLsQueue.clear();
        webCopyQueue.clear();
        webFetchQueue.clear();
        if (offscreenHost != null) {
            try { offscreenHost.removeAllViews(); } catch (Exception ignored) {}
        }
        WebView[] offscreens = new WebView[]{webLsView, webCopyView, webLoginView};
        for (WebView wv : offscreens) {
            safeDestroyWebView(wv);
        }
        for (int fi = 0; fi < WEB_FETCH_POOL_SIZE; fi++) {
            safeDestroyWebView(webFetchViews[fi]);
            webFetchViews[fi] = null;
            webFetchCurrents[fi] = null;
            webFetchCurrentUrls[fi] = null;
            webFetchNonces[fi] = null;
            webFetchOrigins[fi] = null;
            webFetchPendingReq[fi] = null;
            webFetchLoading[fi] = false;
        }
        for (int wi = 0; wi < WEB_ACT_POOL_SIZE; wi++) {
            safeDestroyWebView(webActViews[wi]);
            webActViews[wi] = null;
            webActCurrents[wi] = null;
            webActNonces[wi] = null;
            webActOrigins[wi] = null;
            webActHints[wi] = null;
            webActEvalTasks[wi] = null;
        }
        webLsView = null; webCopyView = null; webLoginView = null;
        cancelApkDownloadInternal();
        cancelAllHttpInternal();
        if (museBridge != null) { museBridge.shutdownPool(); museBridge = null; }
        launchCover = null;
        offscreenHost = null;
        safeDestroyWebView(webView);
        webView = null;
        rootContainer = null;
        super.onDestroy();
    }
}
