package com.adcc.relaypreview;

import android.app.AlarmManager;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.job.JobInfo;
import android.app.job.JobScheduler;
import android.appwidget.AppWidgetManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.PersistableBundle;
import android.os.VibrationEffect;
import android.os.Vibrator;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import android.webkit.CookieManager;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.Socket;
import java.net.URL;
import java.net.URLEncoder;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.Collections;
import java.util.Comparator;
import java.util.Date;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

public final class MirrorNativeKit {

    public static final String PREF_STORE = "relay_store";
    public static final String PREF_ACCT_COOKIES = "relay_acct_cookies";
    public static final String PREF_NATIVE = "relay_native_v4";
    public static final String PREF_VAULT = "relay_vault";

    public static final String ACTION_DAILY_ALARM = "com.adcc.relaypreview.ACTION_DAILY_ALARM";
    public static final String ACTION_WIDGET_REFRESH = "com.adcc.relaypreview.ACTION_WIDGET_REFRESH";
    public static final String ACTION_WIDGET_CHECKIN = "com.adcc.relaypreview.ACTION_WIDGET_CHECKIN";
    public static final String EXTRA_INTERNAL_SIG = "mirror_internal_sig";

    public static final String CHANNEL_CHECKIN = "mirror_checkin";
    public static final String CHANNEL_ALERT = "mirror_alert";

    public static final int JOB_ID_PERIODIC = 4201;
    public static final int JOB_ID_ONESHOT = 4202;
    public static final int JOB_ID_ONESHOT_REFRESH = 4202;
    public static final int JOB_ID_ONESHOT_CHECKIN = 4203;

    private static final String VAULT_KEY_ALIAS = "relay_vault";
    private static final String ENC_PREFIX = "enc:v1:";
    private static final Object VAULT_LOCK = new Object();
    private static final Object BG_SYNC_LOCK = new Object();
    private static final Object DIAG_LOCK = new Object();
    private static final Object SIG_LOCK = new Object();
    private static final Object WIDGET_ACT_LOCK = new Object();
    private static final Object UPDATES_LOCK = new Object();
    private static final Object META_LOCK = new Object();
    private static final Object CRASH_LOCK = new Object();
    static final Object STORE_LOCK = new Object();
    static final Object COOKIE_VAULT_LOCK = new Object();
    private static volatile boolean crashHandlerInstalled = false;
    private static final int DIAG_MAX_ENTRIES = 200;

    private static final String KEY_HAPTICS = "haptics_enabled";
    private static final String KEY_PROXY_MAP = "proxy_map_json";
    private static final String KEY_DIAG_LOGS = "diag_logs_json";
    private static final String KEY_BG_META = "bg_stations_meta";
    private static final String KEY_BG_META_VER = "bg_stations_meta_ver";
    private static final String KEY_BG_SCHEDULE = "bg_schedule_cfg";
    private static final String KEY_BG_UPDATES = "bg_pending_updates";
    private static final String KEY_WIDGET_SNAP = "widget_snapshot_json";
    private static final String KEY_LOCK_MODE = "app_lock_mode";
    private static final String KEY_THEME_MODE = "app_theme_mode";
    private static final String KEY_WEBDAV_CFG = "webdav_cfg_json";
    private static final String KEY_WEBDAV_LAST_DAY = "webdav_last_sync_day";
    private static final String KEY_INTERNAL_SIG = "internal_broadcast_sig";
    private static final String KEY_LAST_WIDGET_ACT = "last_widget_action_ms";
    private static final String KEY_WEB_UA = "cached_web_ua";
    private static final String DEFAULT_WEB_UA = "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/126.0 Mobile Safari/537.36";

    private MirrorNativeKit() {}

    public static SharedPreferences nativePrefs(Context ctx) {
        return ctx.getApplicationContext().getSharedPreferences(PREF_NATIVE, Context.MODE_PRIVATE);
    }

    public static void setWebUa(Context ctx, String ua) {
        if (ctx == null || ua == null || ua.trim().length() < 12) return;
        nativePrefs(ctx).edit().putString(KEY_WEB_UA, ua.trim()).apply();
    }

    public static String getWebUa(Context ctx) {
        if (ctx == null) return DEFAULT_WEB_UA;
        String ua = nativePrefs(ctx).getString(KEY_WEB_UA, "");
        return (ua != null && ua.length() >= 12) ? ua : DEFAULT_WEB_UA;
    }

    public static String safeJsonObjectPayload(String payload) {
        try {
            return new JSONObject(payload).toString()
                    .replace("\u2028", "\\u2028")
                    .replace("\u2029", "\\u2029");
        } catch (Exception ignored) {
            return "{}";
        }
    }

    public static boolean isHttpOrHttpsUrl(String url) {
        if (url == null) return false;
        String t = url.trim();
        String low = t.toLowerCase(Locale.US);
        if (!(low.startsWith("https://") || low.startsWith("http://"))) return false;
        try {
            Uri u = Uri.parse(t);
            String host = u.getHost();
            return host != null && host.trim().length() > 0;
        } catch (Exception e) {
            return false;
        }
    }

    private static String getInternalBroadcastSecret(Context ctx) {
        synchronized (SIG_LOCK) {
            SharedPreferences sp = nativePrefs(ctx);
            String raw = sp.getString(KEY_INTERNAL_SIG, null);
            String sig = decryptPrefValue(ctx, raw);
            if (sig == null || sig.length() < 24) {
                byte[] buf = new byte[32];
                new SecureRandom().nextBytes(buf);
                sig = Base64.encodeToString(buf, Base64.NO_WRAP);
                sp.edit().putString(KEY_INTERNAL_SIG, encryptPrefValue(ctx, sig)).commit();
            }
            return sig;
        }
    }

    public static String getInternalBroadcastSig(Context ctx) {
        return getInternalBroadcastSig(ctx, "");
    }

    public static String getInternalBroadcastSig(Context ctx, String action) {
        String secret = getInternalBroadcastSecret(ctx);
        String msg = (action == null ? "" : action);
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes("UTF-8"), "HmacSHA256"));
            byte[] tag = mac.doFinal(("mirror-bcast-v1:" + msg).getBytes("UTF-8"));
            return Base64.encodeToString(tag, Base64.NO_WRAP);
        } catch (Exception e) {
            return secret;
        }
    }

    public static boolean verifyInternalBroadcast(Context ctx, Intent intent) {
        return verifyInternalBroadcast(ctx, intent, intent != null ? intent.getAction() : "");
    }

    public static boolean verifyInternalBroadcast(Context ctx, Intent intent, String expectedAction) {
        if (ctx == null || intent == null) return false;
        String got = intent.getStringExtra(EXTRA_INTERNAL_SIG);
        if (got == null || got.length() < 24) return false;
        String expected = getInternalBroadcastSig(ctx, expectedAction);
        try {
            return MessageDigest.isEqual(got.getBytes("UTF-8"), expected.getBytes("UTF-8"));
        } catch (Exception e) {
            return false;
        }
    }

    public static boolean allowWidgetActionNow(Context ctx) {
        synchronized (WIDGET_ACT_LOCK) {
            SharedPreferences sp = nativePrefs(ctx);
            long last = sp.getLong(KEY_LAST_WIDGET_ACT, 0L);
            long now = System.currentTimeMillis();
            if (now - last < 8000L) return false;
            sp.edit().putLong(KEY_LAST_WIDGET_ACT, now).apply();
            return true;
        }
    }

    public static String originOfUrl(String url) {
        if (url == null || url.trim().length() == 0) return "";
        try {
            Uri u = Uri.parse(url.trim());
            String scheme = u.getScheme() == null ? "" : u.getScheme().toLowerCase(Locale.US);
            if (!"https".equals(scheme) && !"http".equals(scheme)) return "";
            String host = u.getHost() == null ? "" : u.getHost().toLowerCase(Locale.US);
            if (host.length() == 0) return "";
            int port = u.getPort();
            boolean isDefaultPort = (port <= 0)
                    || ("https".equals(scheme) && port == 443)
                    || ("http".equals(scheme) && port == 80);
            return scheme + "://" + host + (isDefaultPort ? "" : (":" + port));
        } catch (Exception e) {
            return "";
        }
    }

    public static String hostOfUrl(String url) {
        if (url == null || url.length() == 0) return "";
        try {
            String h = Uri.parse(url).getHost();
            return h == null ? "" : h.toLowerCase(Locale.US);
        } catch (Exception e) {
            return "";
        }
    }

    private static String normalizeHttpUrl(String raw) throws Exception {
        String s = raw == null ? "" : raw.trim();
        if (s.length() == 0) throw new Exception("地址不能为空");
        if (!s.contains("://")) s = "https://" + s;
        if (!isHttpOrHttpsUrl(s)) {
            throw new Exception("仅支持 http:// 或 https:// 协议");
        }
        return s;
    }

    public static String todayStr() {
        return new SimpleDateFormat("yyyy-MM-dd", Locale.US).format(new Date());
    }

    public static String nowHm() {
        return new SimpleDateFormat("HH:mm", Locale.US).format(new Date());
    }

    public static boolean isHapticsEnabled(Context ctx) {
        return nativePrefs(ctx).getBoolean(KEY_HAPTICS, true);
    }

    public static void setHapticsEnabled(Context ctx, boolean on) {
        nativePrefs(ctx).edit().putBoolean(KEY_HAPTICS, on).apply();
    }

    @SuppressWarnings("deprecation")
    public static void haptic(Context ctx, String kind) {
        if (ctx == null || !isHapticsEnabled(ctx)) return;
        try {
            Vibrator v = (Vibrator) ctx.getSystemService(Context.VIBRATOR_SERVICE);
            if (v == null || !v.hasVibrator()) return;
            String k = kind == null ? "tap" : kind;
            if (Build.VERSION.SDK_INT >= 26) {
                if ("success".equals(k)) {
                    v.vibrate(VibrationEffect.createWaveform(
                            new long[]{0, 14, 38, 22}, new int[]{0, 80, 0, 120}, -1));
                } else if ("warn".equals(k)) {
                    v.vibrate(VibrationEffect.createOneShot(28, 145));
                } else if ("medium".equals(k)) {
                    v.vibrate(VibrationEffect.createOneShot(16, 95));
                } else if ("tick".equals(k)) {
                    v.vibrate(VibrationEffect.createOneShot(8, 42));
                } else {
                    v.vibrate(VibrationEffect.createOneShot(11, 55));
                }
            } else {
                long ms = "warn".equals(k) ? 28L : ("success".equals(k) ? 24L : ("medium".equals(k) ? 16L : 10L));
                v.vibrate(ms);
            }
        } catch (Exception ignored) {}
    }

    private static volatile SecretKey cachedVaultKey = null;

    private static SecretKey vaultKey() throws Exception {
        SecretKey k = cachedVaultKey;
        if (k != null) return k;
        synchronized (VAULT_LOCK) {
            if (cachedVaultKey != null) return cachedVaultKey;
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            if (ks.containsAlias(VAULT_KEY_ALIAS)) {
                cachedVaultKey = ((KeyStore.SecretKeyEntry) ks.getEntry(VAULT_KEY_ALIAS, null)).getSecretKey();
                return cachedVaultKey;
            }
            KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
            kg.init(new KeyGenParameterSpec.Builder(
                    VAULT_KEY_ALIAS,
                    KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setKeySize(256)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .build());
            cachedVaultKey = kg.generateKey();
            return cachedVaultKey;
        }
    }

    public static String encryptPrefValue(Context ctx, String plain) {
        if (plain == null) return null;
        if (plain.length() == 0) return "";
        synchronized (VAULT_LOCK) {
            try {
                Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
                c.init(Cipher.ENCRYPT_MODE, vaultKey());
                byte[] iv = c.getIV();
                byte[] ct = c.doFinal(plain.getBytes("UTF-8"));
                return ENC_PREFIX + Base64.encodeToString(iv, Base64.NO_WRAP) + ":" + Base64.encodeToString(ct, Base64.NO_WRAP);
            } catch (Exception e) {
                if (ctx != null) {
                    appendDiagLogEx(ctx, "ERR", "vault", "pref-enc", 0, "存储加密失败: " + formatThrowableBrief(e), false);
                }
                return plain;
            }
        }
    }

    public static String decryptPrefValue(Context ctx, String stored) {
        if (stored == null) return null;
        if (!stored.startsWith(ENC_PREFIX)) return stored;
        synchronized (VAULT_LOCK) {
            try {
                String body = stored.substring(ENC_PREFIX.length());
                int idx = body.indexOf(':');
                if (idx < 0) return null;
                byte[] iv = Base64.decode(body.substring(0, idx), Base64.NO_WRAP);
                byte[] ct = Base64.decode(body.substring(idx + 1), Base64.NO_WRAP);
                Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
                c.init(Cipher.DECRYPT_MODE, vaultKey(), new GCMParameterSpec(128, iv));
                return new String(c.doFinal(ct), "UTF-8");
            } catch (Exception e) {
                if (ctx != null) {
                    appendDiagLogEx(ctx, "ERR", "vault", "pref-dec", 0, "存储解密失败: " + formatThrowableBrief(e), false);
                }
                return null;
            }
        }
    }

    private static final String STORE_NULL_SENTINEL = "\0__STORE_NULL__";
    private static final ConcurrentHashMap<String, String> STORE_MEM_CACHE =
            new ConcurrentHashMap<String, String>();

    public static void storePut(Context ctx, String key, String value) {
        if (ctx == null || key == null) return;
        synchronized (STORE_LOCK) {
            String enc = value == null ? null : encryptPrefValue(ctx, value);
            ctx.getApplicationContext().getSharedPreferences(PREF_STORE, Context.MODE_PRIVATE)
                    .edit().putString(key, enc).apply();
            STORE_MEM_CACHE.put(key, value == null ? STORE_NULL_SENTINEL : value);
        }
    }

    public static String storeGet(Context ctx, String key) {
        if (ctx == null || key == null) return null;
        String cached = STORE_MEM_CACHE.get(key);
        if (cached != null) {
            return STORE_NULL_SENTINEL.equals(cached) ? null : cached;
        }
        synchronized (STORE_LOCK) {
            cached = STORE_MEM_CACHE.get(key);
            if (cached != null) {
                return STORE_NULL_SENTINEL.equals(cached) ? null : cached;
            }
            String raw = ctx.getApplicationContext().getSharedPreferences(PREF_STORE, Context.MODE_PRIVATE)
                    .getString(key, null);
            String plain = decryptPrefValue(ctx, raw);
            STORE_MEM_CACHE.put(key, plain == null ? STORE_NULL_SENTINEL : plain);
            return plain;
        }
    }

    public static void storeDel(Context ctx, String key) {
        if (ctx == null || key == null) return;
        synchronized (STORE_LOCK) {
            ctx.getApplicationContext().getSharedPreferences(PREF_STORE, Context.MODE_PRIVATE)
                    .edit().remove(key).apply();
            STORE_MEM_CACHE.put(key, STORE_NULL_SENTINEL);
        }
    }

    public static void patchStoreCredFields(Context ctx, String credKey, JSONObject updates, String[] removals) {
        if (ctx == null || credKey == null || credKey.length() == 0) return;
        synchronized (STORE_LOCK) {
            try {
                String curRaw = storeGet(ctx, credKey);
                JSONObject cur = (curRaw != null && curRaw.length() > 2) ? new JSONObject(curRaw) : new JSONObject();
                if (updates != null) {
                    Iterator<String> it = updates.keys();
                    while (it.hasNext()) {
                        String k = it.next();
                        cur.put(k, updates.get(k));
                    }
                }
                if (removals != null) {
                    for (String rk : removals) {
                        if (rk != null) cur.remove(rk);
                    }
                }
                storePut(ctx, credKey, cur.toString());
            } catch (Exception ignored) {}
        }
    }

    public static void vaultWrite(Context ctx, String key, String plain) {
        if (ctx == null || key == null || plain == null) return;
        synchronized (VAULT_LOCK) {
            try {
                Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
                c.init(Cipher.ENCRYPT_MODE, vaultKey());
                byte[] iv = c.getIV();
                byte[] ct = c.doFinal(plain.getBytes("UTF-8"));
                String stored = Base64.encodeToString(iv, Base64.NO_WRAP) + ":" + Base64.encodeToString(ct, Base64.NO_WRAP);
                ctx.getApplicationContext().getSharedPreferences(PREF_VAULT, Context.MODE_PRIVATE)
                        .edit().putString(key, stored).apply();
            } catch (Exception e) {
                appendDiagLogEx(ctx, "ERR", "vault", key, 0, "Keystore 加密写入失败: " + formatThrowableBrief(e), false);
            }
        }
    }

    public static String vaultRead(Context ctx, String key) {
        if (ctx == null || key == null) return null;
        synchronized (VAULT_LOCK) {
            try {
                String stored = ctx.getApplicationContext()
                        .getSharedPreferences(PREF_VAULT, Context.MODE_PRIVATE)
                        .getString(key, null);
                if (stored == null) return null;
                int idx = stored.indexOf(':');
                if (idx < 0) return null;
                byte[] iv = Base64.decode(stored.substring(0, idx), Base64.NO_WRAP);
                byte[] ct = Base64.decode(stored.substring(idx + 1), Base64.NO_WRAP);
                Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
                c.init(Cipher.DECRYPT_MODE, vaultKey(), new GCMParameterSpec(128, iv));
                return new String(c.doFinal(ct), "UTF-8");
            } catch (Exception e) {
                appendDiagLogEx(ctx, "ERR", "vault", key, 0, "Keystore 解密读取失败: " + formatThrowableBrief(e), false);
                return null;
            }
        }
    }

    public static void vaultRemove(Context ctx, String key) {
        if (ctx == null || key == null) return;
        synchronized (VAULT_LOCK) {
            ctx.getApplicationContext().getSharedPreferences(PREF_VAULT, Context.MODE_PRIVATE)
                    .edit().remove(key).apply();
        }
    }

    private static byte[] pbkdf2HmacSha256(char[] password, byte[] salt, int iterations, int keyLenBytes) throws Exception {
        if (Build.VERSION.SDK_INT >= 26) {
            try {
                SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
                return skf.generateSecret(new PBEKeySpec(password, salt, iterations, keyLenBytes * 8)).getEncoded();
            } catch (Exception ignored) {}
        }
        byte[] pwBytes = new String(password).getBytes("UTF-8");
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(pwBytes, "HmacSHA256"));
        int hLen = mac.getMacLength();
        int blocks = (keyLenBytes + hLen - 1) / hLen;
        byte[] dk = new byte[blocks * hLen];
        byte[] intBuf = new byte[4];
        for (int i = 1; i <= blocks; i++) {
            intBuf[0] = (byte) (i >>> 24);
            intBuf[1] = (byte) (i >>> 16);
            intBuf[2] = (byte) (i >>> 8);
            intBuf[3] = (byte) i;
            mac.reset();
            mac.update(salt);
            mac.update(intBuf);
            byte[] u = mac.doFinal();
            byte[] t = new byte[hLen];
            System.arraycopy(u, 0, t, 0, hLen);
            for (int c = 1; c < iterations; c++) {
                mac.reset();
                u = mac.doFinal(u);
                for (int j = 0; j < hLen; j++) t[j] ^= u[j];
            }
            System.arraycopy(t, 0, dk, (i - 1) * hLen, hLen);
        }
        byte[] out = new byte[keyLenBytes];
        System.arraycopy(dk, 0, out, 0, keyLenBytes);
        return out;
    }

    public static String encryptWithPassword(String plaintext, String password) throws Exception {
        if (password == null || password.length() == 0) return plaintext;
        SecureRandom rng = new SecureRandom();
        byte[] salt = new byte[16];
        byte[] iv = new byte[12];
        rng.nextBytes(salt);
        rng.nextBytes(iv);
        int iter = 120000;
        byte[] keyBytes = pbkdf2HmacSha256(password.toCharArray(), salt, iter, 32);
        SecretKeySpec keySpec = new SecretKeySpec(keyBytes, "AES");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, new GCMParameterSpec(128, iv));
        byte[] ct = cipher.doFinal(plaintext.getBytes("UTF-8"));
        JSONObject env = new JSONObject();
        env.put("schema", "jingzhan-encrypted-v1");
        env.put("alg", "PBKDF2-SHA256-AES256-GCM");
        env.put("iter", iter);
        env.put("salt", Base64.encodeToString(salt, Base64.NO_WRAP));
        env.put("iv", Base64.encodeToString(iv, Base64.NO_WRAP));
        env.put("ct", Base64.encodeToString(ct, Base64.NO_WRAP));
        return env.toString(2);
    }

    public static String decryptWithPassword(String envelopeJson, String password) throws Exception {
        JSONObject env = new JSONObject(envelopeJson);
        if (!"jingzhan-encrypted-v1".equals(env.optString("schema", ""))) {
            throw new Exception("不是有效的加密备份格式");
        }
        int iter = env.optInt("iter", 120000);
        if (iter < 10000 || iter > 500000) iter = 120000;
        byte[] salt = Base64.decode(env.getString("salt"), Base64.NO_WRAP);
        byte[] iv = Base64.decode(env.getString("iv"), Base64.NO_WRAP);
        byte[] ct = Base64.decode(env.getString("ct"), Base64.NO_WRAP);
        byte[] keyBytes = pbkdf2HmacSha256(password.toCharArray(), salt, iter, 32);
        SecretKeySpec keySpec = new SecretKeySpec(keyBytes, "AES");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, keySpec, new GCMParameterSpec(128, iv));
        byte[] plain = cipher.doFinal(ct);
        return new String(plain, "UTF-8");
    }

    public static void setProxyMapJson(Context ctx, String json) {
        nativePrefs(ctx).edit().putString(KEY_PROXY_MAP, json == null ? "{}" : json).apply();
    }

    public static String getProxyMapJson(Context ctx) {
        return nativePrefs(ctx).getString(KEY_PROXY_MAP, "{}");
    }

    public static HttpURLConnection openConnection(Context ctx, String urlStr) throws Exception {
        String safeUrl = normalizeHttpUrl(urlStr);
        URL u = new URL(safeUrl);
        if (ctx != null) {
            JSONObject cfg = null;
            try {
                String origin = originOfUrl(safeUrl);
                String raw = getProxyMapJson(ctx);
                if (raw != null && raw.length() > 2) {
                    JSONObject map = new JSONObject(raw);
                    cfg = map.optJSONObject(origin);
                    if (cfg == null) cfg = map.optJSONObject("_default_");
                }
            } catch (Exception ignored) {}
            if (cfg != null) {
                String mode = cfg.optString("mode", "system");
                if ("direct".equals(mode)) {
                    return (HttpURLConnection) u.openConnection(Proxy.NO_PROXY);
                } else if ("http".equals(mode) || "socks".equals(mode)) {
                    String host = cfg.optString("host", "").trim();
                    int port = cfg.optInt("port", 0);
                    if (host.length() == 0 || port <= 0 || port > 65535) {
                        throw new Exception("代理配置无效 (" + mode + ")");
                    }
                    Proxy.Type pt = "socks".equals(mode) ? Proxy.Type.SOCKS : Proxy.Type.HTTP;
                    return (HttpURLConnection) u.openConnection(new Proxy(pt, new InetSocketAddress(host, port)));
                }
            }
        }
        return (HttpURLConnection) u.openConnection();
    }

    public static void saveAcctLs(Context ctx, String origin, String acctKey, String pairsJson) {
        if (ctx == null || origin == null || acctKey == null || pairsJson == null) return;
        String normOrigin = originOfUrl(origin);
        if (normOrigin.length() == 0) normOrigin = origin;
        nativePrefs(ctx).edit().putString("ls|" + normOrigin + "|" + acctKey, encryptPrefValue(ctx, pairsJson)).apply();
    }

    public static String getAcctLs(Context ctx, String origin, String acctKey) {
        if (ctx == null || origin == null || acctKey == null) return "";
        String normOrigin = originOfUrl(origin);
        if (normOrigin.length() == 0) normOrigin = origin;
        String raw = nativePrefs(ctx).getString("ls|" + normOrigin + "|" + acctKey, null);
        if (raw == null && !normOrigin.equals(origin)) {
            raw = nativePrefs(ctx).getString("ls|" + origin + "|" + acctKey, null);
        }
        String dec = decryptPrefValue(ctx, raw);
        return dec == null ? "" : dec;
    }

    public static void clearAcctLs(Context ctx, String origin, String acctKey) {
        if (ctx == null || origin == null || acctKey == null) return;
        String normOrigin = originOfUrl(origin);
        SharedPreferences.Editor ed = nativePrefs(ctx).edit().remove("ls|" + origin + "|" + acctKey);
        if (normOrigin.length() > 0 && !normOrigin.equals(origin)) {
            ed.remove("ls|" + normOrigin + "|" + acctKey);
        }
        ed.apply();
    }

    public static String formatThrowableBrief(Throwable t) {
        if (t == null) return "unknown throwable";
        StringBuilder sb = new StringBuilder();
        sb.append(t.getClass().getSimpleName());
        if (t.getMessage() != null && t.getMessage().length() > 0) {
            sb.append(": ").append(t.getMessage());
        }
        StackTraceElement[] st = t.getStackTrace();
        if (st != null && st.length > 0) {
            int added = 0;
            for (StackTraceElement el : st) {
                if (el != null && el.getClassName() != null && el.getClassName().startsWith("com.adcc.relaypreview.")) {
                    sb.append(added == 0 ? " @ " : " <- ")
                      .append(el.getClassName().replace("com.adcc.relaypreview.", ""))
                      .append(".").append(el.getMethodName())
                      .append(":").append(el.getLineNumber());
                    if (++added >= 3) break;
                }
            }
            if (added == 0 && st[0] != null) {
                sb.append(" @ ").append(st[0].getClassName()).append(".").append(st[0].getMethodName()).append(":").append(st[0].getLineNumber());
            }
        }
        Throwable cause = t.getCause();
        if (cause != null && cause != t) {
            sb.append(" | cause=").append(cause.getClass().getSimpleName());
            if (cause.getMessage() != null && cause.getMessage().length() > 0) {
                sb.append(": ").append(cause.getMessage());
            }
        }
        return sb.toString();
    }

    public static void installCrashHandler(final Context ctx) {
        if (ctx == null) return;
        synchronized (CRASH_LOCK) {
            if (crashHandlerInstalled) return;
            crashHandlerInstalled = true;
            final Context appCtx = ctx.getApplicationContext();
            final Thread.UncaughtExceptionHandler prev = Thread.getDefaultUncaughtExceptionHandler();
            Thread.setDefaultUncaughtExceptionHandler(new Thread.UncaughtExceptionHandler() {
                @Override
                public void uncaughtException(Thread thread, Throwable ex) {
                    try {
                        String tName = thread != null ? thread.getName() : "unknown";
                        appendDiagLogEx(appCtx, "CRASH", "app-crash", "thread:" + tName, 0, formatThrowableBrief(ex), true);
                    } catch (Throwable ignored) {}
                    if (prev != null) {
                        prev.uncaughtException(thread, ex);
                    }
                }
            });
        }
    }

    public static String getDeviceDiagInfoJson(Context ctx) {
        JSONObject o = new JSONObject();
        try {
            o.put("versionName", "4.0.18");
            o.put("versionCode", 4018);
            o.put("apiLevel", 4018);
            o.put("sdkInt", Build.VERSION.SDK_INT);
            o.put("release", Build.VERSION.RELEASE == null ? "" : Build.VERSION.RELEASE);
            o.put("manufacturer", Build.MANUFACTURER == null ? "" : Build.MANUFACTURER);
            o.put("model", Build.MODEL == null ? "" : Build.MODEL);
            if (ctx != null) {
                try {
                    android.content.pm.PackageInfo pi = ctx.getPackageManager().getPackageInfo(ctx.getPackageName(), 0);
                    if (pi != null) {
                        if (pi.versionName != null) o.put("versionName", pi.versionName);
                        o.put("versionCode", pi.versionCode);
                    }
                } catch (Exception ignored) {}
            }
        } catch (Exception ignored) {}
        return o.toString();
    }

    public static String stripUrlSensitive(String url) {
        if (url == null || url.length() == 0) return "";
        String s = url.trim();
        if (!isHttpOrHttpsUrl(s)) return redact(s);
        try {
            Uri u = Uri.parse(s);
            String orig = originOfUrl(s);
            String path = u.getPath() == null ? "" : u.getPath();
            return orig + path;
        } catch (Exception e) {
            return redact(s);
        }
    }

    public static String redact(String s) {
        if (s == null || s.length() == 0) return "";
        String r = s;
        r = r.replaceAll("(https?://)[^/@\\s]+@", "$1***@");
        r = r.replaceAll("(?i)([?&](?:code|token|access_token|refresh_token|key|api_key|apikey|secret|session|state|pass|password|auth|sig)=)[^&#\\s]+", "$1***");
        r = r.replaceAll("(?:sk|pk|rk)-[A-Za-z0-9_\\-]{6,}", "sk-***");
        r = r.replaceAll("\\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{10,}", "gh_***");
        r = r.replaceAll("\\bAIza[0-9A-Za-z_\\-]{20,}", "AIza***");
        r = r.replaceAll("(?i)Bearer\\s+[A-Za-z0-9._\\-]{8,}", "Bearer ***");
        r = r.replaceAll("(?i)Basic\\s+[A-Za-z0-9+/=]{6,}", "Basic ***");
        r = r.replaceAll("eyJ[A-Za-z0-9_\\-]{8,}\\.[A-Za-z0-9_\\-]{8,}(\\.[A-Za-z0-9_\\-]{6,})?", "jwt.***");
        r = r.replaceAll("(?i)\"(password|passwd|secret|access_token|accessToken|refresh_token|refreshToken|auth_token|api_key|apiKey|apikey|webToken|webRefresh|webAccessToken|webSid|token|session|cookie|authorization)\"\\s*:\\s*\"[^\"]{3,}\"", "\"$1\":\"***\"");
        r = r.replaceAll("(?i)\\b(cookie|set-cookie)\\s*[:=]\\s*[^\\r\\n\"'}]{4,}", "$1=***");
        r = r.replaceAll("(?i)\\b(authorization|password|passwd|secret|access_token|refresh_token|webToken|webRefresh|token)\\s*[:=]\\s*[^,;\\s\"'}]{4,}", "$1=***");
        if (r.length() > 420) r = r.substring(0, 420) + "...";
        return r;
    }

    private static String inferDiagLevel(String cat, int status) {
        String c = cat == null ? "" : cat.toLowerCase(Locale.US);
        if (c.contains("crash")) return "CRASH";
        if (c.equals("js-err") || c.equals("js-console") || c.equals("promise-err")
                || c.equals("vault") || c.equals("storage-err") || c.equals("bridge-err")
                || c.equals("webview-err") || c.equals("bg-job") || c.equals("widget")
                || c.equals("login-ssl") || c.equals("http-err")) return "ERR";
        if (status >= 500) return "ERR";
        if (status >= 400 || c.contains("err") || c.contains("timeout") || c.contains("trunc")
                || c.equals("relogin") || c.equals("cross-acct") || c.equals("bg-ck") || c.equals("bg-ref")) return "WARN";
        return "INFO";
    }

    public static void appendDiagLog(Context ctx, String cat, String target, int status, String msg) {
        appendDiagLogEx(ctx, inferDiagLevel(cat, status), cat, target, status, msg, false);
    }

    public static void appendDiagLogEx(Context ctx, String lvl, String cat, String target,
                                       int status, String msg, boolean syncCommit) {
        if (ctx == null) return;
        synchronized (DIAG_LOCK) {
            try {
                SharedPreferences sp = nativePrefs(ctx);
                JSONArray arr;
                try {
                    arr = new JSONArray(sp.getString(KEY_DIAG_LOGS, "[]"));
                } catch (Exception e) {
                    arr = new JSONArray();
                }
                String normLvl = (lvl == null || lvl.trim().length() == 0) ? inferDiagLevel(cat, status) : lvl.trim().toUpperCase(Locale.US);
                JSONObject item = new JSONObject();
                item.put("ts", System.currentTimeMillis());
                item.put("lvl", normLvl);
                item.put("cat", cat == null ? "net" : cat);
                String safeTarget = target == null ? "" : (isHttpOrHttpsUrl(target) ? stripUrlSensitive(target) : redact(target));
                item.put("target", safeTarget);
                item.put("status", status);
                item.put("msg", redact(msg == null ? "" : msg));
                arr.put(item);
                JSONArray trimmed = new JSONArray();
                int start = Math.max(0, arr.length() - DIAG_MAX_ENTRIES);
                for (int i = start; i < arr.length(); i++) {
                    trimmed.put(arr.get(i));
                }
                SharedPreferences.Editor ed = sp.edit().putString(KEY_DIAG_LOGS, trimmed.toString());
                if (syncCommit) ed.commit();
                else ed.apply();
            } catch (Exception ignored) {}
        }
    }

    public static String getDiagLogsJson(Context ctx) {
        return nativePrefs(ctx).getString(KEY_DIAG_LOGS, "[]");
    }

    public static void clearDiagLogs(Context ctx) {
        nativePrefs(ctx).edit().putString(KEY_DIAG_LOGS, "[]").apply();
    }

    public static String getLockMode(Context ctx) {
        return nativePrefs(ctx).getString(KEY_LOCK_MODE, "off");
    }

    public static void setLockMode(Context ctx, String mode) {
        String m = ("sensitive".equals(mode) || "launch".equals(mode)) ? mode : "off";
        nativePrefs(ctx).edit().putString(KEY_LOCK_MODE, m).apply();
    }

    public static String getThemeMode(Context ctx) {
        if (ctx == null) return "auto";
        String m = nativePrefs(ctx).getString(KEY_THEME_MODE, "auto");
        return ("light".equals(m) || "dark".equals(m)) ? m : "auto";
    }

    public static void setThemeMode(Context ctx, String mode) {
        if (ctx == null) return;
        String m = ("light".equals(mode) || "dark".equals(mode)) ? mode : "auto";
        nativePrefs(ctx).edit().putString(KEY_THEME_MODE, m).apply();
    }

    public static void saveWebDavConfig(Context ctx, String url, String user, String pass,
                                        String remoteFile, boolean autoDaily,
                                        String encPass, boolean clearEncPass) {
        try {
            String cleanUrl = url == null ? "" : url.trim();
            if (cleanUrl.length() > 0 && !cleanUrl.contains("://")) cleanUrl = "https://" + cleanUrl;
            JSONObject o = new JSONObject();
            o.put("url", cleanUrl);
            o.put("user", user == null ? "" : user.trim());
            o.put("remoteFile", (remoteFile == null || remoteFile.trim().length() == 0)
                    ? "jingzhan-backup.json" : remoteFile.trim());
            o.put("autoDaily", autoDaily);
            nativePrefs(ctx).edit().putString(KEY_WEBDAV_CFG, o.toString()).apply();
            if (pass != null && pass.length() > 0) vaultWrite(ctx, "sys:webdav_pass", pass);
            if (clearEncPass) {
                vaultRemove(ctx, "sys:webdav_enc");
            } else if (encPass != null && encPass.length() > 0) {
                vaultWrite(ctx, "sys:webdav_enc", encPass);
            }
        } catch (Exception ignored) {}
    }

    public static String getWebDavConfigJson(Context ctx) {
        try {
            String raw = nativePrefs(ctx).getString(KEY_WEBDAV_CFG, "{}");
            JSONObject o = new JSONObject(raw);
            String p = vaultRead(ctx, "sys:webdav_pass");
            String ep = vaultRead(ctx, "sys:webdav_enc");
            o.put("hasPass", p != null && p.length() > 0);
            o.put("hasEncPass", ep != null && ep.length() > 0);
            o.put("lastSyncDay", nativePrefs(ctx).getString(KEY_WEBDAV_LAST_DAY, ""));
            return o.toString();
        } catch (Exception e) {
            return "{}";
        }
    }

    private static String encodePathSegments(String path) {
        if (path == null || path.length() == 0) return "";
        String[] segs = path.split("/");
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < segs.length; i++) {
            if (i > 0) sb.append("/");
            String seg = segs[i];
            if (seg.length() == 0) continue;
            try {
                sb.append(URLEncoder.encode(seg, "UTF-8").replace("+", "%20"));
            } catch (Exception e) {
                sb.append(seg);
            }
        }
        return sb.toString();
    }

    private static String joinWebDavUrl(String base, String file) throws Exception {
        String b = normalizeHttpUrl(base);
        String f = (file == null || file.trim().length() == 0) ? "jingzhan-backup.json" : file.trim();
        if (b.endsWith(".json")) return b;
        if (!b.endsWith("/")) b = b + "/";
        while (f.startsWith("/")) f = f.substring(1);
        return b + encodePathSegments(f);
    }

    private static String parentDirUrl(String fileUrl) {
        if (fileUrl == null) return "";
        int schemeIdx = fileUrl.indexOf("://");
        int lastSlash = fileUrl.lastIndexOf('/');
        if (lastSlash <= schemeIdx + 3) return "";
        return fileUrl.substring(0, lastSlash + 1);
    }

    private static String basicAuthHeader(String user, String pass) {
        try {
            String raw = (user == null ? "" : user) + ":" + (pass == null ? "" : pass);
            return "Basic " + Base64.encodeToString(raw.getBytes("UTF-8"), Base64.NO_WRAP);
        } catch (Exception e) {
            return "";
        }
    }

    private static HttpURLConnection executeWebDavReq(Context ctx, String startUrl, String method,
                                                      String user, String pass,
                                                      byte[] bodyBytes, String contentType) throws Exception {
        String curUrl = normalizeHttpUrl(startUrl);
        String origOrigin = originOfUrl(curUrl);
        if (origOrigin.length() == 0) throw new Exception("WebDAV 地址无效");
        for (int hop = 0; hop < 4; hop++) {
            HttpURLConnection conn = openConnection(ctx, curUrl);
            conn.setInstanceFollowRedirects(false);
            conn.setConnectTimeout(12000);
            conn.setReadTimeout(20000);
            conn.setRequestMethod(method);
            if (user != null && user.length() > 0 && origOrigin.equals(originOfUrl(curUrl))) {
                conn.setRequestProperty("Authorization", basicAuthHeader(user, pass));
            }
            if (contentType != null && contentType.length() > 0) {
                conn.setRequestProperty("Content-Type", contentType);
            }
            if (bodyBytes != null) {
                conn.setDoOutput(true);
                OutputStream os = conn.getOutputStream();
                try {
                    os.write(bodyBytes);
                    os.flush();
                } finally {
                    try { os.close(); } catch (Exception ignored) {}
                }
            }
            int code = conn.getResponseCode();
            if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
                String loc = conn.getHeaderField("Location");
                try { conn.disconnect(); } catch (Exception ignored) {}
                if (loc == null || loc.length() == 0) {
                    throw new Exception("重定向缺少目标地址 (HTTP " + code + ")");
                }
                URL resolved = new URL(new URL(curUrl), loc);
                String nextUrl = resolved.toString();
                if (!isHttpOrHttpsUrl(nextUrl) || !origOrigin.equals(originOfUrl(nextUrl))) {
                    throw new Exception("已拦截跨源或协议降级重定向 (" + originOfUrl(nextUrl) + ")");
                }
                curUrl = nextUrl;
                continue;
            }
            return conn;
        }
        throw new Exception("WebDAV 重定向次数过多");
    }

    private static void sendRawMkcol(String dirUrl, String user, String pass) {
        Socket sock = null;
        try {
            URL u = new URL(dirUrl);
            boolean isHttps = "https".equalsIgnoreCase(u.getProtocol());
            String host = u.getHost();
            int port = u.getPort() > 0 ? u.getPort() : (isHttps ? 443 : 80);
            String path = (u.getPath() == null || u.getPath().length() == 0) ? "/" : u.getPath();
            Socket raw = new Socket();
            raw.connect(new InetSocketAddress(host, port), 10000);
            raw.setSoTimeout(12000);
            if (isHttps) {
                SSLSocketFactory sf = HttpsURLConnection.getDefaultSSLSocketFactory();
                SSLSocket ssl = (SSLSocket) sf.createSocket(raw, host, port, true);
                ssl.startHandshake();
                HostnameVerifier hv = HttpsURLConnection.getDefaultHostnameVerifier();
                if (!hv.verify(host, ssl.getSession())) {
                    ssl.close();
                    return;
                }
                sock = ssl;
            } else {
                sock = raw;
            }
            String hostHdr = ((isHttps && port == 443) || (!isHttps && port == 80)) ? host : (host + ":" + port);
            StringBuilder req = new StringBuilder();
            req.append("MKCOL ").append(path).append(" HTTP/1.1\r\n");
            req.append("Host: ").append(hostHdr).append("\r\n");
            req.append("User-Agent: MirrorStation/4.0.12\r\n");
            if (user != null && user.length() > 0) {
                req.append("Authorization: ").append(basicAuthHeader(user, pass)).append("\r\n");
            }
            req.append("Content-Length: 0\r\n");
            req.append("Connection: close\r\n\r\n");
            OutputStream os = sock.getOutputStream();
            os.write(req.toString().getBytes("UTF-8"));
            os.flush();
            BufferedReader br = new BufferedReader(new InputStreamReader(sock.getInputStream(), "UTF-8"));
            br.readLine();
        } catch (Exception ignored) {
        } finally {
            if (sock != null) try { sock.close(); } catch (Exception ignored) {}
        }
    }

    private static void tryMkcolParent(Context ctx, String targetFileUrl, String user, String pass) {
        String parent = parentDirUrl(targetFileUrl);
        if (parent.length() == 0) return;
        sendRawMkcol(parent, user, pass);
    }

    public static JSONObject webdavTest(Context ctx, String url, String user, String pass) {
        JSONObject res = new JSONObject();
        HttpURLConnection conn = null;
        try {
            String safeUrl = normalizeHttpUrl(url);
            String actualPass = pass;
            if (actualPass == null || actualPass.length() == 0) {
                JSONObject savedCfg = new JSONObject(nativePrefs(ctx).getString(KEY_WEBDAV_CFG, "{}"));
                String savedBase = savedCfg.optString("url", "");
                if (savedBase.length() > 0 && originOfUrl(safeUrl).equals(originOfUrl(savedBase))) {
                    actualPass = vaultRead(ctx, "sys:webdav_pass");
                }
            }
            conn = executeWebDavReq(ctx, safeUrl, "OPTIONS", user, actualPass, null, null);
            int code = conn.getResponseCode();
            boolean ok = (code >= 200 && code < 300) || code == 405;
            if (!ok) {
                appendDiagLogEx(ctx, code >= 500 ? "ERR" : "WARN", "webdav", url, code, "OPTIONS 失败 HTTP " + code, false);
            }
            res.put("ok", ok);
            res.put("status", code);
            res.put("message", ok ? ("连接成功 (HTTP " + code + ")") : ("认证或路径错误 (HTTP " + code + ")"));
        } catch (Exception e) {
            appendDiagLogEx(ctx, "ERR", "webdav", url, 0, "OPTIONS 异常: " + formatThrowableBrief(e), false);
            try {
                res.put("ok", false);
                res.put("status", 0);
                res.put("message", String.valueOf(e.getMessage() != null ? e.getMessage() : e));
            } catch (Exception ignored) {}
        } finally {
            if (conn != null) try { conn.disconnect(); } catch (Exception ignored) {}
        }
        return res;
    }

    public static JSONObject webdavUpload(Context ctx, String content) {
        JSONObject res = new JSONObject();
        HttpURLConnection conn = null;
        try {
            JSONObject cfg = new JSONObject(nativePrefs(ctx).getString(KEY_WEBDAV_CFG, "{}"));
            String base = cfg.optString("url", "");
            String user = cfg.optString("user", "");
            String rfile = cfg.optString("remoteFile", "jingzhan-backup.json");
            String pass = vaultRead(ctx, "sys:webdav_pass");
            String encPass = vaultRead(ctx, "sys:webdav_enc");
            if (base.length() == 0) throw new Exception("请先配置 WebDAV 地址");
            String payload = (encPass != null && encPass.length() > 0)
                    ? encryptWithPassword(content, encPass) : content;
            String targetUrl = joinWebDavUrl(base, rfile);
            byte[] bytes = payload.getBytes("UTF-8");
            conn = executeWebDavReq(ctx, targetUrl, "PUT", user, pass, bytes, "application/json; charset=utf-8");
            int code = conn.getResponseCode();
            if (code == 404 || code == 409) {
                try { conn.disconnect(); } catch (Exception ignored) {}
                conn = null;
                tryMkcolParent(ctx, targetUrl, user, pass);
                conn = executeWebDavReq(ctx, targetUrl, "PUT", user, pass, bytes, "application/json; charset=utf-8");
                code = conn.getResponseCode();
            }
            boolean ok = code >= 200 && code < 300;
            if (ok) {
                nativePrefs(ctx).edit().putString(KEY_WEBDAV_LAST_DAY, todayStr()).apply();
            } else {
                appendDiagLogEx(ctx, code >= 500 ? "ERR" : "WARN", "webdav", targetUrl, code, "PUT 上传失败 HTTP " + code, false);
            }
            res.put("ok", ok);
            res.put("status", code);
            res.put("encrypted", encPass != null && encPass.length() > 0);
            res.put("message", ok ? ("上传成功 (" + rfile + ")") : ("上传失败 HTTP " + code));
        } catch (Exception e) {
            appendDiagLogEx(ctx, "ERR", "webdav", "upload", 0, formatThrowableBrief(e), false);
            try {
                res.put("ok", false);
                res.put("status", 0);
                res.put("message", String.valueOf(e.getMessage() != null ? e.getMessage() : e));
            } catch (Exception ignored) {}
        } finally {
            if (conn != null) try { conn.disconnect(); } catch (Exception ignored) {}
        }
        return res;
    }

    public static JSONObject webdavDownload(Context ctx, String overrideEncPass) {
        JSONObject res = new JSONObject();
        HttpURLConnection conn = null;
        try {
            JSONObject cfg = new JSONObject(nativePrefs(ctx).getString(KEY_WEBDAV_CFG, "{}"));
            String base = cfg.optString("url", "");
            String user = cfg.optString("user", "");
            String rfile = cfg.optString("remoteFile", "jingzhan-backup.json");
            String pass = vaultRead(ctx, "sys:webdav_pass");
            String encPass = (overrideEncPass != null && overrideEncPass.length() > 0)
                    ? overrideEncPass : vaultRead(ctx, "sys:webdav_enc");
            if (base.length() == 0) throw new Exception("请先配置 WebDAV 地址");
            String targetUrl = joinWebDavUrl(base, rfile);
            conn = executeWebDavReq(ctx, targetUrl, "GET", user, pass, null, null);
            int code = conn.getResponseCode();
            if (code < 200 || code >= 300) {
                appendDiagLogEx(ctx, code >= 500 ? "ERR" : "WARN", "webdav", targetUrl, code, "GET 拉取失败 HTTP " + code, false);
                res.put("ok", false);
                res.put("status", code);
                res.put("message", code == 404 ? "云端暂无备份文件 (404)" : ("拉取失败 HTTP " + code));
                return res;
            }
            InputStream is = conn.getInputStream();
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            try {
                byte[] buf = new byte[8192];
                int n;
                int total = 0;
                while ((n = is.read(buf)) != -1) {
                    total += n;
                    if (total > 12 * 1024 * 1024) {
                        throw new Exception("云端文件超过 12MB 上限");
                    }
                    bos.write(buf, 0, n);
                }
            } finally {
                try { is.close(); } catch (Exception ignored) {}
            }
            String raw = new String(bos.toByteArray(), "UTF-8").trim();
            JSONObject probe;
            try {
                probe = new JSONObject(raw);
            } catch (Exception jsonEx) {
                res.put("ok", false);
                res.put("status", code);
                res.put("message", "云端返回非 JSON 内容，请检查 WebDAV 地址或文件名");
                return res;
            }
            if ("jingzhan-encrypted-v1".equals(probe.optString("schema", ""))) {
                if (encPass == null || encPass.length() == 0) {
                    res.put("ok", false);
                    res.put("needPassword", true);
                    res.put("message", "云端备份已加密，请在上方填入加密口令后重试");
                    return res;
                }
                try {
                    raw = decryptWithPassword(raw, encPass);
                } catch (Exception decEx) {
                    res.put("ok", false);
                    res.put("needPassword", true);
                    res.put("message", "解密失败，请核对云端加密口令是否正确");
                    return res;
                }
            }
            res.put("ok", true);
            res.put("status", code);
            res.put("name", rfile);
            res.put("content", raw);
        } catch (Exception e) {
            appendDiagLogEx(ctx, "ERR", "webdav", "download", 0, formatThrowableBrief(e), false);
            try {
                res.put("ok", false);
                res.put("status", 0);
                res.put("message", String.valueOf(e.getMessage() != null ? e.getMessage() : e));
            } catch (Exception ignored) {}
        } finally {
            if (conn != null) try { conn.disconnect(); } catch (Exception ignored) {}
        }
        return res;
    }

    public static void ensureNotificationChannels(Context ctx) {
        if (Build.VERSION.SDK_INT < 26) return;
        try {
            NotificationManager nm = (NotificationManager) ctx.getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm == null) return;
            NotificationChannel ch1 = new NotificationChannel(
                    CHANNEL_CHECKIN, "每日签到与同步通知", NotificationManager.IMPORTANCE_DEFAULT);
            ch1.setDescription("后台定时签到结果汇总与每日收益通知");
            nm.createNotificationChannel(ch1);
            NotificationChannel ch2 = new NotificationChannel(
                    CHANNEL_ALERT, "余额与登录异常提醒", NotificationManager.IMPORTANCE_HIGH);
            ch2.setDescription("站点登录过期、接口异常或低余额预警");
            nm.createNotificationChannel(ch2);
        } catch (Exception ignored) {}
    }

    public static boolean canPostNotifications(Context ctx) {
        if (Build.VERSION.SDK_INT >= 33) {
            return ctx.checkSelfPermission("android.permission.POST_NOTIFICATIONS") == PackageManager.PERMISSION_GRANTED;
        }
        return true;
    }

    @SuppressWarnings("deprecation")
    public static void postNotification(Context ctx, String channelId, int notifId, String title, String body) {
        if (ctx == null || !canPostNotifications(ctx)) return;
        try {
            ensureNotificationChannels(ctx);
            NotificationManager nm = (NotificationManager) ctx.getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm == null) return;
            Intent launch = ctx.getPackageManager().getLaunchIntentForPackage(ctx.getPackageName());
            if (launch == null) {
                launch = new Intent(Intent.ACTION_MAIN);
                launch.addCategory(Intent.CATEGORY_LAUNCHER);
                launch.setComponent(new ComponentName(ctx, MainActivity.class));
            }
            launch.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_RESET_TASK_IF_NEEDED | Intent.FLAG_ACTIVITY_SINGLE_TOP);
            PendingIntent pi = PendingIntent.getActivity(
                    ctx, notifId, launch, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
            Notification.Builder nb = (Build.VERSION.SDK_INT >= 26)
                    ? new Notification.Builder(ctx, channelId)
                    : new Notification.Builder(ctx);
            nb.setSmallIcon(R.drawable.ic_stat_mirror)
                    .setContentTitle(title)
                    .setContentText(body)
                    .setStyle(new Notification.BigTextStyle().bigText(body))
                    .setAutoCancel(true)
                    .setContentIntent(pi);
            nm.notify(notifId, nb.build());
        } catch (Exception ignored) {}
    }

    public static void syncNativeMeta(Context ctx, String bgMetaJson, String widgetSnapJson) {
        synchronized (META_LOCK) {
            SharedPreferences sp = nativePrefs(ctx);
            long nextVer = sp.getLong(KEY_BG_META_VER, 0L) + 1L;
            SharedPreferences.Editor ed = sp.edit();
            if (bgMetaJson != null && bgMetaJson.length() > 1) {
                ed.putString(KEY_BG_META, bgMetaJson);
                ed.putLong(KEY_BG_META_VER, nextVer);
            }
            if (widgetSnapJson != null && widgetSnapJson.length() > 1) {
                ed.putString(KEY_WIDGET_SNAP, widgetSnapJson);
            }
            ed.apply();
        }
        requestWidgetRefreshUI(ctx);
    }

    public static JSONObject getWidgetSnapshot(Context ctx) {
        synchronized (META_LOCK) {
            try {
                String raw = nativePrefs(ctx).getString(KEY_WIDGET_SNAP, "{}");
                return new JSONObject(raw);
            } catch (Exception e) {
                return new JSONObject();
            }
        }
    }

    public static void requestWidgetRefreshUI(Context ctx) {
        if (ctx == null) return;
        try {
            MirrorWidgetProvider.refreshAllWidgetsNow(ctx.getApplicationContext());
        } catch (Exception ignored) {}
    }

    public static void saveBgScheduleConfig(Context ctx, String cfgJson) {
        nativePrefs(ctx).edit().putString(KEY_BG_SCHEDULE, cfgJson == null ? "{}" : cfgJson).apply();
        scheduleBgTasks(ctx);
    }

    public static String getBgScheduleConfigJson(Context ctx) {
        return nativePrefs(ctx).getString(KEY_BG_SCHEDULE, "{}");
    }

    public static void scheduleDailyAlarmOnly(Context ctx) {
        try {
            JSONObject cfg = new JSONObject(getBgScheduleConfigJson(ctx));
            boolean bgCheckin = cfg.optBoolean("bgCheckin", false);
            String timeStr = cfg.optString("time", "08:30");

            AlarmManager am = (AlarmManager) ctx.getSystemService(Context.ALARM_SERVICE);
            Intent alIntent = new Intent(ctx, BgDailyAlarmReceiver.class);
            alIntent.setAction(ACTION_DAILY_ALARM);
            alIntent.putExtra(EXTRA_INTERNAL_SIG, getInternalBroadcastSig(ctx, ACTION_DAILY_ALARM));
            PendingIntent pi = PendingIntent.getBroadcast(
                    ctx, 4210, alIntent, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

            if (am != null) {
                am.cancel(pi);
                if (bgCheckin) {
                    int hour = 8, min = 30;
                    try {
                        String[] parts = timeStr.split(":");
                        if (parts.length == 2) {
                            hour = Math.max(0, Math.min(23, Integer.parseInt(parts[0].trim())));
                            min = Math.max(0, Math.min(59, Integer.parseInt(parts[1].trim())));
                        }
                    } catch (Exception ignored) {}
                    Calendar cal = Calendar.getInstance();
                    cal.set(Calendar.HOUR_OF_DAY, hour);
                    cal.set(Calendar.MINUTE, min);
                    cal.set(Calendar.SECOND, 0);
                    cal.set(Calendar.MILLISECOND, 0);
                    if (cal.getTimeInMillis() <= System.currentTimeMillis() + 30000L) {
                        cal.add(Calendar.DAY_OF_MONTH, 1);
                    }
                    am.setAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, cal.getTimeInMillis(), pi);
                }
            }
        } catch (Exception e) {
            appendDiagLog(ctx, "bg", "schedule-alarm", 0, String.valueOf(e));
        }
    }

    public static void scheduleBgTasks(Context ctx) {
        try {
            scheduleDailyAlarmOnly(ctx);
            JSONObject cfg = new JSONObject(getBgScheduleConfigJson(ctx));
            boolean bgRefresh = cfg.optBoolean("bgRefresh", false);
            int wantNotify = cfg.optBoolean("notify", true) ? 1 : 0;

            JobScheduler js = (JobScheduler) ctx.getSystemService(Context.JOB_SCHEDULER_SERVICE);
            if (js != null) {
                if (bgRefresh) {
                    JobInfo existing = js.getPendingJob(JOB_ID_PERIODIC);
                    boolean alreadySame = existing != null
                            && existing.getExtras() != null
                            && existing.getExtras().getInt("notify", -1) == wantNotify;
                    if (!alreadySame) {
                        PersistableBundle pb = new PersistableBundle();
                        pb.putInt("doCheckin", 0);
                        pb.putInt("doRefresh", 1);
                        pb.putInt("notify", wantNotify);
                        JobInfo ji = new JobInfo.Builder(JOB_ID_PERIODIC, new ComponentName(ctx, BgTaskJobService.class))
                                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                                .setPeriodic(30L * 60L * 1000L)
                                .setPersisted(true)
                                .setExtras(pb)
                                .build();
                        js.schedule(ji);
                    }
                } else {
                    js.cancel(JOB_ID_PERIODIC);
                }
            }
        } catch (Exception e) {
            appendDiagLog(ctx, "bg", "schedule", 0, String.valueOf(e));
        }
    }

    public static void enqueueImmediateBgJob(Context ctx, boolean doCheckin, boolean doRefresh, boolean notify) {
        enqueueImmediateBgJob(ctx, doCheckin, doRefresh, notify, false);
    }

    public static void enqueueImmediateBgJob(Context ctx, boolean doCheckin, boolean doRefresh,
                                             boolean notify, boolean userInitiated) {
        try {
            JobScheduler js = (JobScheduler) ctx.getSystemService(Context.JOB_SCHEDULER_SERVICE);
            if (js == null) return;
            PersistableBundle pb = new PersistableBundle();
            pb.putInt("doCheckin", doCheckin ? 1 : 0);
            pb.putInt("doRefresh", doRefresh ? 1 : 0);
            pb.putInt("notify", notify ? 1 : 0);
            int jobId = doCheckin ? JOB_ID_ONESHOT_CHECKIN : JOB_ID_ONESHOT_REFRESH;
            JobInfo.Builder b = new JobInfo.Builder(jobId, new ComponentName(ctx, BgTaskJobService.class))
                    .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                    .setExtras(pb);
            if (userInitiated && Build.VERSION.SDK_INT >= 31) {
                try {
                    b.setExpedited(true);
                } catch (Exception ignored) {}
            }
            js.schedule(b.build());
        } catch (Exception e) {
            appendDiagLog(ctx, "bg", "enqueue", 0, String.valueOf(e));
        }
    }

    private static String readCookieHeaderForAcct(Context ctx, String origin, String acctKey, boolean allowCmFallback) {
        synchronized (COOKIE_VAULT_LOCK) {
            try {
                String normOrig = originOfUrl(origin);
                if (normOrig.length() == 0) normOrig = origin;
                SharedPreferences sp = ctx.getApplicationContext().getSharedPreferences(PREF_ACCT_COOKIES, Context.MODE_PRIVATE);
                String targetKey = "ck|" + normOrig + "|" + acctKey;
                String raw = sp.getString(targetKey, null);
                if (raw == null && origin != null && !normOrig.equals(origin)) {
                    raw = sp.getString("ck|" + origin + "|" + acctKey, null);
                }
                raw = decryptPrefValue(ctx, raw);
                if (raw != null && raw.length() > 2) {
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
                    if (sb.length() > 0) return sb.toString();
                }
                if (allowCmFallback && normOrig != null && normOrig.length() > 0) {
                    boolean hasSibling = false;
                    String pfx = "ck|" + normOrig + "|";
                    Map<String, ?> all = sp.getAll();
                    if (all != null) {
                        for (Map.Entry<String, ?> ent : all.entrySet()) {
                            String ek = ent.getKey();
                            if (ek != null && ek.startsWith(pfx) && !ek.equals(targetKey)) {
                                Object ev = ent.getValue();
                                if (ev instanceof String && ((String) ev).length() > 2) {
                                    hasSibling = true;
                                    break;
                                }
                            }
                        }
                    }
                    if (!hasSibling) {
                        try {
                            String cm = CookieManager.getInstance().getCookie(normOrig);
                            if (cm != null && cm.length() > 0) return cm;
                        } catch (Throwable ignored) {}
                    }
                }
                return null;
            } catch (Exception e) {
                return null;
            }
        }
    }

    private static boolean looksLikeHtml(String text) {
        if (text == null) return false;
        String t = text.trim().toLowerCase(Locale.US);
        return t.startsWith("<!doctype") || t.startsWith("<html") || t.startsWith("<head") || t.startsWith("<body");
    }

    private static boolean isWafShielded(int status, String text) {
        if (looksLikeHtml(text)) return true;
        if (text == null || text.length() == 0) return false;
        if (status == 403 || status == 503 || status == 429) {
            String low = text.length() > 1600 ? text.substring(0, 1600).toLowerCase(Locale.US) : text.toLowerCase(Locale.US);
            return low.contains("just a moment")
                    || low.contains("cf-browser-verification")
                    || low.contains("challenges.cloudflare")
                    || low.contains("_cf_chl_opt")
                    || low.contains("attention required")
                    || low.contains("ddos-guard")
                    || low.contains("enable javascript and cookies");
        }
        return false;
    }

    private static JSONObject simpleHttp(Context ctx, String urlStr, String method,
                                         JSONObject headers, String body) {
        JSONObject out = new JSONObject();
        HttpURLConnection conn = null;
        try {
            String curUrl = normalizeHttpUrl(urlStr);
            String origOrigin = originOfUrl(curUrl);
            String curMethod = (method == null || method.trim().length() == 0) ? "GET" : method.trim().toUpperCase(Locale.US);
            String curBody = body;
            int code = 0;
            for (int hop = 0; hop < 4; hop++) {
                conn = openConnection(ctx, curUrl);
                conn.setInstanceFollowRedirects(false);
                conn.setConnectTimeout(9000);
                conn.setReadTimeout(12000);
                conn.setRequestMethod(curMethod);
                conn.setRequestProperty("User-Agent", getWebUa(ctx));
                if (headers != null) {
                    Iterator<String> it = headers.keys();
                    while (it.hasNext()) {
                        String k = it.next();
                        conn.setRequestProperty(k, headers.optString(k, ""));
                    }
                }
                if (curBody != null && curBody.length() > 0 && !"GET".equals(curMethod) && !"HEAD".equals(curMethod)) {
                    conn.setDoOutput(true);
                    OutputStream os = conn.getOutputStream();
                    try {
                        os.write(curBody.getBytes("UTF-8"));
                        os.flush();
                    } finally {
                        try { os.close(); } catch (Exception ignored) {}
                    }
                }
                code = conn.getResponseCode();
                if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
                    String loc = conn.getHeaderField("Location");
                    try { conn.disconnect(); } catch (Exception ignored) {}
                    conn = null;
                    if (loc == null || loc.length() == 0) break;
                    URL resolved = new URL(new URL(curUrl), loc);
                    String nextUrl = resolved.toString();
                    if (!isHttpOrHttpsUrl(nextUrl) || !origOrigin.equals(originOfUrl(nextUrl))) {
                        out.put("status", 0);
                        out.put("ok", false);
                        out.put("error", "blocked cross-origin redirect");
                        return out;
                    }
                    curUrl = nextUrl;
                    if (code == 303 || ((code == 301 || code == 302) && "POST".equals(curMethod))) {
                        curMethod = "GET";
                        curBody = null;
                    }
                    continue;
                }
                break;
            }
            if (conn == null) {
                out.put("status", code);
                out.put("ok", false);
                out.put("error", "too many redirects");
                return out;
            }
            InputStream is = code >= 400 ? conn.getErrorStream() : conn.getInputStream();
            String text = "";
            if (is != null) {
                ByteArrayOutputStream bos = new ByteArrayOutputStream();
                try {
                    byte[] buf = new byte[4096];
                    int n;
                    int total = 0;
                    while ((n = is.read(buf)) != -1) {
                        total += n;
                        if (total > 512 * 1024) break;
                        bos.write(buf, 0, n);
                    }
                } finally {
                    try { is.close(); } catch (Exception ignored) {}
                }
                text = new String(bos.toByteArray(), "UTF-8");
            }
            out.put("status", code);
            out.put("ok", code >= 200 && code < 300);
            out.put("text", text);
        } catch (Exception e) {
            try {
                out.put("status", 0);
                out.put("ok", false);
                out.put("error", String.valueOf(e));
            } catch (Exception ignored) {}
        } finally {
            if (conn != null) try { conn.disconnect(); } catch (Exception ignored) {}
        }
        return out;
    }

    private static boolean refreshNewApiTokenBg(Context ctx, JSONObject st, JSONObject cred,
                                                String credKey, String siteOrig, String ck, String uid) {
        if (cred.optBoolean("webNoRefresh", false)) return false;
        try {
            JSONObject hd = new JSONObject();
            if (ck != null && ck.length() > 0) hd.put("Cookie", ck);
            if (uid != null && uid.length() > 0) {
                hd.put("New-Api-User", uid);
                if (st.optBoolean("veloera", false)) hd.put("Veloera-User", uid);
            }
            String sid = cred.optString("webSid", "");
            if (sid.length() > 0) hd.put("X-Auth-Session", sid);
            JSONObject r = simpleHttp(ctx, siteOrig + "/api/user/auth/refresh", "POST", hd, null);
            int rCode = r.optInt("status", 0);
            if (rCode == 404 || rCode == 405) {
                cred.put("webNoRefresh", true);
                JSONObject patch = new JSONObject();
                patch.put("webNoRefresh", true);
                patchStoreCredFields(ctx, credKey, patch, null);
                return false;
            }
            if (!r.optBoolean("ok")) return false;
            JSONObject j = new JSONObject(r.optString("text", "{}"));
            JSONObject bundle = j.optJSONObject("data") != null ? j.optJSONObject("data") : j;
            String tok = bundle != null ? bundle.optString("access_token", "") : "";
            if (tok.length() == 0) return false;
            cred.put("webAccessToken", tok);
            long exp = bundle.optLong("access_expires_at", 0L);
            long expMs = exp > 1000000000000L ? exp : (exp > 0L ? exp * 1000L : System.currentTimeMillis() + 600000L);
            cred.put("webAccessExp", expMs);
            JSONObject patch = new JSONObject();
            patch.put("webAccessToken", tok);
            patch.put("webAccessExp", expMs);
            patchStoreCredFields(ctx, credKey, patch, null);
            return true;
        } catch (Exception ignored) {
            return false;
        }
    }

    private static boolean refreshSub2TokenBg(Context ctx, JSONObject st, JSONObject cred,
                                              String credKey, String apiOrig, String ck) {
        if (st.optBoolean("sub2NoRefresh", false)) return false;
        String rt = cred.optString("webRefresh", "");
        if (rt.length() == 0) return false;
        try {
            JSONObject hd = new JSONObject();
            hd.put("Content-Type", "application/json");
            if (ck != null && ck.length() > 0) hd.put("Cookie", ck);
            JSONObject reqBody = new JSONObject();
            reqBody.put("refresh_token", rt);
            JSONObject r = simpleHttp(ctx, apiOrig + "/api/v1/auth/refresh", "POST", hd, reqBody.toString());
            int rCode = r.optInt("status", 0);
            String rTxt = r.optString("text", "");
            if (rCode == 401 && !isWafShielded(rCode, rTxt)) {
                cred.remove("webRefresh");
                patchStoreCredFields(ctx, credKey, null, new String[]{"webRefresh"});
                return false;
            }
            if (rCode == 403 && !isWafShielded(rCode, rTxt)) {
                String low = rTxt.toLowerCase(Locale.US);
                if (low.contains("invalid") || low.contains("expired") || low.contains("revoked") || low.contains("refresh")) {
                    cred.remove("webRefresh");
                    patchStoreCredFields(ctx, credKey, null, new String[]{"webRefresh"});
                }
                return false;
            }
            if (!r.optBoolean("ok") || isWafShielded(rCode, rTxt)) return false;
            JSONObject j = new JSONObject(rTxt);
            JSONObject d = j.optJSONObject("data") != null ? j.optJSONObject("data") : j;
            if (d == null) return false;
            String at = d.optString("access_token", d.optString("accessToken", d.optString("token", "")));
            String nrt = d.optString("refresh_token", d.optString("refreshToken", ""));
            if (at.length() == 0) return false;
            long nowMs = System.currentTimeMillis();
            cred.put("webToken", at);
            if (nrt.length() > 0) cred.put("webRefresh", nrt);
            cred.put("sessionAt", nowMs);
            JSONObject patch = new JSONObject();
            patch.put("webToken", at);
            if (nrt.length() > 0) patch.put("webRefresh", nrt);
            patch.put("sessionAt", nowMs);
            patchStoreCredFields(ctx, credKey, patch, null);
            return true;
        } catch (Exception ignored) {
            return false;
        }
    }

    private static String resolveApiOrigin(JSONObject st) {
        if (st == null) return "";
        String ah = st.optString("apiHost", "").trim();
        if (ah.length() > 0) {
            String o = originOfUrl(ah);
            if (o.length() > 0) return o;
        }
        return originOfUrl(st.optString("siteUrl", ""));
    }

    private static void markBgSessionExpired(Context ctx, JSONObject cred, String credKey, boolean dropSub2Tokens) {
        if (ctx == null || cred == null || credKey == null || credKey.length() == 0) return;
        try {
            cred.put("sessionOk", false);
            cred.remove("webAccessToken");
            cred.remove("webAccessExp");
            if (dropSub2Tokens) {
                cred.remove("webToken");
            }
            JSONObject patch = new JSONObject();
            patch.put("sessionOk", false);
            String[] rems = dropSub2Tokens
                    ? new String[]{"webAccessToken", "webAccessExp", "webToken"}
                    : new String[]{"webAccessToken", "webAccessExp"};
            patchStoreCredFields(ctx, credKey, patch, rems);
        } catch (Exception ignored) {}
    }

    private static final class BgBalResult {
        Double balance;
        boolean expired;
        boolean wafBlocked;
        boolean netError;
        int status;
    }

    private static BgBalResult queryBalanceBg(Context ctx, JSONObject st, JSONObject cred,
                                              String credKey, String acctKey, boolean allowCmFallback) {
        BgBalResult out = new BgBalResult();
        String siteOrig = originOfUrl(st.optString("siteUrl", ""));
        String apiOrig = resolveApiOrigin(st);
        if (siteOrig.length() == 0 && apiOrig.length() == 0) return out;
        String fam = st.optString("adapterResolved", "");
        if (fam.length() == 0) fam = "webview".equals(st.optString("type", "")) ? "sub2" : "newapi";
        double qpu = st.optDouble("quotaPerUnit", 500000.0);
        if (qpu <= 0) qpu = 500000.0;

        try {
            JSONObject hd = new JSONObject();
            String tok = cred.optString("webToken", "");
            String accTok = cred.optString("webAccessToken", "");
            String apiTok = cred.optString("token", "");
            String uid = cred.optString("userId", cred.optString("webUserId", ""));
            String ck = readCookieHeaderForAcct(ctx, siteOrig, acctKey, allowCmFallback);
            if (ck != null && ck.length() > 0) hd.put("Cookie", ck);

            if ("sub2".equals(fam)) {
                if (tok.length() > 0) hd.put("Authorization", "Bearer " + tok);
                JSONObject r = simpleHttp(ctx, apiOrig + "/api/v1/auth/me", "GET", hd, null);
                int code = r.optInt("status", 0);
                String txt = r.optString("text", "");
                if ((code == 401 || code == 403) && !isWafShielded(code, txt)) {
                    if (refreshSub2TokenBg(ctx, st, cred, credKey, apiOrig, ck)) {
                        hd.put("Authorization", "Bearer " + cred.optString("webToken", ""));
                        r = simpleHttp(ctx, apiOrig + "/api/v1/auth/me", "GET", hd, null);
                        code = r.optInt("status", 0);
                        txt = r.optString("text", "");
                    }
                }
                out.status = code;
                if (isWafShielded(code, txt)) { out.wafBlocked = true; return out; }
                if (code == 401 || code == 403) { out.expired = true; return out; }
                if (r.optBoolean("ok")) {
                    JSONObject j = new JSONObject(txt);
                    JSONObject u = j.optJSONObject("data") != null ? j.optJSONObject("data") : j;
                    if (u != null && u.has("balance") && !u.isNull("balance")) {
                        out.balance = u.optDouble("balance");
                        return out;
                    }
                }
                if (code == 0 || code >= 500 || !r.optBoolean("ok")) out.netError = true;
            } else if ("voapi".equals(fam)) {
                if (tok.length() == 0) { out.expired = true; return out; }
                hd.put("Authorization", "Bearer " + tok);
                JSONObject r = simpleHttp(ctx, siteOrig + "/api/user/info", "GET", hd, null);
                int code = r.optInt("status", 0);
                String txt = r.optString("text", "");
                out.status = code;
                if (isWafShielded(code, txt)) { out.wafBlocked = true; return out; }
                if (code == 401 || code == 403) { out.expired = true; return out; }
                if (r.optBoolean("ok")) {
                    JSONObject j = new JSONObject(txt);
                    if (j.optInt("code", -1) == 2) { out.expired = true; return out; }
                    JSONObject d = j.optJSONObject("data");
                    if (d != null) {
                        out.balance = d.optDouble("basicBalance", 0.0) + d.optDouble("bindBalance", 0.0);
                        return out;
                    }
                }
                if (code == 0 || code >= 500 || !r.optBoolean("ok")) out.netError = true;
            } else {
                if (apiTok.length() > 0 && uid.length() > 0) {
                    hd.put("Authorization", apiTok);
                } else if (accTok.length() > 0) {
                    hd.put("Authorization", "Bearer " + accTok);
                }
                if (uid.length() > 0) {
                    hd.put("New-Api-User", uid);
                    if (st.optBoolean("veloera", false)) hd.put("Veloera-User", uid);
                }
                JSONObject r = simpleHttp(ctx, siteOrig + "/api/user/self", "GET", hd, null);
                int code = r.optInt("status", 0);
                String txt = r.optString("text", "");
                if ((code == 401 || code == 403) && !isWafShielded(code, txt) && apiTok.length() == 0) {
                    if (refreshNewApiTokenBg(ctx, st, cred, credKey, siteOrig, ck, uid)) {
                        hd.put("Authorization", "Bearer " + cred.optString("webAccessToken", ""));
                        r = simpleHttp(ctx, siteOrig + "/api/user/self", "GET", hd, null);
                        code = r.optInt("status", 0);
                        txt = r.optString("text", "");
                    }
                }
                out.status = code;
                if (isWafShielded(code, txt)) { out.wafBlocked = true; return out; }
                if (code == 401 || code == 403) { out.expired = true; return out; }
                if (r.optBoolean("ok")) {
                    JSONObject j = new JSONObject(txt);
                    if (j.has("success") && !j.optBoolean("success", false)) {
                        String em = j.optString("message", j.optString("msg", "")).toLowerCase(Locale.US);
                        if (em.contains("未登录") || em.contains("无权") || em.contains("登录") || em.contains("unauth") || em.contains("login") || em.contains("token")) {
                            out.expired = true;
                        } else {
                            out.netError = true;
                        }
                        return out;
                    }
                    JSONObject d = j.optJSONObject("data");
                    if (d != null && d.has("quota") && !d.isNull("quota")) {
                        out.balance = d.optDouble("quota", 0.0) / qpu;
                        return out;
                    }
                }
                if (code == 0 || code >= 500 || !r.optBoolean("ok")) out.netError = true;
            }
        } catch (Exception e) {
            out.netError = true;
        }
        return out;
    }

    private static String pickPrimaryKeyBg(JSONObject cred) {
        if (cred == null) return "";
        JSONArray ks = cred.optJSONArray("keys");
        if (ks != null) {
            for (int i = 0; i < ks.length(); i++) {
                String k = ks.optString(i, "").trim();
                if (k.length() > 0) return k;
            }
        }
        return cred.optString("apiKey", "").trim();
    }

    private static String probeApiKeyBg(Context ctx, JSONObject st, JSONObject cred) {
        String key = pickPrimaryKeyBg(cred);
        if (key.length() == 0) return "nokey";
        String apiBase = st.optString("apiBase", "").trim();
        if (apiBase.length() == 0) {
            String apiOrig = resolveApiOrigin(st);
            if (apiOrig.length() == 0) return "skip";
            apiBase = apiOrig + "/v1";
        }
        while (apiBase.endsWith("/")) apiBase = apiBase.substring(0, apiBase.length() - 1);
        String url = apiBase + "/models";
        try {
            JSONObject hd = new JSONObject();
            hd.put("Authorization", "Bearer " + key);
            String pUa = st.optString("probeUa", "").trim();
            if (pUa.length() > 0) hd.put("User-Agent", pUa);
            String fam = st.optString("adapterResolved", "");
            if ("newapi".equals(fam) || fam.length() == 0) {
                String uid = cred.optString("userId", cred.optString("webUserId", ""));
                if (uid.length() > 0) {
                    hd.put("New-Api-User", uid);
                    if (st.optBoolean("veloera", false)) hd.put("Veloera-User", uid);
                }
            }
            JSONObject r = simpleHttp(ctx, url, "GET", hd, null);
            int code = r.optInt("status", 0);
            String txt = r.optString("text", "");
            if (isWafShielded(code, txt)) return "waf";
            if (code >= 200 && code < 300) return "ok";
            if (code == 401 || code == 403) {
                String low = txt.toLowerCase(Locale.US);
                if (low.contains("invalid") || low.contains("disabled") || low.contains("revoked")
                        || low.contains("unauthorized") || txt.contains("无效") || txt.contains("禁用") || txt.contains("令牌")) {
                    appendDiagLog(ctx, "bg-conn", url, code, "后台密钥探活被拒: " + txt);
                    return "fail";
                }
                return "skip";
            }
            if (code == 0 || code >= 500) {
                appendDiagLog(ctx, "bg-conn", url, code, "后台接口不可达: " + r.optString("error", "HTTP " + code));
                return "net_err";
            }
            return "skip";
        } catch (Exception e) {
            return "skip";
        }
    }

    private static String tryCheckinBg(Context ctx, JSONObject st, JSONObject cred,
                                       String credKey, String acctKey, boolean allowCmFallback) {
        String siteOrig = originOfUrl(st.optString("siteUrl", ""));
        String apiOrig = resolveApiOrigin(st);
        if (siteOrig.length() == 0 && apiOrig.length() == 0) return "manual";
        String fam = st.optString("adapterResolved", "");
        if (fam.length() == 0) fam = "webview".equals(st.optString("type", "")) ? "sub2" : "newapi";
        try {
            JSONObject hd = new JSONObject();
            String tok = cred.optString("webToken", "");
            String accTok = cred.optString("webAccessToken", "");
            String apiTok = cred.optString("token", "");
            String uid = cred.optString("userId", cred.optString("webUserId", ""));
            String ck = readCookieHeaderForAcct(ctx, siteOrig, acctKey, allowCmFallback);
            if (ck != null && ck.length() > 0) hd.put("Cookie", ck);
            if ("sub2".equals(fam) || "voapi".equals(fam)) {
                if (tok.length() > 0) hd.put("Authorization", "Bearer " + tok);
            } else {
                if (apiTok.length() > 0 && uid.length() > 0) hd.put("Authorization", apiTok);
                else if (accTok.length() > 0) hd.put("Authorization", "Bearer " + accTok);
                else if (tok.length() > 0) hd.put("Authorization", "Bearer " + tok);
            }
            if (uid.length() > 0) {
                hd.put("New-Api-User", uid);
                if (st.optBoolean("veloera", false)) hd.put("Veloera-User", uid);
            }

            JSONObject recApi = st.optJSONObject("ckApi");
            String url;
            String method = "POST";
            String body = null;
            if (recApi != null && recApi.optString("url", "").trim().length() > 0) {
                url = recApi.optString("url").trim();
                if (url.startsWith("/") && siteOrig.length() > 0) url = siteOrig + url;
                String recOrig = originOfUrl(url);
                if (recOrig.length() == 0 || (!recOrig.equals(siteOrig) && !recOrig.equals(apiOrig))) {
                    appendDiagLogEx(ctx, "WARN", "bg-ck", url, 0, "已拦截跨源自定义签到接口", false);
                    return "manual";
                }
                method = recApi.optString("method", "POST");
                body = recApi.optString("body", "");
                if (recApi.optString("ct", "").length() > 0) hd.put("Content-Type", recApi.optString("ct"));
            } else if ("sub2".equals(fam)) {
                url = apiOrig + "/api/v1/user/checkin";
            } else if ("voapi".equals(fam)) {
                url = siteOrig + "/api/check_in";
            } else if (st.optBoolean("veloera", false)) {
                url = siteOrig + "/api/user/check_in";
            } else {
                url = siteOrig + "/api/user/checkin";
            }
            JSONObject r = simpleHttp(ctx, url, method, hd, body);
            int code = r.optInt("status", 0);
            String txt = r.optString("text", "");
            if ("sub2".equals(fam) && (recApi == null || recApi.optString("url", "").trim().length() == 0)
                    && (code == 404 || code == 405)) {
                url = apiOrig + "/api/checkin";
                r = simpleHttp(ctx, url, method, hd, body);
                code = r.optInt("status", 0);
                txt = r.optString("text", "");
            }
            if ((code == 401 || code == 403) && !isWafShielded(code, txt)) {
                if ("sub2".equals(fam) && refreshSub2TokenBg(ctx, st, cred, credKey, apiOrig, ck)) {
                    hd.put("Authorization", "Bearer " + cred.optString("webToken", ""));
                    r = simpleHttp(ctx, url, method, hd, body);
                    code = r.optInt("status", 0);
                    txt = r.optString("text", "");
                } else if ("newapi".equals(fam) && apiTok.length() == 0 && refreshNewApiTokenBg(ctx, st, cred, credKey, siteOrig, ck, uid)) {
                    hd.put("Authorization", "Bearer " + cred.optString("webAccessToken", ""));
                    r = simpleHttp(ctx, url, method, hd, body);
                    code = r.optInt("status", 0);
                    txt = r.optString("text", "");
                }
            }
            if (isWafShielded(code, txt)) {
                appendDiagLog(ctx, "bg-ck", url, code, "HTML/人机盾页面拦截，保留登录态并降级页面签到");
                return "manual";
            }
            if (code == 401) return "expired";
            if (code == 403) {
                String low403 = txt.toLowerCase(Locale.US);
                if (low403.contains("未登录") || low403.contains("unauth") || low403.contains("login")
                        || low403.contains("token") || low403.contains("失效") || low403.contains("expired")) {
                    return "expired";
                }
                appendDiagLog(ctx, "bg-ck", url, code, "HTTP 403 签到受限/未开启，保留登录态");
                return "manual";
            }
            if (txt.contains("已签") || txt.toLowerCase(Locale.US).contains("already")) return "already";
            if (r.optBoolean("ok")) {
                try {
                    JSONObject j = new JSONObject(txt);
                    if ("voapi".equals(fam) && j.optInt("code", -1) == 2) return "expired";
                    String msg = j.optString("message", j.optString("msg", ""));
                    if (msg.contains("已签") || msg.toLowerCase(Locale.US).contains("already")) return "already";
                    if (j.has("success") && !j.optBoolean("success", false)) {
                        appendDiagLog(ctx, "bg-ck", url, code, msg);
                        return "manual";
                    }
                    if (j.has("code") && j.optInt("code", 0) != 0) {
                        appendDiagLog(ctx, "bg-ck", url, code, msg);
                        return "manual";
                    }
                    if (j.optBoolean("success", false) || j.optInt("code", -1) == 0 || j.has("data")) {
                        return "done";
                    }
                } catch (Exception ignored) {
                    appendDiagLog(ctx, "bg-ck", url, code, "非 JSON 响应，降级页面签到");
                    return "manual";
                }
            }
            String failMsg = (txt != null && txt.trim().length() > 0)
                    ? txt : r.optString("error", "HTTP " + code + " 空响应");
            appendDiagLog(ctx, "bg-ck", url, code, failMsg);
        } catch (Exception e) {
            appendDiagLog(ctx, "bg-ck", st.optString("name", ""), 0, String.valueOf(e));
        }
        return "manual";
    }

    private static String formatWidgetVal(JSONObject st, Double curBal) {
        if (curBal == null) return "—";
        if (st.optBoolean("tokens", false)) {
            double qpu = st.optDouble("quotaPerUnit", 500000.0);
            if (qpu <= 0) qpu = 500000.0;
            return Math.round(curBal * qpu) + " tok";
        }
        String sym = st.optString("sym", "$");
        double rate = st.optDouble("rate", 1.0);
        if (rate <= 0) rate = 1.0;
        return String.format(Locale.US, "%s%.2f", sym, curBal * rate);
    }

    private static final class WidgetRowCand {
        int priority;
        int origIdx;
        JSONObject row;
    }

    public static JSONObject runBackgroundSyncAndCheckin(Context ctx, boolean doCheckin,
                                                         boolean doRefresh, boolean notifyUser) {
        synchronized (BG_SYNC_LOCK) {
            JSONObject summary = new JSONObject();
            int okCk = 0, alreadyCk = 0, manualCk = 0, expiredN = 0, lowBalN = 0, refOk = 0;
            double totalDeltaUsd = 0.0;
            StringBuilder alertNames = new StringBuilder();
            String today = todayStr();

            try {
                final String metaRaw;
                final long startMetaVer;
                final JSONObject prevSnap;
                synchronized (META_LOCK) {
                    SharedPreferences nsp = nativePrefs(ctx);
                    metaRaw = nsp.getString(KEY_BG_META, "[]");
                    startMetaVer = nsp.getLong(KEY_BG_META_VER, 0L);
                    JSONObject ps;
                    try { ps = new JSONObject(nsp.getString(KEY_WIDGET_SNAP, "{}")); }
                    catch (Exception ignored) { ps = new JSONObject(); }
                    prevSnap = ps;
                }
                JSONArray stArr = new JSONArray(metaRaw);
                JSONObject cfg = new JSONObject(getBgScheduleConfigJson(ctx));
                double lowThresh = cfg.optDouble("lowBalanceThreshold", 0.0);

                LinkedHashMap<String, JSONObject> newUpdates = new LinkedHashMap<String, JSONObject>();
                LinkedHashMap<String, JSONObject> acctMetaPatches = new LinkedHashMap<String, JSONObject>();

                List<WidgetRowCand> allWidgetRows = new ArrayList<WidgetRowCand>();
                int totalElig = 0, totalDone = 0, connectedN = 0, warnStN = 0, okStN = 0;
                double totalUsd = 0.0;
                boolean metaMutated = false;

                for (int i = 0; i < stArr.length(); i++) {
                    if (Thread.currentThread().isInterrupted()) break;
                    JSONObject st = stArr.optJSONObject(i);
                    if (st == null) continue;
                    JSONArray accts = st.optJSONArray("accounts");
                    if (accts == null) continue;
                    String stId = st.optString("id", "");
                    String stOrigin = originOfUrl(st.optString("siteUrl", ""));
                    int sameOrigCount = 0;
                    for (int si = 0; si < stArr.length(); si++) {
                        JSONObject sOther = stArr.optJSONObject(si);
                        if (sOther != null && stOrigin.length() > 0 && stOrigin.equals(originOfUrl(sOther.optString("siteUrl", "")))) {
                            JSONArray oa = sOther.optJSONArray("accounts");
                            sameOrigCount += (oa != null ? oa.length() : 1);
                        }
                    }
                    boolean allowCmFallback = sameOrigCount <= 1;
                    boolean isVoCny = st.optBoolean("voCny", false);
                    String activeAid = st.optString("activeAcctId", "default");
                    boolean stConn = false;
                    boolean stHasWarn = false;
                    String stWarnTag = "";
                    String stWarnLvl = "err";
                    Double stPrimaryBal = null;
                    boolean stPrimaryPicked = false;
                    boolean stAnyCkElig = false;
                    boolean stAnyCkTodo = false;

                    for (int j = 0; j < accts.length(); j++) {
                        if (Thread.currentThread().isInterrupted()) break;
                        JSONObject a = accts.optJSONObject(j);
                        if (a == null) continue;
                        try {
                            boolean acctMutated = false;
                            String aid = a.optString("id", "default");
                            boolean isPrimaryAcct = activeAid.equals(aid) || (!stPrimaryPicked && j == 0);
                            String credKey = a.optString("credKey", "");
                            String acctKey = a.optString("acctKey", "");
                            String dispName = a.optString("dispName", st.optString("name", ""));
                            String credRaw = storeGet(ctx, credKey);
                            JSONObject cred = null;
                            if (credRaw != null && credRaw.length() > 2) {
                                try { cred = new JSONObject(credRaw); } catch (Exception ignored) {}
                            }

                            boolean hasKey = pickPrimaryKeyBg(cred).length() > 0;
                            boolean hasAuth = cred != null && (cred.optBoolean("sessionOk", false)
                                    || cred.optString("webToken", "").length() > 0
                                    || (cred.optString("token", "").length() > 0 && cred.optString("userId", "").length() > 0));
                            Double beforeBal = a.has("balance") && !a.isNull("balance") ? a.optDouble("balance") : null;
                            Double curBal = beforeBal;
                            if (hasAuth || hasKey || beforeBal != null) stConn = true;

                            boolean isExpired = false;
                            boolean isWaf = false;
                            boolean isNetErr = false;
                            boolean refSucceeded = false;

                            if (doRefresh && hasAuth) {
                                BgBalResult br = queryBalanceBg(ctx, st, cred, credKey, acctKey, allowCmFallback);
                                if (br.wafBlocked) {
                                    isWaf = true;
                                    appendDiagLog(ctx, "bg-ref", dispName, br.status, "后台刷新命中人机盾/HTML页，保留登录态");
                                } else if (br.expired) {
                                    isExpired = true;
                                    expiredN++;
                                    String famBg = st.optString("adapterResolved", "");
                                    if (famBg.length() == 0) famBg = "webview".equals(st.optString("type", "")) ? "sub2" : "newapi";
                                    markBgSessionExpired(ctx, cred, credKey, "sub2".equals(famBg) || "voapi".equals(famBg));
                                    a.put("state", "needlogin");
                                    acctMutated = true;
                                    metaMutated = true;
                                    if (alertNames.length() > 0) alertNames.append("、");
                                    alertNames.append(dispName).append("(掉线)");
                                    appendDiagLog(ctx, "bg-ref", dispName, br.status > 0 ? br.status : 401, "后台刷新 401/403 登录失效");
                                } else if (br.balance != null) {
                                    curBal = br.balance;
                                    a.put("balance", curBal);
                                    a.put("state", "ok");
                                    acctMutated = true;
                                    metaMutated = true;
                                    refSucceeded = true;
                                    refOk++;
                                } else if (br.netError) {
                                    isNetErr = true;
                                    a.put("state", "error");
                                    acctMutated = true;
                                    metaMutated = true;
                                    appendDiagLog(ctx, "bg-ref", dispName, br.status, "后台刷新网络或服务端异常");
                                }
                            }

                            JSONObject cs = cred != null ? cred.optJSONObject("connSummary") : null;
                            boolean hasCs = cs != null;
                            boolean csOk = hasCs && cs.optBoolean("ok", false);
                            boolean csBgOnly = hasCs && cs.optBoolean("bg", false);
                            boolean csNoKey = hasCs && cs.optBoolean("noKey", false);
                            boolean csExistent = hasCs && cs.optBoolean("existent", false);
                            String metaConnState = a.optString("connState", "");

                            String apiProbe = "skip";
                            if (doRefresh && hasKey && (!hasCs || csOk || csBgOnly)) {
                                apiProbe = probeApiKeyBg(ctx, st, cred);
                                if ("ok".equals(apiProbe) && csBgOnly && !csOk) {
                                    a.put("connState", "ok");
                                    acctMutated = true;
                                    metaMutated = true;
                                    csOk = true;
                                }
                            }

                            boolean ckEligible = "todo".equals(a.optString("checkin", "")) || "done".equals(a.optString("checkin", ""));
                            boolean ckDone = "done".equals(a.optString("checkin", "")) && today.equals(a.optString("checkinDay", ""));
                            if (ckEligible) {
                                totalElig++;
                                stAnyCkElig = true;
                            }

                            String ckOutcome = null;
                            double deltaUsd = 0.0;
                            if (doCheckin && ckEligible && hasAuth && !isExpired && !ckDone && !st.optBoolean("reloginCk", false)) {
                                ckOutcome = tryCheckinBg(ctx, st, cred, credKey, acctKey, allowCmFallback);
                                if ("done".equals(ckOutcome)) {
                                    BgBalResult afterRes = queryBalanceBg(ctx, st, cred, credKey, acctKey, allowCmFallback);
                                    if (afterRes.balance != null && afterRes.balance >= 0) {
                                        if (curBal != null && afterRes.balance > curBal + 0.0001) {
                                            double rawDelta = afterRes.balance - curBal;
                                            deltaUsd = isVoCny ? (rawDelta / 7.2) : rawDelta;
                                            totalDeltaUsd += deltaUsd;
                                        }
                                        curBal = afterRes.balance;
                                        a.put("balance", curBal);
                                        a.put("state", "ok");
                                        refSucceeded = true;
                                        isNetErr = false;
                                    }
                                    ckDone = true;
                                    a.put("checkin", "done");
                                    a.put("checkinDay", today);
                                    acctMutated = true;
                                    metaMutated = true;
                                    okCk++;
                                } else if ("already".equals(ckOutcome)) {
                                    ckDone = true;
                                    a.put("checkin", "done");
                                    a.put("checkinDay", today);
                                    acctMutated = true;
                                    metaMutated = true;
                                    alreadyCk++;
                                } else if ("expired".equals(ckOutcome)) {
                                    isExpired = true;
                                    expiredN++;
                                    String famCk = st.optString("adapterResolved", "");
                                    if (famCk.length() == 0) famCk = "webview".equals(st.optString("type", "")) ? "sub2" : "newapi";
                                    markBgSessionExpired(ctx, cred, credKey, "sub2".equals(famCk) || "voapi".equals(famCk));
                                    a.put("state", "needlogin");
                                    acctMutated = true;
                                    metaMutated = true;
                                    if (alertNames.length() > 0) alertNames.append("、");
                                    alertNames.append(dispName).append("(掉线)");
                                } else {
                                    manualCk++;
                                }
                            }

                            if (ckEligible) {
                                if (ckDone) totalDone++;
                                else stAnyCkTodo = true;
                            }
                            if (curBal != null && curBal >= 0) {
                                double usdEq = isVoCny ? (curBal / 7.2) : curBal;
                                totalUsd += usdEq;
                                if (lowThresh > 0 && usdEq < lowThresh) {
                                    lowBalN++;
                                    if (alertNames.length() > 0) alertNames.append("、");
                                    alertNames.append(dispName).append("(").append(formatWidgetVal(st, curBal)).append(")");
                                }
                            }

                            String acctWarnTag = "";
                            String acctWarnLvl = "err";
                            String prevState = a.optString("state", "");
                            if (isExpired || (!hasAuth && "needlogin".equals(prevState))) {
                                acctWarnTag = "掉线";
                                acctWarnLvl = "warn";
                            } else if (hasCs && !csOk) {
                                if (csNoKey) { acctWarnTag = "无钥"; acctWarnLvl = "warn"; }
                                else if (csExistent) { acctWarnTag = "探针"; acctWarnLvl = "warn"; }
                                else { acctWarnTag = "不通"; acctWarnLvl = "err"; }
                            } else if (!hasCs && ("fail".equals(metaConnState) || "existent".equals(metaConnState) || "nokey".equals(metaConnState))) {
                                if ("nokey".equals(metaConnState)) { acctWarnTag = "无钥"; acctWarnLvl = "warn"; }
                                else if ("existent".equals(metaConnState)) { acctWarnTag = "探针"; acctWarnLvl = "warn"; }
                                else { acctWarnTag = "不通"; acctWarnLvl = "err"; }
                            } else if ("fail".equals(apiProbe) || "net_err".equals(apiProbe) || isNetErr) {
                                acctWarnTag = "不通";
                                acctWarnLvl = "err";
                            } else if (isWaf) {
                                acctWarnTag = "盾拦";
                                acctWarnLvl = "warn";
                            } else if ("error".equals(prevState) && !refSucceeded) {
                                acctWarnTag = "异常";
                                acctWarnLvl = "err";
                            }

                            if (acctWarnTag.length() > 0) {
                                if (!stHasWarn || ("warn".equals(stWarnLvl) && "err".equals(acctWarnLvl))) {
                                    stHasWarn = true;
                                    stWarnTag = acctWarnTag;
                                    stWarnLvl = acctWarnLvl;
                                }
                            }

                            if (isPrimaryAcct) {
                                stPrimaryBal = curBal;
                                stPrimaryPicked = true;
                            }

                            String uk = stId + "|" + aid;
                            if (acctMutated) {
                                JSONObject mp = new JSONObject();
                                if (a.has("balance") && !a.isNull("balance")) mp.put("balance", a.optDouble("balance"));
                                mp.put("state", a.optString("state", ""));
                                mp.put("checkin", a.optString("checkin", ""));
                                mp.put("checkinDay", a.optString("checkinDay", ""));
                                if (a.has("connState")) mp.put("connState", a.optString("connState", ""));
                                acctMetaPatches.put(uk, mp);
                            }

                            boolean apiProbeBad = "fail".equals(apiProbe) || "net_err".equals(apiProbe);
                            boolean apiProbeRecovered = "ok".equals(apiProbe) && csBgOnly && !hasCs;
                            if (refSucceeded || ckOutcome != null || isExpired || isNetErr || apiProbeBad || "ok".equals(apiProbe)) {
                                JSONObject up = new JSONObject();
                                up.put("stId", stId);
                                up.put("acctId", aid);
                                up.put("at", System.currentTimeMillis());
                                if (refSucceeded && curBal != null && curBal >= 0) {
                                    up.put("balance", curBal);
                                    up.put("balFresh", true);
                                }
                                if ("done".equals(ckOutcome) || "already".equals(ckOutcome)) {
                                    up.put("checkinDone", true);
                                    up.put("checkinDay", today);
                                }
                                if (deltaUsd > 0.0001) {
                                    up.put("deltaUsd", deltaUsd);
                                    up.put("deltaDay", today);
                                }
                                if (isExpired) up.put("expired", true);
                                else if (refSucceeded) up.put("expired", false);
                                if (isNetErr) up.put("netError", true);
                                else if (refSucceeded) up.put("netError", false);
                                up.put("wafBlocked", isWaf);
                                if (apiProbeBad || "ok".equals(apiProbe)) {
                                    up.put("apiProbe", apiProbe);
                                }
                                newUpdates.put(uk, up);
                            }
                        } catch (Exception acctEx) {
                            appendDiagLogEx(ctx, "WARN", "bg-acct", st.optString("name", ""), 0,
                                    "单账号后台同步跳过: " + formatThrowableBrief(acctEx), false);
                        }
                    }

                    if (stConn) connectedN++;
                    if (stHasWarn) warnStN++;
                    else if (stConn) okStN++;

                    String stCkBadge = stAnyCkElig ? (stAnyCkTodo ? "todo" : "done") : "";
                    JSONObject wi = new JSONObject();
                    wi.put("name", st.optString("name", ""));
                    wi.put("val", formatWidgetVal(st, stPrimaryBal));
                    wi.put("ok", !stHasWarn);
                    if (stHasWarn) {
                        wi.put("tag", stWarnTag);
                        wi.put("lvl", stWarnLvl);
                    }
                    wi.put("ck", stCkBadge);

                    WidgetRowCand cand = new WidgetRowCand();
                    cand.origIdx = i;
                    cand.row = wi;
                    if (stHasWarn && "err".equals(stWarnLvl)) cand.priority = 0;
                    else if (stHasWarn) cand.priority = 1;
                    else if ("todo".equals(stCkBadge)) cand.priority = 2;
                    else if (stConn) cand.priority = 3;
                    else cand.priority = 4;
                    allWidgetRows.add(cand);
                }

                // Merge pending updates safely under UPDATES_LOCK without discarding prior unconsumed valid data
                synchronized (UPDATES_LOCK) {
                    LinkedHashMap<String, JSONObject> upMap = new LinkedHashMap<String, JSONObject>();
                    try {
                        JSONArray oldUps = new JSONArray(nativePrefs(ctx).getString(KEY_BG_UPDATES, "[]"));
                        for (int u = 0; u < oldUps.length(); u++) {
                            JSONObject o = oldUps.optJSONObject(u);
                            if (o == null) continue;
                            String uk = o.optString("stId", "") + "|" + o.optString("acctId", "default");
                            upMap.put(uk, o);
                        }
                    } catch (Exception ignored) {}
                    for (Map.Entry<String, JSONObject> ent : newUpdates.entrySet()) {
                        String uk = ent.getKey();
                        JSONObject nu = ent.getValue();
                        JSONObject prev = upMap.get(uk);
                        if (prev == null) {
                            upMap.put(uk, nu);
                        } else {
                            prev.put("at", nu.optLong("at", System.currentTimeMillis()));
                            if (nu.optBoolean("balFresh", false) && nu.has("balance")) {
                                prev.put("balance", nu.optDouble("balance"));
                                prev.put("balFresh", true);
                            }
                            String prevCkDay = prev.optString("checkinDay", "");
                            if (nu.optBoolean("checkinDone", false)) {
                                String nuDay = nu.optString("checkinDay", today);
                                if (prevCkDay.length() == 0 || nuDay.compareTo(prevCkDay) >= 0) {
                                    prev.put("checkinDone", true);
                                    prev.put("checkinDay", nuDay);
                                }
                            }
                            if (nu.optDouble("deltaUsd", 0.0) > 0.0001) {
                                String nuDeltaDay = nu.optString("deltaDay", today);
                                double prevD = nuDeltaDay.equals(prev.optString("deltaDay", prevCkDay))
                                        ? prev.optDouble("deltaUsd", 0.0) : 0.0;
                                prev.put("deltaUsd", prevD + nu.optDouble("deltaUsd", 0.0));
                                prev.put("deltaDay", nuDeltaDay);
                            }
                            if (nu.has("expired")) {
                                if (nu.optBoolean("expired", false)) prev.put("expired", true);
                                else if (nu.optBoolean("balFresh", false)) prev.put("expired", false);
                            }
                            if (nu.has("netError")) {
                                prev.put("netError", nu.optBoolean("netError", false));
                            }
                            prev.put("wafBlocked", nu.optBoolean("wafBlocked", false));
                            if (nu.has("apiProbe")) {
                                prev.put("apiProbe", nu.optString("apiProbe", ""));
                            }
                            upMap.put(uk, prev);
                        }
                    }
                    JSONArray dedupUps = new JSONArray();
                    int capStart = Math.max(0, upMap.size() - 100);
                    int idxU = 0;
                    for (JSONObject uObj : upMap.values()) {
                        if (idxU++ >= capStart) dedupUps.put(uObj);
                    }
                    nativePrefs(ctx).edit().putString(KEY_BG_UPDATES, dedupUps.toString()).apply();
                }

                // Sort widget rows by health priority, then original order
                Collections.sort(allWidgetRows, new Comparator<WidgetRowCand>() {
                    @Override
                    public int compare(WidgetRowCand a, WidgetRowCand b) {
                        if (a.priority != b.priority) return a.priority - b.priority;
                        return a.origIdx - b.origIdx;
                    }
                });
                JSONArray widgetItems = new JSONArray();
                for (int wiIdx = 0; wiIdx < Math.min(6, allWidgetRows.size()); wiIdx++) {
                    widgetItems.put(allWidgetRows.get(wiIdx).row);
                }

                double prevIncUsd = today.equals(prevSnap.optString("todayIncomeDay", ""))
                        ? prevSnap.optDouble("todayIncomeUsd", 0.0) : 0.0;
                double accumTodayIncUsd = prevIncUsd + totalDeltaUsd;

                int ckDenom = Math.max(totalElig, totalDone);
                int todoRem = Math.max(0, ckDenom - totalDone);
                JSONObject wSnap = new JSONObject();
                wSnap.put("time", "更新 " + nowHm());
                wSnap.put("leftK", "总余额 · 已接 " + connectedN + "/" + stArr.length() + " 家");
                wSnap.put("balOnly", String.format(Locale.US, "$%.2f", totalUsd));
                wSnap.put("totalBal", String.format(Locale.US, "$%.2f · %d家", totalUsd, connectedN));
                wSnap.put("ckText", "今日已签 " + totalDone + "/" + ckDenom);
                wSnap.put("allCkDone", ckDenom > 0 && todoRem == 0);
                wSnap.put("todayIncomeUsd", accumTodayIncUsd);
                wSnap.put("todayIncomeDay", today);
                String rightValStr;
                if (accumTodayIncUsd > 0.0001) {
                    rightValStr = String.format(Locale.US, "今日进账 +$%.2f", accumTodayIncUsd);
                } else if (warnStN > 0) {
                    rightValStr = "正常 " + okStN + " · 异常 " + warnStN;
                } else if (todoRem > 0) {
                    rightValStr = "待签 " + todoRem + " 项";
                } else {
                    rightValStr = "正常 " + okStN + " 家 · 全畅通";
                }
                wSnap.put("rightV", rightValStr);
                wSnap.put("connCount", connectedN);
                wSnap.put("okCount", okStN);
                wSnap.put("warnCount", warnStN);
                wSnap.put("totalCount", stArr.length());
                wSnap.put("items", widgetItems);

                // Commit KEY_BG_META and KEY_WIDGET_SNAP safely under META_LOCK without clobbering concurrent foreground edits
                synchronized (META_LOCK) {
                    SharedPreferences nsp = nativePrefs(ctx);
                    long curVer = nsp.getLong(KEY_BG_META_VER, 0L);
                    SharedPreferences.Editor ed = nsp.edit();
                    if (curVer == startMetaVer) {
                        if (metaMutated) {
                            ed.putString(KEY_BG_META, stArr.toString());
                            ed.putLong(KEY_BG_META_VER, curVer + 1L);
                        }
                        if (stArr.length() > 0) {
                            ed.putString(KEY_WIDGET_SNAP, wSnap.toString());
                        }
                    } else if (metaMutated && !acctMetaPatches.isEmpty()) {
                        try {
                            JSONArray freshArr = new JSONArray(nsp.getString(KEY_BG_META, "[]"));
                            boolean patchedAny = false;
                            for (int fi = 0; fi < freshArr.length(); fi++) {
                                JSONObject fst = freshArr.optJSONObject(fi);
                                if (fst == null) continue;
                                String fSid = fst.optString("id", "");
                                JSONArray faccts = fst.optJSONArray("accounts");
                                if (faccts == null) continue;
                                for (int fj = 0; fj < faccts.length(); fj++) {
                                    JSONObject fa = faccts.optJSONObject(fj);
                                    if (fa == null) continue;
                                    JSONObject patch = acctMetaPatches.get(fSid + "|" + fa.optString("id", "default"));
                                    if (patch != null) {
                                        if (patch.has("balance")) fa.put("balance", patch.optDouble("balance"));
                                        if (patch.optString("checkin", "").equals("done")) {
                                            fa.put("checkin", "done");
                                            fa.put("checkinDay", patch.optString("checkinDay", today));
                                        }
                                        if ("needlogin".equals(patch.optString("state", ""))) {
                                            fa.put("state", "needlogin");
                                        }
                                        patchedAny = true;
                                    }
                                }
                            }
                            if (patchedAny) {
                                ed.putString(KEY_BG_META, freshArr.toString());
                                ed.putLong(KEY_BG_META_VER, curVer + 1L);
                            }
                        } catch (Exception ignored) {}
                    }
                    ed.apply();
                }
                requestWidgetRefreshUI(ctx);

                if (notifyUser) {
                    if (doCheckin) {
                        StringBuilder sb = new StringBuilder();
                        sb.append("成功 ").append(okCk).append(" 项");
                        if (alreadyCk > 0) sb.append(" · 已签 ").append(alreadyCk);
                        if (manualCk > 0) sb.append(" · 需页面处理 ").append(manualCk);
                        if (totalDeltaUsd > 0.0001) {
                            sb.append(String.format(Locale.US, " · 进账 +$%.2f", totalDeltaUsd));
                        }
                        postNotification(ctx, CHANNEL_CHECKIN, 5001, "镜站 · 后台签到完成", sb.toString());
                    }
                    if (expiredN > 0 || lowBalN > 0) {
                        postNotification(ctx, CHANNEL_ALERT, 5002,
                                "镜站 · 异常与低余额提醒",
                                alertNames.length() > 0 ? alertNames.toString() : "部分站点需要重新登录或余额偏低");
                    }
                }

                summary.put("ok", true);
                summary.put("refOk", refOk);
                summary.put("okCk", okCk);
                summary.put("alreadyCk", alreadyCk);
                summary.put("manualCk", manualCk);
                summary.put("expired", expiredN);
                summary.put("lowBal", lowBalN);
                summary.put("deltaUsd", totalDeltaUsd);
            } catch (Exception e) {
                appendDiagLog(ctx, "bg", "run", 0, String.valueOf(e));
                try {
                    summary.put("ok", false);
                    summary.put("error", String.valueOf(e));
                } catch (Exception ignored) {}
            }
            return summary;
        }
    }

    public static String peekBgUpdatesJson(Context ctx) {
        synchronized (UPDATES_LOCK) {
            return nativePrefs(ctx).getString(KEY_BG_UPDATES, "[]");
        }
    }

    public static void ackBgUpdates(Context ctx, long maxAt) {
        synchronized (UPDATES_LOCK) {
            SharedPreferences sp = nativePrefs(ctx);
            String raw = sp.getString(KEY_BG_UPDATES, "[]");
            if ("[]".equals(raw)) return;
            try {
                JSONArray arr = new JSONArray(raw);
                JSONArray remain = new JSONArray();
                for (int i = 0; i < arr.length(); i++) {
                    JSONObject o = arr.optJSONObject(i);
                    if (o != null && o.optLong("at", 0L) > maxAt) {
                        remain.put(o);
                    }
                }
                sp.edit().putString(KEY_BG_UPDATES, remain.toString()).apply();
            } catch (Exception e) {
                sp.edit().putString(KEY_BG_UPDATES, "[]").apply();
            }
        }
    }

    public static String consumeBgUpdatesJson(Context ctx) {
        synchronized (UPDATES_LOCK) {
            SharedPreferences sp = nativePrefs(ctx);
            String raw = sp.getString(KEY_BG_UPDATES, "[]");
            if (!"[]".equals(raw)) {
                sp.edit().putString(KEY_BG_UPDATES, "[]").apply();
            }
            return raw;
        }
    }
}
