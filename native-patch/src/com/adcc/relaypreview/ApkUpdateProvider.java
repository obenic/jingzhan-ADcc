package com.adcc.relaypreview;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.provider.OpenableColumns;

import java.io.File;
import java.io.FileNotFoundException;

/**
 * Minimal, hardened read-only ContentProvider that exposes ONLY the single
 * verified update APK file (<cacheDir>/updates/update.apk) to Android's system
 * PackageInstaller without requiring AndroidX FileProvider.
 */
public class ApkUpdateProvider extends ContentProvider {

    public static final String AUTHORITY = "com.adcc.relaypreview.apkprovider";
    public static final String APK_PATH_SEGMENT = "update.apk";
    public static final Uri APK_URI = Uri.parse("content://" + AUTHORITY + "/" + APK_PATH_SEGMENT);

    public static File getUpdateDir(Context ctx) {
        File dir = new File(ctx.getApplicationContext().getCacheDir(), "updates");
        if (!dir.exists()) {
            dir.mkdirs();
        }
        return dir;
    }

    public static File getApkFile(Context ctx) {
        return new File(getUpdateDir(ctx), APK_PATH_SEGMENT);
    }

    public static File getPartFile(Context ctx) {
        return new File(getUpdateDir(ctx), APK_PATH_SEGMENT + ".part");
    }

    private boolean isAllowedUri(Uri uri) {
        if (uri == null) return false;
        if (!AUTHORITY.equals(uri.getAuthority())) return false;
        String path = uri.getPath();
        return ("/" + APK_PATH_SEGMENT).equals(path);
    }

    @Override
    public boolean onCreate() {
        return true;
    }

    @Override
    public String getType(Uri uri) {
        return isAllowedUri(uri) ? "application/vnd.android.package-archive" : null;
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection, String[] selectionArgs, String sortOrder) {
        if (!isAllowedUri(uri) || getContext() == null) return null;
        File f = getApkFile(getContext());
        if (!f.exists() || !f.isFile()) return null;
        String[] cols = (projection != null && projection.length > 0)
                ? projection
                : new String[]{OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE};
        MatrixCursor cursor = new MatrixCursor(cols, 1);
        Object[] row = new Object[cols.length];
        for (int i = 0; i < cols.length; i++) {
            if (OpenableColumns.DISPLAY_NAME.equals(cols[i])) {
                row[i] = "jingzhan-update.apk";
            } else if (OpenableColumns.SIZE.equals(cols[i])) {
                row[i] = f.length();
            } else {
                row[i] = null;
            }
        }
        cursor.addRow(row);
        return cursor;
    }

    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        if (!isAllowedUri(uri) || getContext() == null) {
            throw new FileNotFoundException("Unauthorized URI");
        }
        if (mode == null || !"r".equals(mode)) {
            throw new SecurityException("Read-only provider");
        }
        File f = getApkFile(getContext());
        if (!f.exists() || !f.isFile()) {
            throw new FileNotFoundException("Update APK not found");
        }
        return ParcelFileDescriptor.open(f, ParcelFileDescriptor.MODE_READ_ONLY);
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        throw new UnsupportedOperationException("Read-only provider");
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        throw new UnsupportedOperationException("Read-only provider");
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        throw new UnsupportedOperationException("Read-only provider");
    }
}
