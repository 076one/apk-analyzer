package com.vahid.apkscan;

import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Build;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.*;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.MessageDigest;
import java.util.Arrays;

/** Checks GitHub Releases for a newer version and downloads its APK. */
public class Updater {
    public static final String REPO = "076one/apk-analyzer";
    public static final String PAGE = "https://github.com/" + REPO + "/releases/latest";

    public static class Release { public String tag, notes, apkUrl, page; public long size; }
    public interface Progress { void on(int percent); }

    public static Release latest() throws Exception {
        HttpURLConnection c = (HttpURLConnection) new URL("https://api.github.com/repos/" + REPO + "/releases/latest").openConnection();
        c.setConnectTimeout(15000); c.setReadTimeout(20000);
        c.setRequestProperty("Accept", "application/vnd.github+json");
        c.setRequestProperty("User-Agent", "APK-Analyzer");
        int code = c.getResponseCode();
        if (code != 200) { c.disconnect(); throw new IOException("HTTP " + code); }
        String body = new String(Analyzer.readStream(c.getInputStream(), 2 << 20), "UTF-8");
        c.disconnect();
        JSONObject j = new JSONObject(body);
        Release r = new Release();
        r.tag = j.optString("tag_name", "");
        r.notes = j.optString("body", "");
        r.page = j.optString("html_url", PAGE);
        JSONArray as = j.optJSONArray("assets");
        if (as != null) for (int i = 0; i < as.length(); i++) {
            JSONObject a = as.getJSONObject(i);
            if (a.optString("name").toLowerCase().endsWith(".apk")) {
                r.apkUrl = a.optString("browser_download_url");
                r.size = a.optLong("size");
                break;
            }
        }
        return r;
    }

    /** true when tag (e.g. v1.3) is newer than current versionName (e.g. 1.2) */
    public static boolean newer(String tag, String current) {
        int[] a = parse(tag), b = parse(current);
        for (int i = 0; i < 4; i++) { if (a[i] != b[i]) return a[i] > b[i]; }
        return false;
    }

    static int[] parse(String v) {
        int[] r = new int[4];
        String s = v.replaceAll("[^0-9.]", "");
        String[] p = s.split("\\.");
        for (int i = 0; i < p.length && i < 4; i++) try { r[i] = Integer.parseInt(p[i]); } catch (Exception e) { }
        return r;
    }

    public static void download(String url, File out, long size, Progress pg) throws Exception {
        HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
        c.setInstanceFollowRedirects(true);
        c.setConnectTimeout(15000); c.setReadTimeout(60000);
        c.setRequestProperty("User-Agent", "APK-Analyzer");
        int code = c.getResponseCode();
        if (code != 200) { c.disconnect(); throw new IOException("HTTP " + code); }
        long total = c.getContentLength() > 0 ? c.getContentLength() : size;
        InputStream in = c.getInputStream();
        OutputStream o = new FileOutputStream(out);
        byte[] buf = new byte[65536]; int n; long got = 0; int last = -1;
        while ((n = in.read(buf)) > 0) {
            o.write(buf, 0, n); got += n;
            if (total > 0) { int p = (int) (got * 100 / total); if (p != last) { last = p; pg.on(p); } }
        }
        o.close(); in.close(); c.disconnect();
    }

    /** The downloaded APK must be signed with the same key as this app. */
    @SuppressWarnings("deprecation")
    public static boolean sameSigner(PackageManager pm, String ourPkg, File apk) {
        try {
            byte[] mine = signer(pm.getPackageInfo(ourPkg, flag()), null);
            PackageInfo p = pm.getPackageArchiveInfo(apk.getAbsolutePath(), flag());
            if (p == null || !ourPkg.equals(p.packageName)) return false;
            byte[] theirs = signer(p, null);
            return mine != null && theirs != null && Arrays.equals(mine, theirs);
        } catch (Throwable t) { return false; }
    }

    @SuppressWarnings("deprecation")
    static int flag() { return Build.VERSION.SDK_INT >= 28 ? PackageManager.GET_SIGNING_CERTIFICATES : PackageManager.GET_SIGNATURES; }

    @SuppressWarnings("deprecation")
    static byte[] signer(PackageInfo p, Object unused) throws Exception {
        android.content.pm.Signature[] s = null;
        if (Build.VERSION.SDK_INT >= 28) { if (p.signingInfo != null) s = p.signingInfo.getApkContentsSigners(); }
        else s = p.signatures;
        if (s == null || s.length == 0) return null;
        return MessageDigest.getInstance("SHA-256").digest(s[0].toByteArray());
    }
}
