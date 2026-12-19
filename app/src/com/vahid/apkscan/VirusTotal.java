package com.vahid.apkscan;

import org.json.JSONObject;

import java.io.*;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.*;

/** Minimal VirusTotal API v3 client (user's own API key). Call from a background thread. */
public class VirusTotal {
    public static class Report {
        public boolean found;
        public int malicious, suspicious, harmless, undetected, total;
        public String label = "";
        public List<String> detections = new ArrayList<String>();
        public String error;
        public String link;
    }

    public interface Status { void on(String s); }

    final String key;
    public VirusTotal(String k) { key = k.trim(); }

    static class Resp { int code; String body; }

    Resp req(String method, String url, byte[] body, String ctype) throws IOException {
        HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
        c.setRequestMethod(method);
        c.setConnectTimeout(20000);
        c.setReadTimeout(body != null ? 300000 : 30000);
        c.setRequestProperty("x-apikey", key);
        c.setRequestProperty("accept", "application/json");
        if (body != null) {
            c.setDoOutput(true);
            c.setRequestProperty("Content-Type", ctype);
            c.setFixedLengthStreamingMode(body.length);
            OutputStream o = c.getOutputStream();
            o.write(body); o.close();
        }
        Resp r = new Resp();
        r.code = c.getResponseCode();
        InputStream in = r.code >= 400 ? c.getErrorStream() : c.getInputStream();
        r.body = in == null ? "" : new String(Analyzer.readStream(in, 32 << 20), "UTF-8");
        c.disconnect();
        return r;
    }

    static String err(Resp r) {
        if (r.code == 401) return L.T("کلید API نادرسته.");
        if (r.code == 429) return L.T("محدودیت تعداد درخواست VirusTotal (حساب رایگان: ۴ درخواست در دقیقه، ۵۰۰ در روز). کمی بعد دوباره امتحان کنید.");
        if (r.code == 413) return L.T("فایل برای VirusTotal خیلی بزرگه.");
        return L.T("خطای VirusTotal (کد ") + r.code + ")";
    }

    /** Lookup by hash. Returns report with found=false on 404. */
    public Report lookup(String sha) {
        Report rep = new Report();
        rep.link = "https://www.virustotal.com/gui/file/" + sha;
        try {
            Resp r = req("GET", "https://www.virustotal.com/api/v3/files/" + sha, null, null);
            if (r.code == 404) { rep.found = false; return rep; }
            if (r.code != 200) { rep.error = err(r); return rep; }
            JSONObject a = new JSONObject(r.body).getJSONObject("data").getJSONObject("attributes");
            JSONObject st = a.optJSONObject("last_analysis_stats");
            JSONObject res = a.optJSONObject("last_analysis_results");
            if (st == null || st.optInt("malicious") + st.optInt("undetected") + st.optInt("harmless") + st.optInt("suspicious") == 0) {
                rep.found = true; rep.total = 0; rep.error = L.T("فایل در VirusTotal هست ولی هنوز تحلیلش تموم نشده.");
                return rep;
            }
            fill(rep, st, res);
            JSONObject ptc = a.optJSONObject("popular_threat_classification");
            if (ptc != null) rep.label = ptc.optString("suggested_threat_label", "");
            rep.found = true;
        } catch (Throwable t) {
            rep.error = L.T("اتصال به VirusTotal برقرار نشد: ") + t.getMessage();
        }
        return rep;
    }

    static void fill(Report rep, JSONObject st, JSONObject res) {
        rep.malicious = st.optInt("malicious");
        rep.suspicious = st.optInt("suspicious");
        rep.harmless = st.optInt("harmless");
        rep.undetected = st.optInt("undetected");
        rep.total = rep.malicious + rep.suspicious + rep.harmless + rep.undetected;
        if (res != null) {
            Iterator<String> it = res.keys();
            List<String> mal = new ArrayList<String>(), sus = new ArrayList<String>();
            while (it.hasNext()) {
                String eng = it.next();
                JSONObject e = res.optJSONObject(eng);
                if (e == null) continue;
                String cat = e.optString("category");
                String rs = e.optString("result", "");
                if (rs.equals("null")) rs = "";
                if ("malicious".equals(cat)) mal.add(eng + ": " + rs);
                else if ("suspicious".equals(cat)) sus.add(eng + ": " + rs + L.T(" (مشکوک)"));
            }
            Collections.sort(mal); Collections.sort(sus);
            rep.detections.addAll(mal); rep.detections.addAll(sus);
        }
    }

    /** Upload file and wait for analysis. */
    public Report upload(File f, String sha, Status st) {
        Report rep = new Report();
        rep.link = "https://www.virustotal.com/gui/file/" + sha;
        try {
            String url = "https://www.virustotal.com/api/v3/files";
            if (f.length() > 32L * 1024 * 1024) {
                if (f.length() > 650L * 1024 * 1024) { rep.error = L.T("فایل بزرگ‌تر از ۶۵۰ مگابایته."); return rep; }
                Resp u = req("GET", "https://www.virustotal.com/api/v3/files/upload_url", null, null);
                if (u.code != 200) { rep.error = err(u); return rep; }
                url = new JSONObject(u.body).getString("data");
            }
            st.on(L.T("در حال آپلود فایل (") + (f.length() / 1024 / 1024 + 1) + L.T(" مگابایت)…"));
            String b = "----076one" + System.currentTimeMillis();
            byte[] head = ("--" + b + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"sample.apk\"\r\nContent-Type: application/octet-stream\r\n\r\n").getBytes("UTF-8");
            byte[] tail = ("\r\n--" + b + "--\r\n").getBytes("UTF-8");
            HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
            c.setRequestMethod("POST");
            c.setConnectTimeout(20000); c.setReadTimeout(300000);
            c.setRequestProperty("x-apikey", key);
            c.setRequestProperty("accept", "application/json");
            c.setRequestProperty("Content-Type", "multipart/form-data; boundary=" + b);
            c.setDoOutput(true);
            c.setFixedLengthStreamingMode((int) (head.length + f.length() + tail.length));
            OutputStream o = c.getOutputStream();
            o.write(head);
            InputStream in = new FileInputStream(f);
            byte[] buf = new byte[65536]; int n; long sent = 0, last = 0;
            while ((n = in.read(buf)) > 0) {
                o.write(buf, 0, n); sent += n;
                if (sent - last > 1 << 20) { last = sent; st.on(L.T("در حال آپلود… ") + (sent * 100 / Math.max(1, f.length())) + L.T("٪")); }
            }
            in.close();
            o.write(tail); o.close();
            Resp r = new Resp();
            r.code = c.getResponseCode();
            InputStream ri = r.code >= 400 ? c.getErrorStream() : c.getInputStream();
            r.body = ri == null ? "" : new String(Analyzer.readStream(ri, 1 << 20), "UTF-8");
            c.disconnect();
            if (r.code != 200) { rep.error = err(r); return rep; }
            String id = new JSONObject(r.body).getJSONObject("data").getString("id");
            for (int i = 0; i < 30; i++) {
                st.on(L.T("در صف تحلیل VirusTotal… (") + (i * 20) + L.T(" ثانیه، معمولاً ۱ تا ۵ دقیقه)"));
                Thread.sleep(20000);
                Resp a = req("GET", "https://www.virustotal.com/api/v3/analyses/" + id, null, null);
                if (a.code == 429) continue;
                if (a.code != 200) { rep.error = err(a); return rep; }
                JSONObject at = new JSONObject(a.body).getJSONObject("data").getJSONObject("attributes");
                if ("completed".equals(at.optString("status"))) {
                    fill(rep, at.getJSONObject("stats"), at.optJSONObject("results"));
                    rep.found = true;
                    return rep;
                }
            }
            rep.error = L.T("تحلیل VirusTotal طول کشید. چند دقیقه بعد دکمه VirusTotal رو دوباره بزنید.");
        } catch (OutOfMemoryError e) {
            rep.error = L.T("حافظه برای آپلود کافی نیست.");
        } catch (Throwable t) {
            rep.error = L.T("خطا در آپلود: ") + t.getMessage();
        }
        return rep;
    }
}
