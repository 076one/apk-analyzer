package com.vahid.apkscan;

import android.content.Context;
import android.content.pm.*;
import android.os.Build;

import java.io.*;
import java.nio.charset.Charset;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.text.SimpleDateFormat;
import java.util.*;
import java.util.regex.*;
import java.util.zip.*;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Static analyzer: never installs or runs the sample. */
public class Analyzer {

    public static final int NORMAL = 0, WARN = 1, DANGER = 2, GOOD = 3;

    public static class Line { public String text; public int sev; Line(String t, int s) { text = t; sev = s; } }
    public static class Section { public String title; public List<Line> lines = new ArrayList<Line>(); Section(String t) { title = t; } }
    public static class Result {
        public String fileName = "", sha256 = "", level = "", summary = "", plain = "";
        public int score, sev;
        public List<Section> sections = new ArrayList<Section>();
    }

    public interface Progress { void step(String s); }

    static final Charset UTF8 = Charset.forName("UTF-8");
    final Context ctx;
    Progress progress;
    public Analyzer(Context c, Progress p) { ctx = c; progress = p; }
    void step(String s) { if (progress != null) progress.step(s); }

    // ---------------- IOC store ----------------
    static final String C_TOKEN = "توکن ربات تلگرام", C_BOT = "شناسه عددی ربات تلگرام", C_CHAT = "chat_id (گیرنده در تلگرام)",
            C_TME = L.T("آیدی / لینک تلگرام"), C_URL = L.T("آدرس سرور / وب"), C_IP = L.T("آدرس IP"), C_MAIL = L.T("ایمیل"),
            C_PHONE = L.T("شماره تلفن"), C_FB = L.T("Firebase / کلید گوگل");
    final LinkedHashMap<String, LinkedHashMap<String, String>> iocs = new LinkedHashMap<String, LinkedHashMap<String, String>>();
    final Map<String, Set<String>> nodeIocs = new HashMap<String, Set<String>>();
    {
        for (String c : new String[]{C_TOKEN, C_BOT, C_CHAT, C_TME, C_URL, C_IP, C_MAIL, C_PHONE, C_FB})
            iocs.put(c, new LinkedHashMap<String, String>());
    }

    static final Pattern P_TOKEN = Pattern.compile("(?<![0-9])([0-9]{8,10}):([A-Za-z0-9_-]{35})(?![A-Za-z0-9_-])");
    static final Pattern P_URL = Pattern.compile("(?i)\\b(?:https?|wss?|ftp)://[^\\s\"'<>\\\\{}|^`]{3,}");
    static final Pattern P_TME = Pattern.compile("(?i)(?:t\\.me|telegram\\.me|telegram\\.dog)/(?:joinchat/)?[A-Za-z0-9_+-]{4,40}");
    static final Pattern P_MAIL = Pattern.compile("[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,100}\\.[A-Za-z]{2,10}");
    static final Pattern P_PHONE = Pattern.compile("(?<![0-9])(?:\\+98|0098|0)9[0-9]{9}(?![0-9])");
    static final Pattern P_IP = Pattern.compile("(?<![0-9.])((?:25[0-5]|2[0-4]\\d|1?\\d?\\d)(?:\\.(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)){3})(?::(\\d{2,5}))?(?![0-9.])");
    static final Pattern P_FB = Pattern.compile("(?i)[a-z0-9-]+\\.firebaseio\\.com|[a-z0-9-]+\\.firebasestorage\\.app|AIza[0-9A-Za-z_-]{35}");
    static final Pattern P_HOST = Pattern.compile("(?i)(?<![A-Za-z0-9.@/_-])((?:[a-z0-9-]{1,63}\\.)+(?:ir|com|net|org|xyz|top|info|site|online|tk|ml|ga|cf|gq|ru|cn|io|me|app|club|shop|live|pw|cc|biz|space|website|fun|icu|link|click|store|tech|pro|vip|host|cloud|world|today))(/[^\\s\"'<>]*)?(?![A-Za-z0-9_-])");
    static final Pattern P_CHATID = Pattern.compile("-?100\\d{10}");
    static final Pattern P_NUM = Pattern.compile("-?\\d{6,14}");
    static final Pattern P_CHATKV = Pattern.compile("chat_?id[\"'=:\\s]{1,4}(-?\\d{5,14})", Pattern.CASE_INSENSITIVE);

    static final String[] BENIGN = {"google.com", "googleapis.com", "gstatic.com", "android.com", "w3.org", "apache.org", "xmlpull.org",
            "jetbrains.com", "kotlinlang.org", "microsoft.com", "adobe.com", "purl.org", "xml.org", "openxmlformats.org", "example.com",
            "doubleclick.net", "googlesyndication.com", "googleadservices.com", "app-measurement.com", "crashlytics.com", "firebase.com",
            "googleusercontent.com", "youtube.com", "facebook.com", "fbcdn.net", "unity3d.com", "applovin.com", "ironsrc.com", "ironsrc.mobi",
            "vungle.com", "chartboost.com", "inmobi.com", "mintegral.com", "adcolony.com", "squareup.com", "github.io", "schema.org",
            "ietf.org", "mozilla.org", "oracle.com", "java.com", "sun.com", "xmlsoap.org", "ns.com", "bumptech.com", "jsoup.org"};

    static boolean benign(String u) {
        String h = u.toLowerCase(Locale.US);
        int i = h.indexOf("://"); if (i >= 0) h = h.substring(i + 3);
        int j = 0; while (j < h.length() && "/:?#".indexOf(h.charAt(j)) < 0) j++;
        h = h.substring(0, j);
        if (h.length() < 4 || !h.contains(".")) return true;
        for (String b : BENIGN) if (h.equals(b) || h.endsWith("." + b)) return true;
        return false;
    }

    boolean add(String cat, String val, String src, String node) {
        LinkedHashMap<String, String> m = iocs.get(cat);
        if (val.length() > 300) val = val.substring(0, 300) + "…";
        boolean fresh = false;
        if (!m.containsKey(val)) { if (m.size() < 300) { m.put(val, src); fresh = true; } }
        if (node != null) {
            Set<String> s = nodeIocs.get(node);
            if (s == null) { s = new LinkedHashSet<String>(); nodeIocs.put(node, s); }
            if (s.size() < 20) s.add(val);
        }
        return fresh;
    }

    static String trimUrl(String u) {
        while (u.length() > 0 && ".,;:)]}'\"".indexOf(u.charAt(u.length() - 1)) >= 0) u = u.substring(0, u.length() - 1);
        return u;
    }

    /** returns number of fresh IOCs */
    int extract(String s, String src, boolean high, String node) {
        if (s == null || s.length() < 5) return 0;
        int n = 0;
        Matcher m = P_TOKEN.matcher(s);
        while (m.find()) { if (add(C_TOKEN, m.group(), src, node)) n++; add(C_BOT, m.group(1), src, node); }
        m = P_TME.matcher(s);
        while (m.find()) if (add(C_TME, m.group(), src, node)) n++;
        m = P_CHATKV.matcher(s);
        while (m.find()) if (add(C_CHAT, m.group(1), src, node)) n++;
        m = P_URL.matcher(s);
        while (m.find()) {
            String u = trimUrl(m.group());
            if (high && !u.toLowerCase(Locale.US).contains("telegram")) continue;
            if (!benign(u) || u.contains("api.telegram")) if (add(C_URL, u, src, node)) n++;
        }
        if (high) return n;
        String rest = P_URL.matcher(s).replaceAll(" ");
        m = P_MAIL.matcher(rest);
        while (m.find()) { String e = m.group(); if (!benign(e.substring(e.indexOf('@') + 1))) if (add(C_MAIL, e, src, node)) n++; }
        rest = P_MAIL.matcher(rest).replaceAll(" ");
        m = P_FB.matcher(rest);
        while (m.find()) if (add(C_FB, m.group(), src, node)) n++;
        m = P_HOST.matcher(rest);
        while (m.find()) {
            String h = trimUrl(m.group());
            if (h.length() > 5 && !benign(h) && !looksLikeFile(h)) if (add(C_URL, h, src, node)) n++;
        }
        m = P_IP.matcher(rest);
        while (m.find()) {
            String ip = m.group(1);
            int first = Integer.parseInt(ip.substring(0, ip.indexOf('.')));
            if (first < 2 || ip.startsWith("127.") || ip.startsWith("255.") || ip.endsWith(".0")) continue;
            if (add(C_IP, m.group(), src, node)) n++;
        }
        m = P_PHONE.matcher(rest);
        while (m.find()) if (add(C_PHONE, m.group(), src, node)) n++;
        return n;
    }

    static boolean looksLikeFile(String h) {
        String l = h.toLowerCase(Locale.US);
        // java-ish identifiers like "android.app" never reach here; filter class-file-ish names
        return l.endsWith(".java.com") || l.startsWith("www.w3");
    }

    // ---------------- library filter ----------------
    static final String[] LIB = {"Landroidx/", "Landroid/", "Lcom/google/android/gms/", "Lcom/google/firebase/", "Lcom/google/android/material/",
            "Lcom/google/gson/", "Lcom/google/common/", "Lcom/google/protobuf/", "Lcom/google/android/play/", "Lcom/google/zxing/",
            "Lcom/google/android/datatransport/", "Lcom/google/android/exoplayer2/", "Lcom/google/ads/", "Lcom/google/errorprone/",
            "Lcom/google/thirdparty/", "Lcom/google/android/odml/", "Lcom/google/mlkit/", "Lkotlin/", "Lkotlinx/", "Lokhttp3/", "Lokio/",
            "Lretrofit2/", "Lcom/squareup/", "Ljava/", "Ljavax/", "Lorg/intellij/", "Lorg/jetbrains/", "Lcom/facebook/", "Lcom/unity3d/",
            "Lcom/applovin/", "Lcom/ironsource/", "Lcom/vungle/", "Lcom/chartboost/", "Lcom/inmobi/", "Lcom/mbridge/", "Lcom/bytedance/",
            "Lcom/adcolony/", "Lcom/fyber/", "Lcom/yandex/", "Lcom/startapp/", "Lcom/huawei/", "Lir/tapsell/", "Lcom/adivery/",
            "Lio/reactivex/", "Lcom/bumptech/", "Lorg/apache/", "Lcom/fasterxml/", "Lcom/airbnb/", "Lio/flutter/", "Lorg/json/",
            "Lcom/android/volley/", "Lorg/greenrobot/", "Ldagger/", "Lj$/", "Lorg/slf4j/", "Lcom/microsoft/", "Lio/sentry/",
            "Lcom/onesignal/", "Lanywheresoftware/", "Lcom/loopj/", "Lorg/bouncycastle/", "Lorg/spongycastle/", "Lcom/journeyapps/",
            "Lcom/github/", "Lde/hdodenhof/", "Lme/", "Lcom/caverock/", "Lorg/xmlpull/", "Lsun/", "Ldalvik/"};

    static boolean isLib(String t) {
        for (String p : LIB) if (t.startsWith(p)) return true;
        return false;
    }

    static String node(String t) {
        String n = t;
        if (n.startsWith("L")) n = n.substring(1);
        if (n.endsWith(";")) n = n.substring(0, n.length() - 1);
        int d = n.indexOf('$'); if (d > 0) n = n.substring(0, d);
        return n.replace('/', '.');
    }

    // ---------------- behaviors ----------------
    static final String[][] BEH = {
            {"Landroid/telephony/SmsMessage;->getMessageBody", "خواندن متن پیامک‌های دریافتی (مثل رمز پویا)", "3", "sms"},
            {"Landroid/telephony/SmsMessage;->getDisplayMessageBody", "خواندن متن پیامک‌های دریافتی (مثل رمز پویا)", "3", "sms"},
            {"Landroid/telephony/SmsMessage;->createFromPdu", "خواندن متن پیامک‌های دریافتی (مثل رمز پویا)", "3", "sms"},
            {"Landroid/provider/Telephony$Sms$Intents;->getMessagesFromIntent", "خواندن متن پیامک‌های دریافتی (مثل رمز پویا)", "3", "sms"},
            {"Landroid/telephony/SmsMessage;->getOriginatingAddress", "خواندن فرستنده پیامک (مثلاً بانک)", "1", "sms"},
            {"Lanywheresoftware/b4a/phone/SmsInterceptor", "شنود پیامک‌ها (ساخته‌شده با B4A)", "3", "sms"},
            {"Lanywheresoftware/b4a/phone/SmsMessagesWrapper", "خواندن صندوق پیامک (B4A)", "3", "sms"},
            {"Landroid/telephony/SmsManager;->sendTextMessage", "ارسال پیامک بدون اطلاع شما", "2", "smssend"},
            {"Landroid/telephony/SmsManager;->sendMultipartTextMessage", "ارسال پیامک بدون اطلاع شما", "2", "smssend"},
            {"Lanywheresoftware/b4a/phone/Phone$PhoneSms", "ارسال پیامک (B4A)", "2", "smssend"},
            {"Landroid/content/pm/PackageManager;->setComponentEnabledSetting", "مخفی کردن آیکون برنامه", "2", ""},
            {"Landroid/accessibilityservice/AccessibilityService;->performGlobalAction", "کنترل خودکار گوشی با Accessibility", "2", ""},
            {"Landroid/accessibilityservice/AccessibilityService;->dispatchGesture", "لمس و کلیک خودکار روی صفحه", "2", ""},
            {"Landroid/view/accessibility/AccessibilityNodeInfo;->performAction", "کلیک خودکار روی دکمه‌های برنامه‌های دیگر", "2", ""},
            {"Landroid/view/accessibility/AccessibilityNodeInfo;->getText", "خواندن متن صفحه برنامه‌های دیگر", "2", ""},
            {"Landroid/view/WindowManager;->addView", "نمایش لایه روی برنامه‌های دیگر", "1", ""},
            {"Ldalvik/system/DexClassLoader;", "بارگذاری کد مخفی در زمان اجرا", "2", ""},
            {"Ldalvik/system/InMemoryDexClassLoader;", "بارگذاری کد مخفی از حافظه", "2", ""},
            {"Ljava/lang/Runtime;->exec", "اجرای دستور سیستمی", "1", ""},
            {"Landroid/app/admin/DevicePolicyManager;->lockNow", "قفل کردن گوشی", "2", ""},
            {"Landroid/app/admin/DevicePolicyManager;->wipeData", "پاک کردن کامل گوشی", "3", ""},
            {"Landroid/app/admin/DevicePolicyManager;->resetPassword", "تغییر رمز قفل گوشی", "3", ""},
            {"Landroid/telephony/TelephonyManager;->getDeviceId", "خواندن شناسه گوشی (IMEI)", "1", ""},
            {"Landroid/telephony/TelephonyManager;->getImei", "خواندن شناسه گوشی (IMEI)", "1", ""},
            {"Landroid/telephony/TelephonyManager;->getLine1Number", "خواندن شماره سیم‌کارت", "1", ""},
            {"Landroid/telephony/TelephonyManager;->sendUssdRequest", "اجرای کد دستوری USSD (مثل *780#)", "2", ""},
            {"Landroid/service/notification/NotificationListenerService;->getActiveNotifications", "خواندن اعلان‌ها", "2", ""},
            {"Landroid/media/projection/MediaProjectionManager;->createScreenCaptureIntent", "ضبط تصویر صفحه", "2", ""},
            {"Landroid/media/MediaRecorder;->setAudioSource", "ضبط صدا", "1", ""},
            {"Landroid/hardware/camera2/CameraManager;->openCamera", "استفاده از دوربین", "1", ""},
            {"Landroid/location/LocationManager;->getLastKnownLocation", "خواندن موقعیت مکانی", "1", ""},
            {"Landroid/location/LocationManager;->requestLocationUpdates", "ردیابی موقعیت مکانی", "1", ""},
            {"Landroid/content/ClipboardManager;->getPrimaryClip", "خواندن کلیپ‌بورد", "1", ""},
            {"Landroid/webkit/WebView;->addJavascriptInterface", "صفحه وب متصل به کد برنامه (رایج در درگاه جعلی)", "1", ""},
            {"Landroid/content/pm/PackageInstaller;", "نصب برنامه دیگر", "1", ""},
            {"Landroid/content/pm/PackageManager;->getInstalledPackages", "گرفتن لیست برنامه‌های نصب‌شده", "1", ""},
            {"Landroid/content/pm/PackageManager;->getInstalledApplications", "گرفتن لیست برنامه‌های نصب‌شده", "1", ""},
            {"Ljavax/crypto/Cipher;->doFinal", "رمزنگاری داده‌ها", "0", ""},
            {"Ljava/net/HttpURLConnection;", "ارسال/دریافت از اینترنت", "0", "net"},
            {"Ljavax/net/ssl/HttpsURLConnection;", "ارسال/دریافت از اینترنت", "0", "net"},
            {"Ljava/net/URL;->openConnection", "ارسال/دریافت از اینترنت", "0", "net"},
            {"Ljava/net/URL;->openStream", "ارسال/دریافت از اینترنت", "0", "net"},
            {"Lokhttp3/", "ارسال/دریافت از اینترنت", "0", "net"},
            {"Lretrofit2/", "ارسال/دریافت از اینترنت", "0", "net"},
            {"Ljava/net/Socket;", "اتصال مستقیم سوکت", "0", "net"},
            {"Lcom/android/volley/", "ارسال/دریافت از اینترنت", "0", "net"},
            {"Lorg/apache/http/", "ارسال/دریافت از اینترنت", "0", "net"},
            {"Lcom/loopj/", "ارسال/دریافت از اینترنت", "0", "net"},
            {"Lanywheresoftware/b4a/http", "ارسال/دریافت از اینترنت (B4A)", "0", "net"},
            {"Lanywheresoftware/b4a/okhttp", "ارسال/دریافت از اینترنت (B4A)", "0", "net"},
            {"Lanywheresoftware/b4a/samples/httputils2", "ارسال/دریافت از اینترنت (B4A)", "0", "net"},
    };

    final LinkedHashMap<String, Set<String>> behaviors = new LinkedHashMap<String, Set<String>>();
    final Map<String, Integer> behWeight = new HashMap<String, Integer>();
    final Set<String> smsNodes = new LinkedHashSet<String>(), netNodes = new LinkedHashSet<String>(), smsSendNodes = new LinkedHashSet<String>();
    final Map<String, Set<String>> graph = new HashMap<String, Set<String>>();

    void behave(String desc, int w, String node) {
        Set<String> s = behaviors.get(desc);
        if (s == null) { s = new LinkedHashSet<String>(); behaviors.put(desc, s); behWeight.put(desc, w); }
        if (s.size() < 5) s.add(node);
    }

    void edge(String a, String b) {
        if (a.equals(b)) return;
        Set<String> s = graph.get(a);
        if (s == null) { s = new HashSet<String>(); graph.put(a, s); }
        s.add(b);
    }

    // ---------------- state ----------------
    final Set<String> appStrings = new LinkedHashSet<String>();
    final Map<String, String> stringNode = new HashMap<String, String>();
    final Set<String> allClassNames = new HashSet<String>();
    int appClassCount = 0, libClassCount = 0;
    boolean cardTermsInCode = false;
    final List<String> nested = new ArrayList<String>(), packers = new ArrayList<String>(), entropyFiles = new ArrayList<String>(),
            phishing = new ArrayList<String>(), decrypted = new ArrayList<String>();

    // ---------------- main ----------------
    public Result run(File f, String name) {
        Result r = new Result();
        r.fileName = name == null ? f.getName() : name;
        step(L.T("محاسبه اثر انگشت فایل…"));
        r.sha256 = hash(f, "SHA-256");
        String md5 = hash(f, "MD5");

        ZipFile zf = null;
        try { zf = new ZipFile(f); } catch (Throwable e) { }
        if (zf == null) {
            r.level = L.T("نامعتبر"); r.sev = WARN;
            r.summary = L.T("این فایل یک APK معتبر نیست یا آسیب دیده.");
            Section s = new Section(L.T("مشخصات فایل"));
            s.lines.add(new Line(L.T("نام: ") + r.fileName, NORMAL));
            s.lines.add(new Line("SHA-256: " + r.sha256, NORMAL));
            r.sections.add(s);
            r.plain = plain(r);
            return r;
        }

        // ---- package info
        step(L.T("خواندن مشخصات برنامه…"));
        PackageInfo pi = null;
        PackageManager pm = ctx.getPackageManager();
        int flags = PackageManager.GET_PERMISSIONS | PackageManager.GET_ACTIVITIES | PackageManager.GET_SERVICES
                | PackageManager.GET_RECEIVERS | PackageManager.GET_PROVIDERS;
        try { pi = pm.getPackageArchiveInfo(f.getAbsolutePath(), flags); } catch (Throwable e) { }
        if (pi == null) try { pi = pm.getPackageArchiveInfo(f.getAbsolutePath(), PackageManager.GET_PERMISSIONS); } catch (Throwable e) { }
        String label = "";
        if (pi != null && pi.applicationInfo != null) {
            try {
                pi.applicationInfo.sourceDir = f.getAbsolutePath();
                pi.applicationInfo.publicSourceDir = f.getAbsolutePath();
                label = String.valueOf(pi.applicationInfo.loadLabel(pm));
            } catch (Throwable e) { }
        }

        // ---- read entries
        byte[] manifest = null;
        List<byte[]> dexes = new ArrayList<byte[]>();
        List<String> dexNames = new ArrayList<String>();
        List<String> certNames = new ArrayList<String>();
        List<ZipEntry> others = new ArrayList<ZipEntry>();
        long total = 0; int count = 0;
        Enumeration<? extends ZipEntry> en = zf.entries();
        while (en.hasMoreElements()) {
            ZipEntry e = en.nextElement();
            if (e.isDirectory()) continue;
            count++; total += Math.max(0, e.getSize());
            String n = e.getName();
            try {
                if (n.equals("AndroidManifest.xml")) manifest = read(zf, e, 8 << 20);
                else if (n.matches("classes\\d*\\.dex")) { dexes.add(read(zf, e, 96 << 20)); dexNames.add(n); }
                else if (n.startsWith("META-INF/") && (n.endsWith(".RSA") || n.endsWith(".DSA") || n.endsWith(".EC"))) certNames.add(n);
                else others.add(e);
            } catch (Throwable t) { }
        }

        // ---- manifest strings
        List<String> mStrings = manifest != null ? Axml.strings(manifest) : new ArrayList<String>();
        Set<String> mset = new HashSet<String>(mStrings);

        int score = 0;
        List<String> summaryParts = new ArrayList<String>();

        // ---- permissions
        Section perm = new Section(L.T("دسترسی‌هایی که می‌خواد"));
        Set<String> perms = new LinkedHashSet<String>();
        if (pi != null && pi.requestedPermissions != null) Collections.addAll(perms, pi.requestedPermissions);
        for (String s : mStrings) if (s.startsWith("android.permission.") || s.startsWith("com.android.")) if (s.contains("permission")) perms.add(s);
        int permScore = 0; List<String> normalPerms = new ArrayList<String>();
        for (String p : perms) {
            String[] d = permDesc(p);
            if (d != null) {
                int w = Integer.parseInt(d[1]);
                permScore += w;
                perm.lines.add(new Line("• " + d[0] + "\n   " + shortPerm(p), w >= 2 ? DANGER : w == 1 ? WARN : NORMAL));
            } else normalPerms.add(shortPerm(p));
        }
        if (!normalPerms.isEmpty()) perm.lines.add(new Line(L.T("بقیه: ") + join(normalPerms, L.T("، ")), NORMAL));
        if (perms.isEmpty()) perm.lines.add(new Line(L.T("هیچ دسترسی‌ای درخواست نشده."), GOOD));
        score += Math.min(permScore, 10);

        boolean smsPerm = perms.contains("android.permission.RECEIVE_SMS") || perms.contains("android.permission.READ_SMS");

        // ---- components
        Section comp = new Section(L.T("اجزای خودکار و پنهان"));
        boolean accessibility = false, notif = false, admin = false;
        if (pi != null && pi.services != null) for (ServiceInfo si : pi.services) {
            if ("android.permission.BIND_ACCESSIBILITY_SERVICE".equals(si.permission)) {
                accessibility = true;
                comp.lines.add(new Line(L.T("• سرویس دسترس‌پذیری (Accessibility): می‌تونه صفحه رو بخونه و به‌جای شما کلیک کنه\n   ") + si.name, DANGER));
            } else if ("android.permission.BIND_NOTIFICATION_LISTENER_SERVICE".equals(si.permission)) {
                notif = true;
                comp.lines.add(new Line(L.T("• شنود اعلان‌ها (پیامک و کدهای بانکی در اعلان)\n   ") + si.name, DANGER));
            }
        }
        if (pi != null && pi.receivers != null) for (ActivityInfo ai : pi.receivers) {
            if ("android.permission.BIND_DEVICE_ADMIN".equals(ai.permission)) {
                admin = true;
                comp.lines.add(new Line(L.T("• مدیر دستگاه (Device Admin): حذفش سخت می‌شه\n   ") + ai.name, DANGER));
            }
        }
        if (!accessibility && mset.contains("android.accessibilityservice.AccessibilityService")) { accessibility = true; comp.lines.add(new Line(L.T("• سرویس دسترس‌پذیری (Accessibility) تعریف شده"), DANGER)); }
        if (!notif && mset.contains("android.service.notification.NotificationListenerService")) { notif = true; comp.lines.add(new Line(L.T("• شنود اعلان‌ها تعریف شده"), DANGER)); }
        if (!admin && mset.contains("android.app.action.DEVICE_ADMIN_ENABLED")) { admin = true; comp.lines.add(new Line(L.T("• مدیر دستگاه (Device Admin) تعریف شده"), DANGER)); }
        if (accessibility) score += 3;
        if (notif) score += 2;
        if (admin) score += 2;
        boolean smsAction = mset.contains("android.provider.Telephony.SMS_RECEIVED") || mset.contains("android.provider.Telephony.SMS_DELIVER");
        if (smsAction) { score += 2; comp.lines.add(new Line(L.T("• با رسیدن هر پیامک خودکار اجرا می‌شه"), DANGER)); }
        if (mset.contains("android.intent.action.BOOT_COMPLETED")) comp.lines.add(new Line(L.T("• با روشن شدن گوشی خودکار اجرا می‌شه"), WARN));
        if (mset.contains("android.intent.action.NEW_OUTGOING_CALL") || mset.contains("android.intent.action.PHONE_STATE")) comp.lines.add(new Line(L.T("• تماس‌ها رو زیر نظر می‌گیره"), WARN));
        boolean noLauncher = manifest != null && !mset.contains("android.intent.category.LAUNCHER");
        if (noLauncher) { score += 2; comp.lines.add(new Line(L.T("• آیکونی در لیست برنامه‌ها نداره (پنهان)"), DANGER)); }
        if (pi != null) {
            if (pi.receivers != null && pi.receivers.length > 0) comp.lines.add(new Line(L.T("گیرنده‌ها (Receiver): ") + names(pi.receivers), NORMAL));
            if (pi.services != null && pi.services.length > 0) comp.lines.add(new Line(L.T("سرویس‌ها: ") + names(pi.services), NORMAL));
            if (pi.activities != null && pi.activities.length > 0) comp.lines.add(new Line(L.T("صفحه‌ها (Activity): ") + names(pi.activities), NORMAL));
        }

        // ---- dex analysis
        for (int i = 0; i < dexes.size(); i++) {
            step(L.T("تحلیل کد ") + dexNames.get(i) + "…");
            analyzeDex(dexes.get(i), dexNames.get(i));
            dexes.set(i, null);
        }

        // ---- other entries
        step(L.T("بررسی فایل‌های داخلی…"));
        Set<String> scannedLibs = new HashSet<String>();
        for (ZipEntry e : others) {
            String n = e.getName();
            String ln = n.toLowerCase(Locale.US);
            checkPacker(n);
            if (isMedia(ln)) continue;
            boolean scanRaw = ln.equals("resources.arsc") || ln.startsWith("assets/") || ln.startsWith("res/raw/") || ln.endsWith(".so")
                    || !ln.contains("/") || ln.endsWith(".js") || ln.endsWith(".json") || ln.endsWith(".html") || ln.endsWith(".dex") || ln.endsWith(".jar") || ln.endsWith(".apk");
            if (!scanRaw) continue;
            if (ln.endsWith(".so")) {
                String base = ln.substring(ln.lastIndexOf('/') + 1);
                if (!scannedLibs.add(base)) continue;
            }
            byte[] d;
            try { d = read(zf, e, 24 << 20); } catch (Throwable t) { continue; }
            if (d == null || d.length == 0) continue;
            inspectBlob(n, d, 0);
        }
        try { zf.close(); } catch (Throwable t) { }

        // also scan manifest strings
        for (String s : mStrings) extract(s, "AndroidManifest.xml", false, null);

        // ---- decryption
        step(L.T("تلاش برای رمزگشایی متن‌های مخفی…"));
        decrypt();

        // ---- paths
        step(L.T("ردیابی مسیر داده…"));
        for (String n : nodeIocs.keySet()) for (String v : nodeIocs.get(n)) if (v.contains("://") || P_TOKEN.matcher(v).find() || v.contains("telegram")) { netNodes.add(n); break; }
        Section path = new Section(L.T("مسیر داده (از کجا به کجا)"));
        int paths = 0;
        Set<String> starts = new LinkedHashSet<String>(smsNodes);
        for (String s : starts) {
            if (paths >= 6) break;
            List<String> p = bfs(s);
            if (p != null) {
                paths++;
                StringBuilder sb = new StringBuilder(L.T("📩 پیامک ← "));
                for (int i = 0; i < p.size(); i++) { if (i > 0) sb.append(" ← "); sb.append(shortCls(p.get(i))); }
                Set<String> dst = nodeIocs.get(p.get(p.size() - 1));
                sb.append(" ← 🌐 ");
                sb.append(dst != null && !dst.isEmpty() ? join(new ArrayList<String>(dst).subList(0, Math.min(3, dst.size())), " | ") : L.T("اینترنت"));
                path.lines.add(new Line(sb.toString(), DANGER));
            }
        }
        boolean smsFound = !smsNodes.isEmpty() || smsAction;
        boolean netFound = !netNodes.isEmpty();
        if (paths > 0) score += 4;
        else if (smsFound && netFound) { score += 2; path.lines.add(new Line(L.T("هم خواندن پیامک و هم ارسال به اینترنت در کد هست، ولی ارتباط مستقیمشون پیدا نشد (ممکنه از طریق حافظه یا سرویس جدا باشه)."), WARN)); }
        else path.lines.add(new Line(L.T("مسیری از پیامک به اینترنت پیدا نشد."), GOOD));
        if (!smsSendNodes.isEmpty()) path.lines.add(new Line(L.T("📤 ارسال پیامک از: ") + shortList(smsSendNodes), WARN));

        // ---- certificate
        step(L.T("بررسی امضا…"));
        Section file = new Section(L.T("مشخصات فایل"));
        file.lines.add(new Line(L.T("نام فایل: ") + r.fileName, NORMAL));
        if (label.length() > 0) file.lines.add(new Line(L.T("نام برنامه: ") + label, NORMAL));
        if (pi != null) {
            file.lines.add(new Line(L.T("پکیج: ") + pi.packageName, NORMAL));
            file.lines.add(new Line(L.T("نسخه: ") + pi.versionName + " (" + pi.versionCode + ")", NORMAL));
            if (pi.applicationInfo != null) file.lines.add(new Line(L.T("حداقل/هدف اندروید: API ") + (Build.VERSION.SDK_INT >= 24 ? pi.applicationInfo.minSdkVersion + " / " : "") + pi.applicationInfo.targetSdkVersion, NORMAL));
        } else file.lines.add(new Line(L.T("اندروید نتونست مشخصاتش رو بخونه (ممکنه عمداً خراب شده باشه)"), WARN));
        file.lines.add(new Line(L.T("حجم: ") + (f.length() / 1024) + L.T(" KB، ") + count + L.T(" فایل داخلی، ") + dexNames.size() + L.T(" فایل کد"), NORMAL));
        file.lines.add(new Line("SHA-256: " + r.sha256, NORMAL));
        file.lines.add(new Line("MD5: " + md5, NORMAL));
        file.lines.add(new Line(L.T("کلاس‌های برنامه: ") + appClassCount + L.T(" | کتابخانه‌ها: ") + libClassCount, NORMAL));
        if (certInfo(f, certNames, pm, file)) score += 1;

        // drop URL fragments that are part of a longer URL already found
        {
            LinkedHashMap<String, String> urls = iocs.get(C_URL);
            List<String> keys = new ArrayList<String>(urls.keySet());
            for (String a : keys) for (String b2 : keys) if (!a.equals(b2) && b2.contains(a) && b2.length() > a.length()) { urls.remove(a); break; }
        }
        // ---- IOC section
        Section dest = new Section(L.T("🎯 مقصد اطلاعات (گیرنده)"));
        int iocCount = 0;
        for (Map.Entry<String, LinkedHashMap<String, String>> c : iocs.entrySet()) {
            if (c.getValue().isEmpty()) continue;
            boolean hot = c.getKey().equals(C_TOKEN) || c.getKey().equals(C_BOT) || c.getKey().equals(C_CHAT) || c.getKey().equals(C_TME);
            StringBuilder sb = new StringBuilder("▸ " + L.T(c.getKey()) + " (" + c.getValue().size() + ")");
            int k = 0;
            for (Map.Entry<String, String> v : c.getValue().entrySet()) {
                if (k++ >= 40) { sb.append(L.T("\n   …و ")).append(c.getValue().size() - 40).append(L.T(" مورد دیگر")); break; }
                sb.append("\n• ").append(v.getKey()).append("\n   ↳ ").append(v.getValue());
            }
            dest.lines.add(new Line(sb.toString(), hot ? DANGER : WARN));
            iocCount += c.getValue().size();
        }
        if (iocCount == 0) dest.lines.add(new Line(L.T("مقصد آشکاری پیدا نشد. اگه کد پک یا رمز شده باشه، باید روی امولاتور یا tria.ge اجرا بشه."), NORMAL));
        boolean token = !iocs.get(C_TOKEN).isEmpty();
        boolean tgUrl = false;
        for (String u : iocs.get(C_URL).keySet()) if (u.contains("api.telegram.org")) tgUrl = true;
        if (token) score += 4; else if (tgUrl) score += 3;
        if (!iocs.get(C_CHAT).isEmpty()) score += 1;

        // ---- behaviors section
        Section beh = new Section(L.T("رفتارهای مشکوک در کد"));
        int behScore = 0;
        for (Map.Entry<String, Set<String>> b : behaviors.entrySet()) {
            int w = behWeight.get(b.getKey());
            if (b.getKey().startsWith("ارسال/دریافت") || b.getKey().startsWith("اتصال مستقیم")) w = 0;
            behScore += w;
            beh.lines.add(new Line("• " + L.T(b.getKey()) + L.T("\n   در: ") + shortList(b.getValue()), w >= 2 ? DANGER : w == 1 ? WARN : NORMAL));
        }
        if (cardTermsInCode) { behScore += 2; beh.lines.add(new Line(L.T("• متن‌های مربوط به اطلاعات کارت بانکی (رمز دوم، CVV2…) در کد هست"), DANGER)); }
        if (beh.lines.isEmpty()) beh.lines.add(new Line(L.T("رفتار مشکوکی در کد برنامه پیدا نشد."), GOOD));
        score += Math.min(behScore, 10);

        // ---- decrypted
        Section dec = new Section(L.T("🔓 رمزگشایی متن‌های مخفی"));
        for (String d : decrypted) dec.lines.add(new Line(d, DANGER));
        if (decrypted.isEmpty()) dec.lines.add(new Line(L.T("متن رمزشده‌ای با مقصد قابل‌شناسایی پیدا نشد (Base64، Hex، XOR، AES با کلیدهای داخل کد امتحان شد)."), NORMAL));
        else score += 2;

        // ---- hidden code
        Section hid = new Section(L.T("کد پنهان و محافظت"));
        for (String s : nested) hid.lines.add(new Line("• " + s, DANGER));
        for (String s : packers) hid.lines.add(new Line("• " + s, DANGER));
        for (String s : entropyFiles) hid.lines.add(new Line("• " + s, WARN));
        if (!nested.isEmpty()) score += 2;
        if (!packers.isEmpty()) score += 2;
        if (!entropyFiles.isEmpty()) score += 1;
        if (hid.lines.isEmpty()) hid.lines.add(new Line(L.T("کد پنهان یا قفل‌شده‌ای پیدا نشد."), GOOD));

        Section ph = new Section(L.T("🎣 صفحات فیشینگ (درگاه جعلی)"));
        for (String s : phishing) ph.lines.add(new Line("• " + s, DANGER));
        if (!phishing.isEmpty()) score += 3;

        // ---- verdict
        boolean smsSteal = (smsFound || smsPerm) && (netFound || token || tgUrl || paths > 0);
        if (smsSteal) summaryParts.add(L.T("پیامک‌های دریافتی (مثل رمز پویا) رو می‌خونه و به بیرون می‌فرسته."));
        else if (smsFound || smsPerm) summaryParts.add(L.T("به پیامک‌ها دسترسی داره."));
        if (token) summaryParts.add(L.T("مقصد: ربات تلگرام با شناسه ") + iocs.get(C_BOT).keySet().iterator().next() + ".");
        else if (tgUrl) summaryParts.add(L.T("اطلاعات رو به تلگرام می‌فرسته."));
        else if (iocCount > 0 && smsSteal) summaryParts.add(L.T("مقصد احتمالی در بخش «مقصد اطلاعات» اومده."));
        if (accessibility) summaryParts.add(L.T("می‌تونه صفحه رو بخونه و به‌جای شما کار کنه."));
        if (!phishing.isEmpty() || cardTermsInCode) summaryParts.add(L.T("صفحه یا متن جعلی برای گرفتن اطلاعات کارت داره."));
        if (noLauncher || behaviors.containsKey("مخفی کردن آیکون برنامه")) summaryParts.add("خودش رو مخفی می‌کنه.");
        if (!nested.isEmpty() || behaviors.containsKey("بارگذاری کد مخفی در زمان اجرا")) summaryParts.add("بخشی از کدش رو بعداً بارگذاری می‌کنه.");
        if (!packers.isEmpty()) summaryParts.add(L.T("کدش قفل شده و تحلیل کامل نیاز به اجرا روی امولاتور داره."));
        if (!decrypted.isEmpty()) summaryParts.add(L.T("مقصدش رو رمزگذاری کرده بود و رمزگشایی شد."));

        r.score = score;
        if (score >= 10) { r.level = L.T("خطرناک"); r.sev = DANGER; }
        else if (score >= 5) { r.level = L.T("مشکوک"); r.sev = WARN; }
        else { r.level = L.T("کم‌خطر"); r.sev = GOOD; }
        if (summaryParts.isEmpty()) summaryParts.add(r.sev == GOOD ? L.T("نشانه آشکاری از بدافزار بانکی پیدا نشد (این تضمین سلامت نیست).") : L.T("چند نشانه مشکوک داره؛ جزئیات پایین اومده."));
        r.summary = join(summaryParts, " ");

        Section next = new Section(L.T("گام بعد"));
        next.lines.add(new Line(L.T("• این فایل رو نصب نکنید."), NORMAL));
        next.lines.add(new Line(L.T("• گزارش رو با دکمه «اشتراک» برای پلیس فتا (cyberpolice.ir) و بانک بفرستید."), NORMAL));
        next.lines.add(new Line(L.T("• اثر انگشت رو در VirusTotal ببینید."), NORMAL));
        next.lines.add(new Line(L.T("• اگه قبلاً نصبش کردید: اینترنت رو قطع کنید، دسترسی Accessibility و مدیر دستگاه رو بردارید، حذفش کنید و رمز کارت‌ها رو عوض کنید."), NORMAL));

        r.sections.add(dest);
        r.sections.add(path);
        r.sections.add(dec);
        r.sections.add(beh);
        if (!ph.lines.isEmpty()) r.sections.add(ph);
        r.sections.add(perm);
        if (!comp.lines.isEmpty()) r.sections.add(comp);
        r.sections.add(hid);
        r.sections.add(file);
        r.sections.add(next);
        r.plain = plain(r);
        return r;
    }

    // ---------------- dex ----------------
    void analyzeDex(byte[] data, String label) {
        if (data == null || data.length < 0x70) return;
        Dex dx = new Dex(data);
        for (Dex.ClassInfo ci : dx.classes) {
            if (ci.name == null) continue;
            allClassNames.add(ci.name);
            boolean lib = isLib(ci.name);
            String nd = node(ci.name);
            if (lib) { libClassCount++; continue; }
            appClassCount++;
            String src = L.T("کد: ") + shortCls(nd);
            // behaviors from invokes
            for (int idx : ci.invoked) {
                String ref = dx.methodRef(idx);
                for (String[] b : BEH) if (ref.startsWith(b[0])) {
                    behave(b[1], Integer.parseInt(b[2]), nd);
                    if (b[3].equals("sms")) smsNodes.add(nd);
                    else if (b[3].equals("net")) netNodes.add(nd);
                    else if (b[3].equals("smssend")) smsSendNodes.add(nd);
                }
                String tc = dx.methodClass(idx);
                if (!isLib(tc) && tc.startsWith("L")) edge(nd, node(tc));
            }
            for (int t : ci.typeRefs) {
                String tc = dx.type(t);
                if (tc.startsWith("L") && !isLib(tc)) edge(nd, node(tc));
                for (String[] b : BEH) if (b[0].endsWith(";") && tc.equals(b[0])) {
                    behave(b[1], Integer.parseInt(b[2]), nd);
                    if (b[3].equals("net")) netNodes.add(nd);
                }
            }
            // strings
            for (List<String> ms : ci.methodStrings) {
                boolean tg = false;
                for (String s : ms) if (s.contains("chat_id") || s.contains("api.telegram") || s.contains("sendMessage") || s.contains("sendDocument")) tg = true;
                for (int i = 0; i < ms.size(); i++) {
                    String s = ms.get(i);
                    if (appStrings.size() < 30000 && appStrings.add(s)) stringNode.put(s, nd);
                    extract(s, src, false, nd);
                    if (P_CHATID.matcher(s).matches() || (tg && P_NUM.matcher(s).matches())) add(C_CHAT, s, src, nd);
                    if (s.equals("content://sms") || s.startsWith("content://sms/") || s.equals("android.provider.Telephony.SMS_RECEIVED") || s.equals("pdus")) {
                        smsNodes.add(nd); behave("خواندن پیامک‌ها", 3, nd);
                    }
                    String low = s.toLowerCase(Locale.US);
                    if (s.contains("رمز دوم") || low.contains("cvv2") || s.contains("رمز اینترنتی") || s.contains("شماره کارت")) cardTermsInCode = true;
                    // joined fragments (string built from pieces)
                    if (i + 1 < ms.size() && isFragment(s)) {
                        String j2 = s + ms.get(i + 1);
                        String j3 = i + 2 < ms.size() ? j2 + ms.get(i + 2) : j2;
                        extractJoined(j3, src + L.T(" (از چند تکه)"), nd);
                    }
                }
            }
        }
        // high-value scan of every string in the file (catches strings outside code)
        for (String s : dx.strings) if (s != null && s.length() >= 10) {
            if (s.indexOf(':') > 0 || s.contains("t.me") || s.contains("telegram")) extract(s, label, true, null);
        }
    }

    static boolean isFragment(String s) {
        if (s.length() < 2 || s.length() > 200 || s.contains(" ")) return false;
        return s.contains("://") || s.contains("telegram") || s.endsWith("/") || s.endsWith(".") || s.matches("\\d{8,10}:?") || s.startsWith("api.") || s.equals("bot") || s.endsWith("/bot");
    }

    void extractJoined(String s, String src, String nd) {
        Matcher m = P_TOKEN.matcher(s);
        while (m.find()) { add(C_TOKEN, m.group(), src, nd); add(C_BOT, m.group(1), src, nd); }
        m = P_URL.matcher(s);
        while (m.find()) {
            String u = trimUrl(m.group());
            if (benign(u) && !u.contains("telegram")) continue;
            boolean known = false;
            for (String k : iocs.get(C_URL).keySet()) if (u.startsWith(k) || k.startsWith(u)) { known = true; break; }
            if (!known) add(C_URL, u, src, nd);
        }
    }

    // ---------------- blobs (assets, nested) ----------------
    void inspectBlob(String n, byte[] d, int depth) {
        String ln = n.toLowerCase(Locale.US);
        if (d.length >= 4 && d[0] == 'd' && d[1] == 'e' && d[2] == 'x' && d[3] == '\n') {
            nested.add(L.T("فایل کد اضافه مخفی: ") + n + L.T(" (تحلیل شد)"));
            analyzeDex(d, L.T("کد مخفی: ") + n);
            return;
        }
        if (d.length >= 4 && d[0] == 'P' && d[1] == 'K' && d[2] == 3 && d[3] == 4 && depth < 2) {
            boolean hasDex = false;
            try {
                ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(d));
                ZipEntry e;
                while ((e = zis.getNextEntry()) != null) {
                    String in = e.getName();
                    if (e.isDirectory()) continue;
                    byte[] sub = readStream(zis, 48 << 20);
                    if (in.endsWith(".dex")) { hasDex = true; analyzeDex(sub, L.T("کد مخفی: ") + n + "/" + in); }
                    else if (!isMedia(in.toLowerCase(Locale.US)) && sub.length > 0 && (in.equals("resources.arsc") || in.startsWith("assets/") || in.endsWith(".apk") || in.endsWith(".jar")))
                        inspectBlob(n + "/" + in, sub, depth + 1);
                }
                zis.close();
            } catch (Throwable t) { }
            if (hasDex) nested.add(L.T("برنامه یا کد دوم داخل فایل: ") + n + L.T(" (تحلیل شد)"));
            else rawScan(n, d);
            return;
        }
        // phishing pages
        if (ln.endsWith(".html") || ln.endsWith(".htm") || (ln.endsWith(".js") && ln.startsWith("assets/"))) {
            String txt = new String(d, UTF8);
            List<String> hits = new ArrayList<String>();
            for (String k : new String[]{"شماره کارت", "رمز دوم", "رمز اینترنتی", "cvv2", "CVV2", "تاریخ انقضا", "درگاه", "پرداخت", "shaparak", "شاپرک", "موجودی"})
                if (txt.contains(k) && !hits.contains(k.toLowerCase(Locale.US))) hits.add(k.toLowerCase(Locale.US));
            if (hits.size() >= 2) phishing.add(n + L.T("\n   کلمات: ") + join(hits, L.T("، ")));
            extract(txt, n, false, null);
            return;
        }
        // entropy of unknown assets
        if (ln.startsWith("assets/") && d.length > 20000 && !ln.endsWith(".so")) {
            double h = entropy(d);
            if (h > 7.6) entropyFiles.add(L.T("فایل رمزشده یا فشرده مشکوک: ") + n + " (" + (d.length / 1024) + L.T(" KB، آنتروپی ") + String.format(Locale.US, "%.2f", h) + ")");
        }
        rawScan(n, d);
    }

    void rawScan(String n, byte[] d) {
        int runs = 0;
        // ASCII runs
        int start = -1;
        for (int i = 0; i <= d.length && runs < 60000; i++) {
            boolean pr = i < d.length && d[i] >= 0x20 && d[i] < 0x7f;
            if (pr) { if (start < 0) start = i; }
            else if (start >= 0) {
                if (i - start >= 6) { runs++; String s = new String(d, start, Math.min(i - start, 2000), UTF8); extract(s, n, false, null); }
                start = -1;
            }
        }
        // UTF-16LE runs (resources.arsc etc.)
        start = -1;
        for (int i = 0; i + 1 <= d.length && runs < 90000; i += 2) {
            boolean pr = i + 1 < d.length && d[i + 1] == 0 && d[i] >= 0x20 && d[i] < 0x7f;
            if (pr) { if (start < 0) start = i; }
            else if (start >= 0) {
                int len = (i - start) / 2;
                if (len >= 6) {
                    runs++;
                    char[] c = new char[Math.min(len, 2000)];
                    for (int k = 0; k < c.length; k++) c[k] = (char) d[start + k * 2];
                    extract(new String(c), n, false, null);
                }
                start = -1;
            }
        }
    }

    void checkPacker(String n) {
        String l = n.toLowerCase(Locale.US);
        String[][] P = {{"libjiagu", "Jiagu (360)"}, {"libsecexe", "Bangcle"}, {"libsecmain", "Bangcle"}, {"libdexhelper", "SecNeo"},
                {"libshell", "Tencent Legu"}, {"libexecmain", "ijiami"}, {"libprotectclass", "ijiami"}, {"ijiami", "ijiami"},
                {"libapkprotect", "APKProtect"}, {"libnqshield", "NQShield"}, {"libmobisec", "Alibaba"}, {"libbaiduprotect", "Baidu"},
                {"libappguard", "AppGuard"}, {"libtup.so", "Tup"}, {"secdata0.jar", "Bangcle"}, {"libsgmain", "Alibaba SG"}, {"libpairipcore", "Google Pairip"}};
        for (String[] p : P) if (l.contains(p[0])) {
            String s = L.T("محافظ/پکر ") + p[1] + " (" + n + L.T("): کد اصلی رمزشده‌ست و فقط با اجرا باز می‌شه");
            if (!packers.contains(s) && packers.size() < 6) packers.add(s);
        }
    }

    static boolean isMedia(String l) {
        String[] ext = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".mp3", ".ogg", ".wav", ".mp4", ".m4a", ".ttf", ".otf", ".woff", ".woff2", ".9.png", ".kotlin_builtins", ".kotlin_module", ".version", ".properties", ".pro", ".tflite", ".bin"};
        if (l.startsWith("res/") && !l.startsWith("res/raw/")) return true;
        for (String e : ext) if (l.endsWith(e)) return true;
        return false;
    }

    // ---------------- decryption ----------------
    boolean interesting(String t) {
        if (t == null || t.length() < 6) return false;
        int pr = 0;
        for (int i = 0; i < t.length(); i++) { char c = t.charAt(i); if ((c >= 0x20 && c < 0x7f) || c > 0x5ff) pr++; }
        if (pr < t.length() * 0.9) return false;
        return P_TOKEN.matcher(t).find() || P_URL.matcher(t).find() || P_TME.matcher(t).find() || P_MAIL.matcher(t).find()
                || P_PHONE.matcher(t).find() || t.contains("telegram") || t.contains("chat_id") || t.contains(".php") || P_HOST.matcher(t).find() || P_IP.matcher(t).find();
    }

    static boolean printableBytes(byte[] b) {
        if (b.length < 6) return false;
        int pr = 0;
        for (byte x : b) { int c = x & 0xff; if ((c >= 0x20 && c < 0x7f) || c == 10 || c == 13 || c >= 0xc0) pr++; }
        return pr >= b.length * 0.9;
    }

    String srcOf(String s) {
        String nd = stringNode.get(s);
        String cut = s.length() > 40 ? s.substring(0, 40) + "…" : s;
        return (nd != null ? shortCls(nd) + " | " : "") + cut;
    }

    void found(String method, String orig, String text) {
        String t = text.length() > 300 ? text.substring(0, 300) + "…" : text;
        String nd = stringNode.get(orig);
        int fresh = extract(text, L.T("رمزگشایی‌شده (") + method + ")", false, nd);
        Matcher m = P_CHATID.matcher(text);
        while (m.find()) add(C_CHAT, m.group(), L.T("رمزگشایی‌شده"), nd);
        if (fresh > 0 || decrypted.size() < 5) {
            String line = L.T("روش: ") + method + L.T("\n   منبع: ") + srcOf(orig) + "\n   ➜ " + t;
            if (!decrypted.contains(line) && decrypted.size() < 40) decrypted.add(line);
        }
    }

    static final Pattern P_B64 = Pattern.compile("[A-Za-z0-9+/_-]{12,}={0,2}");
    static final Pattern P_HEX = Pattern.compile("(?:[0-9a-fA-F]{2}){8,}");

    void decrypt() {
        long deadline = System.currentTimeMillis() + 15000;
        List<String> strs = new ArrayList<String>(appStrings);
        List<Object[]> blobs = new ArrayList<Object[]>(); // {orig, bytes, method}
        // reversed strings
        for (String s : strs) {
            if (s.length() < 8 || s.length() > 2000) continue;
            String rev = new StringBuilder(s).reverse().toString();
            if (!interesting(s) && interesting(rev)) found(L.T("متن برعکس"), s, rev);
        }
        for (String s : strs) {
            if (blobs.size() >= 1500) break;
            if (s.length() < 12 || s.length() > 8192) continue;
            if (P_HEX.matcher(s).matches()) {
                byte[] b = unhex(s);
                tryBytes(s, b, "Hex", blobs);
                continue;
            }
            if (P_B64.matcher(s).matches() && (s.length() % 4 == 0 || s.endsWith("=") || s.contains("+") || s.contains("/"))) {
                byte[] cur = b64(s);
                String m = "Base64";
                for (int layer = 0; layer < 3 && cur != null && cur.length >= 6; layer++) {
                    if (tryBytes(s, cur, m, blobs)) break;
                    String asStr = new String(cur, UTF8).trim();
                    if (asStr.length() >= 12 && P_B64.matcher(asStr).matches()) { cur = b64(asStr); m = m + " ×" + (layer + 2); }
                    else break;
                }
                continue;
            }
            // strings with many non-printable chars (XOR'ed raw)
            int odd = 0;
            for (int i = 0; i < s.length(); i++) { char c = s.charAt(i); if (c < 0x20 || (c >= 0x7f && c < 0xa0)) odd++; }
            if (odd > s.length() / 4) {
                byte[] b = new byte[s.length()];
                for (int i = 0; i < b.length; i++) b[i] = (byte) s.charAt(i);
                blobs.add(new Object[]{s, b, L.T("متن خام")});
            }
        }
        // keys
        List<String> xorKeys = new ArrayList<String>(), aesKeys = new ArrayList<String>(), ivs = new ArrayList<String>(), pwds = new ArrayList<String>();
        for (String s : strs) {
            if (s.contains(" ") || s.length() < 2) continue;
            int bl = s.getBytes(UTF8).length;
            if (bl <= 32 && xorKeys.size() < 80 && s.length() >= 2 && !s.startsWith("android.") && !s.contains("/")) xorKeys.add(s);
            if ((bl == 16 || bl == 24 || bl == 32) && aesKeys.size() < 60) aesKeys.add(s);
            if (bl == 16 && ivs.size() < 8) ivs.add(s);
            if (bl >= 4 && bl <= 40 && pwds.size() < 40 && !s.contains(".")) pwds.add(s);
        }
        // XOR single-byte & repeating keys
        for (Object[] o : blobs) {
            if (System.currentTimeMillis() > deadline) break;
            String orig = (String) o[0]; byte[] b = (byte[]) o[1]; String m = (String) o[2];
            if (b.length > 4096) continue;
            byte[] out = new byte[b.length];
            for (int k = 1; k < 256; k++) {
                for (int i = 0; i < b.length; i++) out[i] = (byte) (b[i] ^ k);
                if (printableBytes(out)) { String t = new String(out, UTF8); if (interesting(t)) { found(m + " ← XOR(0x" + Integer.toHexString(k) + ")", orig, t); break; } }
            }
            for (String key : xorKeys) {
                byte[] kb = key.getBytes(UTF8);
                for (int i = 0; i < b.length; i++) out[i] = (byte) (b[i] ^ kb[i % kb.length]);
                if (printableBytes(out)) { String t = new String(out, UTF8); if (interesting(t)) { found(m + L.T(" ← XOR با کلید «") + key + "»", orig, t); break; } }
            }
        }
        // AES
        List<Object[]> keys = new ArrayList<Object[]>();
        for (String k : aesKeys) keys.add(new Object[]{k.getBytes(UTF8), L.T("کلید «") + k + "»", Boolean.TRUE});
        for (String p : pwds) {
            try { keys.add(new Object[]{MessageDigest.getInstance("SHA-256").digest(p.getBytes(UTF8)), "SHA256(«" + p + "»)", Boolean.FALSE}); } catch (Throwable t) { }
            try { keys.add(new Object[]{MessageDigest.getInstance("MD5").digest(p.getBytes(UTF8)), "MD5(«" + p + "»)", Boolean.FALSE}); } catch (Throwable t) { }
        }
        Cipher ecb, cbc;
        try { ecb = Cipher.getInstance("AES/ECB/NoPadding"); cbc = Cipher.getInstance("AES/CBC/NoPadding"); } catch (Throwable t) { return; }
        byte[] zero = new byte[16];
        int tried = 0;
        outer:
        for (Object[] o : blobs) {
            byte[] c = (byte[]) o[1];
            if (c.length < 16 || c.length % 16 != 0 || c.length > 8192) continue;
            if (tried++ > 300) break;
            for (Object[] k : keys) {
                if (System.currentTimeMillis() > deadline) break outer;
                byte[] kb = (byte[]) k[0];
                SecretKeySpec ks = new SecretKeySpec(kb, "AES");
                try {
                    ecb.init(Cipher.DECRYPT_MODE, ks);
                    if (aesHit(ecb.doFinal(c), (String) o[2] + L.T(" ← AES-ECB، ") + k[1], (String) o[0])) continue outer;
                    cbc.init(Cipher.DECRYPT_MODE, ks, new IvParameterSpec(zero));
                    if (aesHit(cbc.doFinal(c), (String) o[2] + L.T(" ← AES-CBC (IV صفر)، ") + k[1], (String) o[0])) continue outer;
                    cbc.init(Cipher.DECRYPT_MODE, ks, new IvParameterSpec(Arrays.copyOf(kb, 16)));
                    if (aesHit(cbc.doFinal(c), (String) o[2] + L.T(" ← AES-CBC (IV=کلید)، ") + k[1], (String) o[0])) continue outer;
                    if ((Boolean) k[2]) for (String iv : ivs) {
                        cbc.init(Cipher.DECRYPT_MODE, ks, new IvParameterSpec(iv.getBytes(UTF8)));
                        if (aesHit(cbc.doFinal(c), (String) o[2] + " ← AES-CBC (IV «" + iv + L.T("»)، ") + k[1], (String) o[0])) continue outer;
                    }
                } catch (Throwable t) { }
            }
        }
    }

    boolean aesHit(byte[] p, String method, String orig) {
        int n = p.length;
        int pad = p[n - 1] & 0xff;
        if (pad >= 1 && pad <= 16) {
            boolean ok = true;
            for (int i = n - pad; i < n; i++) if ((p[i] & 0xff) != pad) { ok = false; break; }
            if (ok) n -= pad;
        }
        byte[] q = Arrays.copyOf(p, n);
        if (!printableBytes(q)) return false;
        String t = new String(q, UTF8);
        if (!interesting(t)) return false;
        found(method, orig, t);
        return true;
    }

    boolean tryBytes(String orig, byte[] b, String method, List<Object[]> blobs) {
        if (b == null || b.length < 6) return false;
        if (printableBytes(b)) {
            String t = new String(b, UTF8);
            if (interesting(t)) { found(method, orig, t); return true; }
        }
        blobs.add(new Object[]{orig, b, method});
        return false;
    }

    static byte[] b64(String s) {
        try { return android.util.Base64.decode(s, android.util.Base64.DEFAULT); } catch (Throwable t) { }
        try { return android.util.Base64.decode(s, android.util.Base64.URL_SAFE); } catch (Throwable t) { }
        return null;
    }

    static byte[] unhex(String s) {
        byte[] b = new byte[s.length() / 2];
        for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
        return b;
    }

    // ---------------- graph ----------------
    List<String> bfs(String start) {
        Map<String, String> prev = new HashMap<String, String>();
        ArrayDeque<String> q = new ArrayDeque<String>();
        Map<String, Integer> depth = new HashMap<String, Integer>();
        q.add(start); depth.put(start, 0); prev.put(start, null);
        while (!q.isEmpty()) {
            String c = q.poll();
            if (netNodes.contains(c)) {
                LinkedList<String> path = new LinkedList<String>();
                for (String x = c; x != null; x = prev.get(x)) path.addFirst(x);
                return path;
            }
            int d = depth.get(c);
            if (d >= 6) continue;
            Set<String> nx = graph.get(c);
            if (nx == null) continue;
            for (String n : nx) if (!prev.containsKey(n)) { prev.put(n, c); depth.put(n, d + 1); q.add(n); }
        }
        return null;
    }

    // ---------------- certificate ----------------
    boolean certInfo(File f, List<String> certNames, PackageManager pm, Section out) {
        X509Certificate cert = null;
        try {
            ZipFile z = new ZipFile(f);
            for (String n : certNames) {
                ZipEntry e = z.getEntry(n);
                if (e == null) continue;
                InputStream in = z.getInputStream(e);
                Collection<? extends java.security.cert.Certificate> cs = CertificateFactory.getInstance("X.509").generateCertificates(in);
                in.close();
                for (java.security.cert.Certificate c : cs) if (c instanceof X509Certificate) { cert = (X509Certificate) c; break; }
                if (cert != null) break;
            }
            z.close();
        } catch (Throwable t) { }
        if (cert == null) {
            try {
                PackageInfo p;
                android.content.pm.Signature[] sigs = null;
                if (Build.VERSION.SDK_INT >= 28) {
                    p = pm.getPackageArchiveInfo(f.getAbsolutePath(), PackageManager.GET_SIGNING_CERTIFICATES);
                    if (p != null && p.signingInfo != null) sigs = p.signingInfo.getApkContentsSigners();
                } else {
                    p = pm.getPackageArchiveInfo(f.getAbsolutePath(), PackageManager.GET_SIGNATURES);
                    if (p != null) sigs = p.signatures;
                }
                if (sigs != null && sigs.length > 0)
                    cert = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(sigs[0].toByteArray()));
            } catch (Throwable t) { }
        }
        if (cert == null) { out.lines.add(new Line(L.T("امضا: خوانده نشد"), WARN)); return false; }
        SimpleDateFormat df = new SimpleDateFormat("yyyy-MM-dd", Locale.US);
        String subj = cert.getSubjectX500Principal().getName();
        out.lines.add(new Line(L.T("امضاکننده: ") + subj, NORMAL));
        out.lines.add(new Line(L.T("اعتبار امضا: ") + df.format(cert.getNotBefore()) + L.T(" تا ") + df.format(cert.getNotAfter()), NORMAL));
        try { out.lines.add(new Line(L.T("اثر انگشت امضا (SHA-256): ") + hex(MessageDigest.getInstance("SHA-256").digest(cert.getEncoded())), NORMAL)); } catch (Throwable t) { }
        if (subj.contains("Android Debug")) { out.lines.add(new Line(L.T("⚠ با کلید دیباگ امضا شده (ساخت آماتوری یا سریع)"), WARN)); return true; }
        return false;
    }

    // ---------------- permissions ----------------
    static String[] permDesc(String p) {
        String s = p.substring(p.lastIndexOf('.') + 1);
        switch (s) {
            case "RECEIVE_SMS": return new String[]{L.T("دریافت پیامک‌ها (از جمله رمز پویا)"), "3"};
            case "READ_SMS": return new String[]{L.T("خواندن همه پیامک‌ها"), "3"};
            case "SEND_SMS": return new String[]{L.T("ارسال پیامک بدون اطلاع شما"), "2"};
            case "RECEIVE_MMS": return new String[]{L.T("دریافت MMS"), "1"};
            case "RECEIVE_WAP_PUSH": return new String[]{L.T("دریافت پیام WAP"), "1"};
            case "READ_CONTACTS": return new String[]{L.T("خواندن مخاطبین"), "1"};
            case "READ_CALL_LOG": return new String[]{L.T("خواندن تاریخچه تماس"), "1"};
            case "CALL_PHONE": return new String[]{L.T("برقراری تماس / کد دستوری"), "1"};
            case "READ_PHONE_STATE": return new String[]{L.T("خواندن مشخصات سیم‌کارت و گوشی"), "1"};
            case "READ_PHONE_NUMBERS": return new String[]{L.T("خواندن شماره سیم‌کارت"), "1"};
            case "SYSTEM_ALERT_WINDOW": return new String[]{L.T("نمایش صفحه روی برنامه‌های دیگر (صفحه جعلی)"), "2"};
            case "REQUEST_INSTALL_PACKAGES": return new String[]{L.T("نصب برنامه‌های دیگر"), "1"};
            case "QUERY_ALL_PACKAGES": return new String[]{L.T("دیدن لیست همه برنامه‌ها (مثلاً پیدا کردن اپ بانک)"), "1"};
            case "RECEIVE_BOOT_COMPLETED": return new String[]{L.T("اجرای خودکار با روشن شدن گوشی"), "1"};
            case "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS": return new String[]{L.T("جلوگیری از بسته شدن در پس‌زمینه"), "1"};
            case "ACCESS_FINE_LOCATION": return new String[]{L.T("موقعیت دقیق"), "1"};
            case "RECORD_AUDIO": return new String[]{L.T("ضبط صدا"), "1"};
            case "CAMERA": return new String[]{L.T("دوربین"), "1"};
            case "MANAGE_EXTERNAL_STORAGE": return new String[]{L.T("دسترسی کامل به فایل‌ها"), "1"};
            case "READ_EXTERNAL_STORAGE": return new String[]{L.T("خواندن فایل‌ها"), "0"};
            case "GET_ACCOUNTS": return new String[]{L.T("دیدن حساب‌های گوشی"), "1"};
            case "WRITE_SETTINGS": return new String[]{L.T("تغییر تنظیمات گوشی"), "1"};
            case "BIND_ACCESSIBILITY_SERVICE": return new String[]{L.T("سرویس دسترس‌پذیری"), "0"};
            case "INTERNET": return new String[]{L.T("اینترنت"), "0"};
            case "FOREGROUND_SERVICE": return new String[]{L.T("اجرای دائمی در پس‌زمینه"), "0"};
            case "WAKE_LOCK": return new String[]{L.T("بیدار نگه‌داشتن گوشی"), "0"};
            case "USE_FULL_SCREEN_INTENT": return new String[]{L.T("نمایش تمام‌صفحه روی قفل"), "1"};
            case "DISABLE_KEYGUARD": return new String[]{L.T("غیرفعال کردن قفل صفحه"), "1"};
            case "ANSWER_PHONE_CALLS": return new String[]{L.T("جواب دادن تماس‌ها"), "1"};
            case "PROCESS_OUTGOING_CALLS": return new String[]{L.T("دیدن تماس‌های خروجی"), "1"};
        }
        return null;
    }

    static String shortPerm(String p) { return p.startsWith("android.permission.") ? p.substring(19) : p; }

    // ---------------- helpers ----------------
    static String names(ComponentInfo[] arr) {
        List<String> l = new ArrayList<String>();
        for (ComponentInfo c : arr) { if (l.size() >= 12) { l.add("… (" + arr.length + ")"); break; } l.add(shortCls(c.name)); }
        return join(l, L.T("، "));
    }
    static String shortCls(String n) {
        if (n == null) return "";
        return n.length() > 60 ? "…" + n.substring(n.length() - 58) : n;
    }
    static String shortList(Collection<String> c) {
        List<String> l = new ArrayList<String>();
        for (String s : c) { if (l.size() >= 3) break; l.add(shortCls(s)); }
        return join(l, L.T("، "));
    }
    static String join(List<String> l, String sep) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < l.size(); i++) { if (i > 0) sb.append(sep); sb.append(l.get(i)); }
        return sb.toString();
    }
    static double entropy(byte[] d) {
        int n = Math.min(d.length, 1 << 20);
        int[] f = new int[256];
        for (int i = 0; i < n; i++) f[d[i] & 0xff]++;
        double h = 0;
        for (int c : f) if (c > 0) { double p = (double) c / n; h -= p * Math.log(p) / Math.log(2); }
        return h;
    }
    static byte[] read(ZipFile z, ZipEntry e, int max) throws IOException {
        InputStream in = z.getInputStream(e);
        try { return readStream(in, max); } finally { in.close(); }
    }
    static byte[] readStream(InputStream in, int max) throws IOException {
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        byte[] buf = new byte[65536]; int r, t = 0;
        while ((r = in.read(buf)) > 0) { bo.write(buf, 0, r); t += r; if (t > max) break; }
        return bo.toByteArray();
    }
    static String hash(File f, String alg) {
        try {
            MessageDigest md = MessageDigest.getInstance(alg);
            InputStream in = new FileInputStream(f);
            byte[] buf = new byte[65536]; int r;
            while ((r = in.read(buf)) > 0) md.update(buf, 0, r);
            in.close();
            return hex(md.digest());
        } catch (Throwable t) { return "?"; }
    }
    static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format(Locale.US, "%02x", x));
        return sb.toString();
    }

    static String plain(Result r) {
        StringBuilder sb = new StringBuilder();
        sb.append(L.T("گزارش تحلیل APK — تحلیلگر APK\n"));
        sb.append("Developed by Vahid - 076one\n\n");
        sb.append(L.T("فایل: ")).append(r.fileName).append("\n");
        sb.append("SHA-256: ").append(r.sha256).append("\n");
        sb.append(L.T("سطح خطر: ")).append(r.level).append(L.T(" (امتیاز ")).append(r.score).append(")\n");
        sb.append(r.summary).append("\n");
        for (Section s : r.sections) {
            sb.append("\n==== ").append(s.title).append(" ====\n");
            for (Line l : s.lines) sb.append(l.text).append("\n");
        }
        return sb.toString();
    }
}
