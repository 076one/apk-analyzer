package com.vahid.apkscan;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.text.InputType;
import android.widget.BaseAdapter;
import android.database.Cursor;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.provider.OpenableColumns;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.*;

import java.io.*;
import java.util.*;

public class MainActivity extends Activity {
    static final int PICK = 7;
    static final int BG = 0xFF0F1419, CARD = 0xFF1A2129, TXT = 0xFFDDE3EA, SUB = 0xFF8A96A3, ACC = 0xFF4FC3F7,
            RED = 0xFFFF6B6B, ORANGE = 0xFFFFB74D, GREEN = 0xFF7FD8BE;
    static final String CREDIT = "Developed by Vahid - 076one";

    LinearLayout results;
    TextView status;
    ProgressBar bar;
    Button pickBtn;
    Analyzer.Result last;
    boolean busy, vtBusy;
    File current;
    TextView vtText;
    LinearLayout vtDetails;
    Button vtUpload;
    SharedPreferences prefs;
    String vtKey() { return prefs.getString("vtkey", ""); }

    int dp(float v) { return (int) (v * getResources().getDisplayMetrics().density + 0.5f); }

    GradientDrawable round(int color, float r) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(color); g.setCornerRadius(dp(r));
        return g;
    }

    TextView tv(String s, float sp, int color, boolean bold) {
        TextView t = new TextView(this);
        t.setText(s); t.setTextSize(sp); t.setTextColor(color);
        if (bold) t.setTypeface(Typeface.DEFAULT_BOLD);
        t.setLineSpacing(dp(2), 1f);
        return t;
    }

    Button btn(String s, int color) {
        Button b = new Button(this);
        b.setText(s); b.setAllCaps(false); b.setTextColor(Color.WHITE); b.setTextSize(15);
        b.setBackground(round(color, 12));
        b.setPadding(dp(14), dp(10), dp(14), dp(10));
        return b;
    }

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        prefs = getSharedPreferences("s", MODE_PRIVATE);
        String lg = prefs.getString("lang", "");
        if (lg.isEmpty()) { String sys = java.util.Locale.getDefault().getLanguage(); lg = sys.equals("zh") ? "zh" : sys.equals("en") ? "en" : "fa"; }
        L.lang = lg;
        getWindow().setStatusBarColor(BG);
        ScrollView sv = new ScrollView(this);
        sv.setBackgroundColor(BG);
        sv.setFillViewport(true);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(16), dp(20), dp(16), dp(24));
        root.setLayoutDirection(L.rtl() ? View.LAYOUT_DIRECTION_RTL : View.LAYOUT_DIRECTION_LTR);
        sv.addView(root);

        // header
        LinearLayout head = new LinearLayout(this);
        head.setOrientation(LinearLayout.HORIZONTAL);
        head.setGravity(Gravity.CENTER_VERTICAL);
        TextView title = tv(L.T("🛡 تحلیلگر APK"), 24, Color.WHITE, true);
        head.addView(title, new LinearLayout.LayoutParams(0, -2, 1));
        TextView about = tv(L.T("درباره"), 14, ACC, true);
        about.setPadding(dp(10), dp(6), dp(10), dp(6));
        about.setOnClickListener(v -> showAbout());
        TextView langB = tv("🌐 " + ("fa".equals(L.lang) ? "فا" : "zh".equals(L.lang) ? "中文" : "EN"), 14, ACC, true);
        langB.setPadding(dp(10), dp(6), dp(10), dp(6));
        langB.setOnClickListener(v -> langDialog());
        head.addView(langB);
        head.addView(about);
        root.addView(head);
        TextView credit = tv(CREDIT, 12, SUB, false);
        credit.setTextDirection(View.TEXT_DIRECTION_LTR);
        credit.setGravity(Gravity.START);
        root.addView(credit);

        TextView intro = tv(L.T("فایل مشکوک رو انتخاب کنید یا از تلگرام با «اشتراک‌گذاری» به این برنامه بفرستید. فایل نصب و اجرا نمی‌شه؛ فقط خونده می‌شه. برنامه فقط برای VirusTotal و با کلید خودتون به اینترنت وصل می‌شه."), 14, TXT, false);
        intro.setPadding(dp(14), dp(12), dp(14), dp(12));
        intro.setBackground(round(CARD, 14));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.topMargin = dp(16);
        root.addView(intro, lp);

        pickBtn = btn(L.T("📂 انتخاب فایل APK"), 0xFF1E88E5);
        pickBtn.setOnClickListener(v -> pick());
        lp = new LinearLayout.LayoutParams(-1, dp(54));
        lp.topMargin = dp(14);
        root.addView(pickBtn, lp);

        LinearLayout row2 = new LinearLayout(this);
        row2.setOrientation(LinearLayout.HORIZONTAL);
        Button apps = btn(L.T("📱 برنامه‌های نصب‌شده"), 0xFF00897B);
        apps.setOnClickListener(v -> showInstalled());
        Button keyB = btn(L.T("🔑 کلید VirusTotal"), 0xFF3949AB);
        keyB.setOnClickListener(v -> keyDialog(null));
        LinearLayout.LayoutParams hp = new LinearLayout.LayoutParams(0, dp(50), 1);
        hp.setMarginEnd(dp(6));
        row2.addView(apps, hp);
        row2.addView(keyB, new LinearLayout.LayoutParams(0, dp(50), 1));
        lp = new LinearLayout.LayoutParams(-1, -2);
        lp.topMargin = dp(10);
        root.addView(row2, lp);

        bar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        bar.setIndeterminate(true);
        bar.setVisibility(View.GONE);
        lp = new LinearLayout.LayoutParams(-1, -2);
        lp.topMargin = dp(12);
        root.addView(bar, lp);
        status = tv("", 13, SUB, false);
        root.addView(status);

        results = new LinearLayout(this);
        results.setOrientation(LinearLayout.VERTICAL);
        root.addView(results, new LinearLayout.LayoutParams(-1, -2));

        View sp = new View(this);
        root.addView(sp, new LinearLayout.LayoutParams(-1, 0, 1));
        TextView foot = tv(CREDIT, 12, SUB, false);
        foot.setGravity(Gravity.CENTER);
        lp = new LinearLayout.LayoutParams(-1, -2);
        lp.topMargin = dp(24);
        root.addView(foot, lp);

        setContentView(sv);
        handle(getIntent());
        long lastCheck = prefs.getLong("upd", 0);
        if (System.currentTimeMillis() - lastCheck > 24L * 3600 * 1000) checkUpdate(true);
    }

    void langDialog() {
        final String[] codes = {"fa", "en", "zh"};
        String[] names = {"فارسی", "English", "简体中文"};
        int cur = Arrays.asList(codes).indexOf(L.lang);
        new AlertDialog.Builder(this, android.R.style.Theme_Material_Dialog_Alert)
                .setSingleChoiceItems(names, cur, (d, w) -> {
                    d.dismiss();
                    prefs.edit().putString("lang", codes[w]).apply();
                    L.lang = codes[w];
                    recreate();
                })
                .show();
    }

    // ---------------- updater ----------------
    String myVersion() {
        try { return getPackageManager().getPackageInfo(getPackageName(), 0).versionName; } catch (Throwable t) { return "0"; }
    }

    void checkUpdate(final boolean silent) {
        if (!silent) toast(L.T("در حال بررسی بروزرسانی…"));
        new Thread(() -> {
            Updater.Release r = null; String err = null;
            try { r = Updater.latest(); } catch (Throwable t) { err = t.getMessage(); }
            prefs.edit().putLong("upd", System.currentTimeMillis()).apply();
            final Updater.Release fr = r; final String fe = err;
            runOnUiThread(() -> {
                if (isFinishing()) return;
                if (fr == null) { if (!silent) toast(L.T("بررسی بروزرسانی ناموفق بود: ") + fe); return; }
                if (!Updater.newer(fr.tag, myVersion())) { if (!silent) toast(L.T("آخرین نسخه نصب است.")); return; }
                String msg = L.T("نسخه جدید: ") + fr.tag + "\n" + L.T("نسخه فعلی: ") + myVersion() + (fr.notes.isEmpty() ? "" : "\n\n" + fr.notes);
                AlertDialog.Builder b = new AlertDialog.Builder(this, android.R.style.Theme_Material_Dialog_Alert)
                        .setTitle(L.T("🔄 بروزرسانی موجود است"))
                        .setMessage(msg)
                        .setNegativeButton(L.T("بعداً"), null)
                        .setNeutralButton(L.T("صفحه گیت‌هاب"), (d, w) -> {
                            try { startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(fr.page))); } catch (Throwable t) { }
                        });
                if (fr.apkUrl != null && !fr.apkUrl.isEmpty()) b.setPositiveButton(L.T("بروزرسانی"), (d, w) -> downloadUpdate(fr));
                b.show();
            });
        }).start();
    }

    void downloadUpdate(final Updater.Release r) {
        final ProgressBar pb = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        pb.setMax(100);
        FrameLayout fl = new FrameLayout(this);
        fl.setPadding(dp(20), dp(16), dp(20), dp(8));
        fl.addView(pb);
        final AlertDialog dlg = new AlertDialog.Builder(this, android.R.style.Theme_Material_Dialog_Alert)
                .setTitle(L.T("در حال دانلود بروزرسانی…")).setView(fl).setCancelable(false).show();
        new Thread(() -> {
            File out = new File(getCacheDir(), ApkProvider.NAME);
            String err = null;
            try {
                Updater.download(r.apkUrl, out, r.size, p -> runOnUiThread(() -> pb.setProgress(p)));
                if (!Updater.sameSigner(getPackageManager(), getPackageName(), out)) {
                    out.delete();
                    err = L.T("امضای فایل دانلودشده با این برنامه یکی نیست؛ نصب نشد.");
                }
            } catch (Throwable t) { err = L.T("دانلود ناموفق بود: ") + t.getMessage(); }
            final String fe = err;
            runOnUiThread(() -> {
                dlg.dismiss();
                if (fe != null) { new AlertDialog.Builder(this, android.R.style.Theme_Material_Dialog_Alert).setMessage(fe).setPositiveButton(L.T("باشه"), null).show(); return; }
                install();
            });
        }).start();
    }

    void install() {
        if (Build.VERSION.SDK_INT >= 26 && !getPackageManager().canRequestPackageInstalls()) {
            toast(L.T("اجازه نصب از این برنامه رو بدید و دوباره بروزرسانی رو بزنید."));
            try { startActivity(new Intent(android.provider.Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:" + getPackageName()))); } catch (Throwable t) { }
            return;
        }
        Intent i = new Intent(Intent.ACTION_VIEW);
        i.setDataAndType(Uri.parse("content://" + ApkProvider.AUTH + "/" + ApkProvider.NAME), "application/vnd.android.package-archive");
        i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_ACTIVITY_NEW_TASK);
        try { startActivity(i); } catch (Throwable t) { toast(t.getMessage()); }
    }

    @Override
    protected void onNewIntent(Intent i) {
        super.onNewIntent(i);
        setIntent(i);
        handle(i);
    }

    void handle(Intent i) {
        if (i == null) return;
        Uri u = null;
        if (Intent.ACTION_SEND.equals(i.getAction())) u = i.getParcelableExtra(Intent.EXTRA_STREAM);
        else if (Intent.ACTION_VIEW.equals(i.getAction())) u = i.getData();
        if (u != null) analyze(u);
    }

    void pick() {
        if (busy) return;
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType("*/*");
        try { startActivityForResult(i, PICK); }
        catch (Throwable t) {
            Intent g = new Intent(Intent.ACTION_GET_CONTENT); g.setType("*/*"); g.addCategory(Intent.CATEGORY_OPENABLE);
            try { startActivityForResult(g, PICK); } catch (Throwable t2) { toast(L.T("انتخاب‌گر فایل پیدا نشد")); }
        }
    }

    @Override
    protected void onActivityResult(int req, int res, Intent data) {
        if (req == PICK && res == RESULT_OK && data != null && data.getData() != null) analyze(data.getData());
    }

    void toast(String s) { Toast.makeText(this, s, Toast.LENGTH_SHORT).show(); }

    String displayName(Uri u) {
        try {
            Cursor c = getContentResolver().query(u, new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null);
            if (c != null) { try { if (c.moveToFirst()) return c.getString(0); } finally { c.close(); } }
        } catch (Throwable t) { }
        String p = u.getLastPathSegment();
        return p == null ? "file.apk" : p;
    }

    void setStatus(final String s) {
        runOnUiThread(() -> status.setText(s));
    }

    void analyze(final Uri u) {
        if (busy) return;
        busy = true;
        results.removeAllViews();
        bar.setVisibility(View.VISIBLE);
        pickBtn.setEnabled(false);
        pickBtn.setAlpha(0.5f);
        status.setText(L.T("در حال کپی فایل…"));
        new Thread(() -> {
            {
                Analyzer.Result r = null;
                String err = null;
                if (current != null && current.getParentFile() != null && current.getParentFile().equals(getCacheDir())) current.delete();
                File f = new File(getCacheDir(), "sample.apk");
                try {
                    String name = displayName(u);
                    InputStream in = getContentResolver().openInputStream(u);
                    OutputStream out = new FileOutputStream(f);
                    byte[] buf = new byte[65536]; int n;
                    while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
                    in.close(); out.close();
                    r = new Analyzer(MainActivity.this, st -> setStatus(st)).run(f, name);
                    current = f;
                } catch (OutOfMemoryError e) {
                    err = L.T("فایل خیلی بزرگه و حافظه کافی نیست.");
                } catch (Throwable e) {
                    err = L.T("خطا در خواندن فایل: ") + e.getMessage();
                }
                final Analyzer.Result fr = r; final String fe = err;
                runOnUiThread(() -> done(fr, fe));
            }
        }).start();
    }

    void done(Analyzer.Result r, String err) {
        busy = false;
        bar.setVisibility(View.GONE);
        pickBtn.setEnabled(true);
        pickBtn.setAlpha(1f);
        status.setText("");
        if (r == null) { status.setText(err); status.setTextColor(RED); return; }
        status.setTextColor(SUB);
        last = r;
        show(r);
        if (!vtKey().isEmpty()) vtLookup(r);
    }

    int sevColor(int s) {
        return s == Analyzer.DANGER ? RED : s == Analyzer.WARN ? ORANGE : s == Analyzer.GOOD ? GREEN : TXT;
    }

    void show(final Analyzer.Result r) {
        results.removeAllViews();
        // verdict card
        LinearLayout v = new LinearLayout(this);
        v.setOrientation(LinearLayout.VERTICAL);
        v.setPadding(dp(16), dp(14), dp(16), dp(16));
        int c = sevColor(r.sev);
        GradientDrawable g = round(CARD, 16);
        g.setStroke(dp(2), c);
        v.setBackground(g);
        v.addView(tv(r.fileName, 13, SUB, false));
        TextView lvl = tv(L.T("سطح خطر: ") + r.level + L.T("   (امتیاز ") + r.score + ")", 21, c, true);
        v.addView(lvl);
        TextView sum = tv(r.summary, 15, TXT, false);
        sum.setPadding(0, dp(8), 0, 0);
        v.addView(sum);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.topMargin = dp(16);
        results.addView(v, lp);

        // actions
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        Button share = btn(L.T("📤 اشتراک"), 0xFF2E7D32);
        Button copy = btn(L.T("📋 کپی"), 0xFF455A64);
        Button vt = btn("🔎 VirusTotal", 0xFF3949AB);
        share.setOnClickListener(x -> {
            Intent i = new Intent(Intent.ACTION_SEND);
            i.setType("text/plain");
            i.putExtra(Intent.EXTRA_SUBJECT, L.T("گزارش تحلیل بدافزار: ") + r.fileName);
            i.putExtra(Intent.EXTRA_TEXT, r.plain);
            startActivity(Intent.createChooser(i, L.T("ارسال گزارش")));
        });
        copy.setOnClickListener(x -> {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            cm.setPrimaryClip(ClipData.newPlainText("report", r.plain));
            toast(L.T("گزارش کپی شد"));
        });
        vt.setOnClickListener(x -> vtLookup(r));
        LinearLayout.LayoutParams bp = new LinearLayout.LayoutParams(0, dp(48), 1);
        bp.setMarginStart(dp(4)); bp.setMarginEnd(dp(4));
        row.addView(share, bp);
        row.addView(copy, new LinearLayout.LayoutParams(bp));
        row.addView(vt, new LinearLayout.LayoutParams(bp));
        lp = new LinearLayout.LayoutParams(-1, -2);
        lp.topMargin = dp(10);
        results.addView(row, lp);

        // VirusTotal card
        LinearLayout vc = new LinearLayout(this);
        vc.setOrientation(LinearLayout.VERTICAL);
        vc.setPadding(dp(14), dp(12), dp(14), dp(12));
        vc.setBackground(round(CARD, 14));
        vc.addView(tv("🦠 VirusTotal", 16, ACC, true));
        vtText = tv(vtKey().isEmpty() ? L.T("برای اسکن با ۷۰ آنتی‌ویروس، دکمه VirusTotal رو بزنید و کلید API رایگان خودتون رو وارد کنید.") : L.T("آماده."), 14, TXT, false);
        vtText.setPadding(0, dp(6), 0, 0);
        vtText.setTextIsSelectable(true);
        vc.addView(vtText);
        vtUpload = btn(L.T("⬆ آپلود و اسکن کامل"), 0xFFE65100);
        vtUpload.setVisibility(View.GONE);
        vtUpload.setOnClickListener(x -> confirmUpload(r));
        LinearLayout.LayoutParams up = new LinearLayout.LayoutParams(-1, dp(46));
        up.topMargin = dp(8);
        vc.addView(vtUpload, up);
        vtDetails = new LinearLayout(this);
        vtDetails.setOrientation(LinearLayout.VERTICAL);
        vc.addView(vtDetails);
        lp = new LinearLayout.LayoutParams(-1, -2);
        lp.topMargin = dp(12);
        results.addView(vc, lp);

        for (Analyzer.Section s : r.sections) {
            LinearLayout card = new LinearLayout(this);
            card.setOrientation(LinearLayout.VERTICAL);
            card.setPadding(dp(14), dp(12), dp(14), dp(12));
            card.setBackground(round(CARD, 14));
            card.addView(tv(s.title, 16, ACC, true));
            for (Analyzer.Line l : s.lines) {
                TextView t = tv(l.text, 13.5f, sevColor(l.sev), false);
                t.setTextIsSelectable(true);
                t.setTextDirection(View.TEXT_DIRECTION_FIRST_STRONG);
                t.setPadding(0, dp(6), 0, 0);
                card.addView(t);
            }
            lp = new LinearLayout.LayoutParams(-1, -2);
            lp.topMargin = dp(12);
            results.addView(card, lp);
        }
    }

    // ---------------- VirusTotal ----------------
    void keyDialog(final Analyzer.Result after) {
        final EditText e = new EditText(this);
        e.setHint("API key");
        e.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD);
        e.setText(vtKey());
        e.setTextDirection(View.TEXT_DIRECTION_LTR);
        FrameLayout fl = new FrameLayout(this);
        fl.setPadding(dp(20), dp(8), dp(20), 0);
        fl.addView(e);
        new AlertDialog.Builder(this, android.R.style.Theme_Material_Dialog_Alert)
                .setTitle(L.T("کلید API ویروس‌توتال"))
                .setMessage(L.T("در virustotal.com ثبت‌نام رایگان کنید، از منوی پروفایل «API key» رو کپی کنید و اینجا بچسبونید. کلید فقط روی همین گوشی ذخیره می‌شه."))
                .setView(fl)
                .setPositiveButton(L.T("ذخیره"), (d, w) -> {
                    prefs.edit().putString("vtkey", e.getText().toString().trim()).apply();
                    toast(L.T("ذخیره شد"));
                    if (after != null && !vtKey().isEmpty()) vtLookup(after);
                })
                .setNeutralButton(L.T("دریافت کلید"), (d, w) -> {
                    try { startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse("https://www.virustotal.com/gui/my-apikey"))); } catch (Throwable t) { }
                })
                .setNegativeButton(L.T("لغو"), null)
                .show();
    }

    void vtStatus(final String s, final int color) {
        runOnUiThread(() -> { if (vtText != null) { vtText.setText(s); vtText.setTextColor(color); } });
    }

    void vtLookup(final Analyzer.Result r) {
        if (vtKey().isEmpty()) { keyDialog(r); return; }
        if (vtBusy) return;
        vtBusy = true;
        vtUpload.setVisibility(View.GONE);
        vtDetails.removeAllViews();
        vtStatus(L.T("در حال جستجوی اثر انگشت در VirusTotal…"), SUB);
        new Thread(() -> {
            VirusTotal.Report rep = new VirusTotal(vtKey()).lookup(r.sha256);
            runOnUiThread(() -> {
                vtBusy = false;
                if (rep.error != null && !rep.found) { vtStatus(rep.error, ORANGE); return; }
                if (!rep.found) {
                    vtStatus(L.T("این فایل قبلاً در VirusTotal اسکن نشده. برای اسکن کامل باید آپلود بشه."), ORANGE);
                    vtUpload.setVisibility(current != null && current.exists() ? View.VISIBLE : View.GONE);
                    return;
                }
                showVt(rep);
            });
        }).start();
    }

    void confirmUpload(final Analyzer.Result r) {
        new AlertDialog.Builder(this, android.R.style.Theme_Material_Dialog_Alert)
                .setTitle(L.T("آپلود به VirusTotal"))
                .setMessage(L.T("فایل برای VirusTotal فرستاده می‌شه و برای پژوهشگرهای امنیتی قابل‌دیدن می‌شه. برای برنامه‌ها مشکلی نیست، ولی فایل شخصی نفرستید.\n\nحجم: ") + (current.length() / 1024) + " KB")
                .setPositiveButton(L.T("آپلود"), (d, w) -> upload(r))
                .setNegativeButton(L.T("لغو"), null)
                .show();
    }

    void upload(final Analyzer.Result r) {
        if (vtBusy || current == null || !current.exists()) return;
        vtBusy = true;
        vtUpload.setVisibility(View.GONE);
        final File f = current;
        new Thread(() -> {
            VirusTotal.Report rep = new VirusTotal(vtKey()).upload(f, r.sha256, s -> vtStatus(s, SUB));
            runOnUiThread(() -> {
                vtBusy = false;
                if (!rep.found) { vtStatus(rep.error == null ? L.T("نتیجه‌ای نیومد.") : rep.error, ORANGE); vtUpload.setVisibility(View.VISIBLE); return; }
                showVt(rep);
            });
        }).start();
    }

    void showVt(VirusTotal.Report rep) {
        int bad = rep.malicious;
        int color = bad >= 3 ? RED : (bad + rep.suspicious) > 0 ? ORANGE : GREEN;
        String verdict = bad >= 3 ? L.T("⛔ بدافزار") : (bad + rep.suspicious) > 0 ? L.T("⚠ مشکوک") : L.T("✅ تمیز");
        StringBuilder sb = new StringBuilder();
        sb.append(verdict).append(":  ").append(bad).append(L.T(" از ")).append(rep.total).append(L.T(" آنتی‌ویروس مخرب شناختن"));
        if (rep.suspicious > 0) sb.append(L.T("، ")).append(rep.suspicious).append(L.T(" مشکوک"));
        if (rep.label.length() > 0) sb.append(L.T("\nنوع تهدید: ")).append(rep.label);
        vtStatus(sb.toString(), color);
        vtDetails.removeAllViews();
        if (!rep.detections.isEmpty()) {
            StringBuilder d = new StringBuilder();
            int k = 0;
            for (String x : rep.detections) { if (k++ >= 30) { d.append("…"); break; } d.append("• ").append(x).append("\n"); }
            TextView t = tv(d.toString().trim(), 12.5f, TXT, false);
            t.setTextDirection(View.TEXT_DIRECTION_LTR);
            t.setTextIsSelectable(true);
            t.setPadding(0, dp(8), 0, 0);
            vtDetails.addView(t);
        }
        Button open = btn(L.T("🌐 دیدن صفحه کامل"), 0xFF455A64);
        open.setOnClickListener(x -> { try { startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(rep.link))); } catch (Throwable t) { } });
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, dp(44));
        lp.topMargin = dp(8);
        vtDetails.addView(open, lp);
        if (last != null) {
            last.plain = last.plain + "\n==== VirusTotal ====\n" + sb + "\n" + join(rep.detections) + rep.link + "\n";
        }
    }

    static String join(List<String> l) {
        StringBuilder sb = new StringBuilder();
        for (String s : l) sb.append(s).append("\n");
        return sb.toString();
    }

    // ---------------- installed apps ----------------
    static class AppItem { ApplicationInfo ai; String label, installer; boolean sideloaded, system; }

    void showInstalled() {
        if (busy) return;
        final PackageManager pm = getPackageManager();
        final ProgressBar pb = new ProgressBar(this);
        final AlertDialog loading = new AlertDialog.Builder(this, android.R.style.Theme_Material_Dialog_Alert).setTitle(L.T("در حال خواندن لیست…")).setView(pb).show();
        new Thread(() -> {
            final List<AppItem> items = new ArrayList<AppItem>();
            for (ApplicationInfo ai : pm.getInstalledApplications(0)) {
                AppItem it = new AppItem();
                it.ai = ai;
                it.system = (ai.flags & (ApplicationInfo.FLAG_SYSTEM | ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0;
                if (it.system || ai.packageName.equals(getPackageName())) continue;
                try { it.label = String.valueOf(ai.loadLabel(pm)); } catch (Throwable t) { it.label = ai.packageName; }
                String inst = null;
                try { inst = pm.getInstallerPackageName(ai.packageName); } catch (Throwable t) { }
                it.installer = inst;
                it.sideloaded = inst == null || !(inst.equals("com.android.vending") || inst.equals("com.google.android.feedback"));
                items.add(it);
            }
            Collections.sort(items, (a, b) -> a.sideloaded != b.sideloaded ? (a.sideloaded ? -1 : 1) : a.label.compareToIgnoreCase(b.label));
            runOnUiThread(() -> { loading.dismiss(); listDialog(items, pm); });
        }).start();
    }

    String installerName(String p) {
        if (p == null) return L.T("نصب دستی (فایل APK)");
        switch (p) {
            case "com.android.vending": return L.T("گوگل‌پلی");
            case "com.farsitel.bazaar": return L.T("کافه‌بازار");
            case "ir.mservices.market": return L.T("مایکت");
            case "org.telegram.messenger": case "org.telegram.messenger.web": return L.T("تلگرام");
            case "com.android.packageinstaller": case "com.google.android.packageinstaller": return L.T("نصب دستی (فایل APK)");
        }
        return p;
    }

    static class AppAdapter extends BaseAdapter {
        final List<AppItem> items; final PackageManager pm; final MainActivity m;
        AppAdapter(MainActivity a, List<AppItem> i, PackageManager p) { m = a; items = i; pm = p; }

            public int getCount() { return items.size(); }
            public Object getItem(int i) { return items.get(i); }
            public long getItemId(int i) { return i; }
            public View getView(int i, View cv, ViewGroup parent) {
                LinearLayout row;
                ImageView ic; TextView t1, t2;
                if (cv == null) {
                    row = new LinearLayout(m);
                    row.setOrientation(LinearLayout.HORIZONTAL);
                    row.setGravity(Gravity.CENTER_VERTICAL);
                    row.setPadding(m.dp(12), m.dp(8), m.dp(12), m.dp(8));
                    row.setLayoutDirection(L.rtl() ? View.LAYOUT_DIRECTION_RTL : View.LAYOUT_DIRECTION_LTR);
                    ic = new ImageView(m);
                    row.addView(ic, new LinearLayout.LayoutParams(m.dp(40), m.dp(40)));
                    LinearLayout col = new LinearLayout(m);
                    col.setOrientation(LinearLayout.VERTICAL);
                    col.setPadding(m.dp(10), 0, m.dp(10), 0);
                    t1 = m.tv("", 15, Color.WHITE, true);
                    t2 = m.tv("", 12, SUB, false);
                    col.addView(t1); col.addView(t2);
                    row.addView(col, new LinearLayout.LayoutParams(0, -2, 1));
                    row.setTag(new Object[]{ic, t1, t2});
                } else {
                    row = (LinearLayout) cv;
                }
                Object[] tag = (Object[]) row.getTag();
                ic = (ImageView) tag[0]; t1 = (TextView) tag[1]; t2 = (TextView) tag[2];
                AppItem it = items.get(i);
                try { ic.setImageDrawable(it.ai.loadIcon(pm)); } catch (Throwable t) { ic.setImageDrawable(null); }
                t1.setText(it.label);
                t2.setText(m.installerName(it.installer) + "  •  " + it.ai.packageName);
                t2.setTextColor(it.sideloaded ? ORANGE : SUB);
                return row;
            }
            }

    void listDialog(final List<AppItem> items, final PackageManager pm) {
        final AlertDialog[] dlg = new AlertDialog[1];
        ListView lv = new ListView(this);
        lv.setBackgroundColor(BG);
        lv.setAdapter(new AppAdapter(this, items, pm));
        lv.setOnItemClickListener((p, v, i, id) -> {
            if (dlg[0] != null) dlg[0].dismiss();
            analyzeInstalled(items.get(i));
        });
        dlg[0] = new AlertDialog.Builder(this, android.R.style.Theme_Material_Dialog_Alert)
                .setTitle(L.T("برنامه‌های نصب‌شده (") + items.size() + L.T(") — نارنجی: خارج از گوگل‌پلی"))
                .setView(lv)
                .setNegativeButton(L.T("بستن"), null)
                .show();
    }

    void analyzeInstalled(final AppItem it) {
        if (busy) return;
        busy = true;
        results.removeAllViews();
        bar.setVisibility(View.VISIBLE);
        pickBtn.setEnabled(false);
        pickBtn.setAlpha(0.5f);
        status.setText(L.T("در حال تحلیل ") + it.label + "…");
        new Thread(() -> {
            Analyzer.Result r = null; String err = null;
            try {
                if (current != null && current.getParentFile() != null && current.getParentFile().equals(getCacheDir())) current.delete();
                File f = new File(it.ai.sourceDir);
                r = new Analyzer(MainActivity.this, st -> setStatus(st)).run(f, it.label + " (" + it.ai.packageName + ")");
                current = f;
                if (it.ai.splitSourceDirs != null && it.ai.splitSourceDirs.length > 0)
                    r.summary = r.summary + L.T(" (فقط بخش اصلی برنامه بررسی شد؛ ") + it.ai.splitSourceDirs.length + L.T(" بخش جانبی هم داره.)");
            } catch (OutOfMemoryError e) { err = L.T("برنامه خیلی بزرگه و حافظه کافی نیست."); }
            catch (Throwable e) { err = L.T("خطا: ") + e.getMessage(); }
            final Analyzer.Result fr = r; final String fe = err;
            runOnUiThread(() -> done(fr, fe));
        }).start();
    }

    void showAbout() {
        new AlertDialog.Builder(this, android.R.style.Theme_Material_Dialog_Alert)
                .setTitle(L.T("تحلیلگر APK"))
                .setMessage(L.T("تحلیل ایستای فایل‌های APK برای پیدا کردن بدافزارهای بانکی و مقصد اطلاعات دزدیده‌شده (ربات تلگرام، سرور، ایمیل، شماره).\n\n")
                        + L.T("• فایل نصب یا اجرا نمی‌شه.\n• فقط برای VirusTotal (با کلید خودتون) به اینترنت وصل می‌شه.\n• بررسی برنامه‌های نصب‌شده.\n• رمزگشایی Base64، Hex، XOR و AES با کلیدهای داخل کد.\n• ردیابی مسیر از دریافت پیامک تا ارسال.\n\n")
                        + L.T("نتیجه «کم‌خطر» تضمین سلامت نیست. برای پیگیری قانونی، گزارش رو به پلیس فتا بدید.\n\n")
                        + L.T("نسخه 1.2\n") + CREDIT)
                .setPositiveButton(L.T("باشه"), null)
                .setNeutralButton(L.T("🔄 بررسی بروزرسانی"), (d, w) -> checkUpdate(false))
                .show();
    }
}
