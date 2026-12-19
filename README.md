<p align="center"><img src="docs/icon.png" width="128" alt="APK Analyzer icon"></p>

<h1 align="center">APK Analyzer — Android Malware Scanner | تحلیلگر APK | APK 分析器</h1>

<p align="center">
Offline static analyzer for Android APK files that detects <b>banking trojans</b>, <b>SMS stealers</b> and <b>Telegram bot malware</b>, and shows <b>where stolen data is sent</b>.<br>
<b>Developed by Vahid - 076one</b>
</p>

<p align="center">
<a href="../../releases/latest"><b>⬇ Download the latest APK</b></a>
</p>

---

## 🇬🇧 English

**APK Analyzer** checks a suspicious Android app *before you install it*. It never installs or runs the file; it only reads it.

### Features
- 🎯 **Data destination finder** — Telegram bot token, bot ID, `chat_id`, t.me links, server URLs, IPs, emails, phone numbers, Firebase keys
- 🔓 **Deobfuscation** — Base64 (nested), Hex, reversed strings, single-byte and repeating-key XOR, AES (ECB/CBC) with keys found in the code, strings split into pieces
- 🧭 **Data path tracing** — follows the code from the SMS receiver to the network call (e.g. `SmsReceiver → Sender → api.telegram.org`)
- 🕵️ **Behavior detection** — SMS read/send, OTP theft, Accessibility abuse, overlays, hidden icon, Device Admin, dynamic code loading, USSD, screen capture
- 📦 **Hidden payloads** — nested APK/DEX droppers in assets, packer detection (Jiagu, Bangcle, SecNeo, Legu, ijiami…), high-entropy encrypted files
- 🎣 **Phishing pages** — fake payment gateway HTML in assets
- 🔐 **Signing certificate** — signer, validity, fingerprint, debug-key detection
- 🦠 **VirusTotal** — hash lookup and upload with your own free API key, results from ~70 engines inside the app
- 📱 **Installed apps scan** — lists apps, highlights those installed outside Google Play
- 📤 **Shareable report** for police and banks
- 🌐 Persian, English, Simplified Chinese
- 🔄 In-app updates from GitHub Releases (signature verified)

### Install
1. Download `APK-Analyzer.apk` from [Releases](../../releases/latest).
2. Open it and allow installation from this source.
3. Pick a suspicious APK, or share it from Telegram to **APK Analyzer**.

### Limits
Static analysis only. A «low risk» result is not a guarantee. Packed apps, strong encryption and server-fetched addresses need dynamic analysis (emulator or a sandbox such as tria.ge). The app shows the destination, not the identity of the person behind it.

---

## 🇮🇷 فارسی

**تحلیلگر APK** برنامه‌های مشکوک اندروید رو *قبل از نصب* بررسی می‌کنه. فایل نصب یا اجرا نمی‌شه؛ فقط خونده می‌شه.

### قابلیت‌ها
- 🎯 **پیدا کردن مقصد اطلاعات**: توکن و شناسه ربات تلگرام، chat_id، لینک تلگرام، آدرس سرور، IP، ایمیل، شماره تلفن
- 🔓 **رمزگشایی**: Base64، Hex، متن برعکس، XOR، AES با کلیدهای داخل کد، متن‌های چندتکه
- 🧭 **ردیابی مسیر داده** از دریافت پیامک تا ارسال به اینترنت
- 🕵️ **تشخیص رفتار**: دزدی رمز پویا، سوءاستفاده از Accessibility، صفحه جعلی، مخفی کردن آیکون، مدیر دستگاه
- 📦 **کد پنهان و پکرها**، 🎣 **درگاه پرداخت جعلی**، 🔐 **بررسی امضا**
- 🦠 **اسکن VirusTotal داخل برنامه** با کلید رایگان خودتون
- 📱 **بررسی برنامه‌های نصب‌شده** و مشخص کردن برنامه‌های خارج از گوگل‌پلی
- 📤 **گزارش قابل ارسال** برای پلیس فتا و بانک
- 🌐 فارسی، انگلیسی، چینی ساده | 🔄 آپدیت درون‌برنامه

### نصب
فایل APK رو از بخش [Releases](../../releases/latest) دانلود و نصب کنید. فایل مشکوک رو انتخاب کنید یا از تلگرام با «اشتراک‌گذاری» به برنامه بفرستید.

> نتیجه «کم‌خطر» تضمین سلامت نیست. برای پیگیری قانونی، گزارش رو به پلیس فتا (cyberpolice.ir) بدید.

---

## 🇨🇳 简体中文

**APK 分析器** 在安装前检查可疑的 Android 应用。文件不会被安装或运行，只会被读取。

### 功能
- 🎯 **数据去向**：Telegram 机器人令牌、机器人 ID、chat_id、服务器地址、IP、邮箱、电话号码
- 🔓 **解密**：Base64、Hex、反转文本、XOR、使用代码内密钥的 AES
- 🧭 **数据路径追踪**：从接收短信到网络发送
- 🕵️ **行为检测**：窃取验证码、滥用无障碍服务、悬浮窗、隐藏图标、设备管理器
- 📦 **隐藏代码与加壳检测**、🎣 **钓鱼页面**、🔐 **签名证书**
- 🦠 **应用内 VirusTotal 扫描**（使用您自己的免费 API 密钥）
- 📱 **扫描已安装应用**，标出非 Google Play 来源的应用
- 🌐 波斯语、英语、简体中文 | 🔄 应用内更新

### 安装
从 [Releases](../../releases/latest) 下载 APK 并安装。选择可疑文件，或从 Telegram 分享到本应用。

---

## 🛠 Build from source
No Gradle needed. See [`build.sh`](build.sh): JDK 17+, Android build-tools (aapt, d8, zipalign, apksigner) and `android.jar` (API 34).

## 🔒 Privacy
No account, no ads, no tracking. The app connects to the internet only for VirusTotal (with your key) and to check GitHub for updates.

## Keywords
android malware scanner, apk analyzer, apk scanner, banking trojan detector, sms stealer, otp stealer, telegram bot malware, rat detector, phishing apk, static analysis, malware analysis, virustotal android, تحلیل بدافزار, بدافزار بانکی, اسکن APK, ربات تلگرام, پیامک, رمز پویا, 恶意软件检测, 银行木马, 安卓病毒扫描

## License
MIT © 2026 Vahid - 076one
