# راهنمای جفت‌سازی Peer و راه‌اندازی TCP Service Forwarding

این راهنما دو Manager را به‌صورت امن به هم معرفی می‌کند و سپس یک سرویس TCP را از طریق WaterWall از سمت Client به سرویس محلی سمت Server می‌رساند.

## معماری و پورت‌های نمونه

در این مثال، ایران نقش **Client** و آلمان نقش **Server** دارد. فرض می‌کنیم سرویس مقصد روی سرور آلمان از قبل روی `127.0.0.1:7589` اجرا می‌شود و می‌خواهیم کاربران از طریق سرور ایران به `IRAN_PUBLIC_IP:7589` وصل شوند.

```text
کاربر
  |
  | TCP :7589
  v
سرور ایران — TcpListener 0.0.0.0:7589
  |
  | WaterWall encrypted TCP transport
  | به آلمان :24787
  v
سرور آلمان — TcpListener 0.0.0.0:24787
  |
  v
سرویس محلی آلمان — 127.0.0.1:7589
```

| پورت نمونه | کاربرد | محل |
|---|---|---|
| `24785/TCP` | پنل وب Manager | هر دو سرور |
| `24786/TCP` | Agent listener برای ارتباط Peer بین Managerها | هر دو سرور، در صورت استفاده از اتصال مستقیم |
| `24787/TCP` | ورودی دادهٔ تونل WaterWall | سرور آلمان |
| `7589/TCP` | Listener کاربران در ایران و سرویس مقصد در آلمان | هر دو سرور، روی میزبان‌های جدا |

این پورت‌ها مستقل‌اند؛ پورت Agent یعنی `24786` را با پورت دادهٔ تونل یعنی `24787` اشتباه نگیرید. Manager هیچ قانون فایروال سیستم‌عامل یا ارائه‌دهندهٔ VPS را ایجاد یا تغییر نمی‌دهد. برای امنیت بهتر، دسترسی `24786` و `24787` را به IP همتای مورداعتماد محدود کنید و فقط پورت Listener کاربران را عمومی کنید.

## ۱. جفت‌سازی دو Manager (Peer pairing)

در این مثال، دعوت از آلمان ساخته می‌شود تا نقش Server به آن اختصاص یابد.

### روی پنل آلمان

1. وارد پنل Manager شوید و صفحهٔ **Servers** را باز کنید.
2. در کارت **Allow another Manager to connect** این مقادیر را وارد کنید:
   - **Bind address:** آدرس رابطی که اتصال ورودی باید روی آن دریافت شود؛ معمولاً `0.0.0.0` برای IPv4 عمومی یا آدرس خصوصی/VPN.
   - **Public address the other Manager can reach:** IP عمومی یا نام دامنهٔ همین سرور آلمان.
   - **Listener TCP port:** `24786` (یا پورت Agent انتخابی شما).
   - **This Manager's role:** گزینهٔ **Server**.
3. روی **Create one-time code** کلیک کنید.
4. کد کامل با پیشوند `WWM1.` را کپی کنید و فقط از یک کانال خصوصی برای مدیر سرور ایران بفرستید. کد به‌طور پیش‌فرض پنج دقیقه اعتبار دارد.

### روی پنل ایران

1. صفحهٔ **Servers** را باز کنید.
2. در کارت **Connect this Manager** یک نام نمایشی مثل `Germany-Server` وارد کنید.
3. کد `WWM1.` دریافتی را در **One-time connection code** جای‌گذاری کنید.
4. روی **Connect securely** کلیک کنید.
5. پس از موفقیت، نقش Manager مقابل باید به‌صورت خودکار **Server** تشخیص داده شود. در این مرحله پروفایل Peer و اعتبار Agent ساخته می‌شود؛ هنوز هیچ کانفیگ یا سرویسی از WaterWall Core Deploy نشده است.

اتصال مستقیم TCP اولویت دارد؛ اگر اتصال مستقیم کامل نشود، فرایند Pairing می‌تواند از مسیر WebSocket پنل استفاده کند. در هیچ‌کدام، فایروال به‌صورت خودکار تغییر نمی‌کند.

### مجوز Deploy روی آلمان

1. در پنل آلمان، در همان صفحهٔ **Servers** به بخش **Agent inventory** بروید.
2. Agent مربوط به Manager ایران را پیدا کنید و مطمئن شوید وضعیت آن **Approved** است.
3. در قسمت **Endpoint role permissions** فقط گزینهٔ **Server endpoint** را برای این همتا فعال کنید.
4. این مجوز را فقط به Manager مورداعتماد بدهید. Pair شدن و مجوز Deploy دو موضوع جدا هستند.

پس از Pairing، Manager ایران پروفایل خروجیِ Peer را برای آلمان می‌شناسد. در صفحهٔ Tunnel Builder می‌توان فهرست Peerهای آماده را با **Refresh inputs** به‌روز کرد.

## ۲. ساخت طرح TCP Service Forwarding

برای استفاده از استقرار Peer-based، طرح کامل Client/Server را روی هر دو Manager به‌صورت Draft ذخیره می‌کنیم تا اثرانگشت طراحی در دو سمت یکسان باشد.

### ساخت طرح روی ایران

1. در پنل ایران وارد **Tunnel Builder** شوید.
2. در **STEP 1 · CHOOSE A TUNNEL FAMILY** گزینهٔ **TCP service forwarding** را انتخاب کنید.
3. در **Guided tunnel builder** حالت **Expert settings** را فعال کنید تا آدرس و پورت Listener سمت Client نیز قابل ویرایش باشد.
4. تنظیمات Endpointها را این‌طور وارد کنید:

**Client endpoint (ایران)**

| فیلد | مقدار نمونه |
|---|---|
| Local listener address | `0.0.0.0` برای دسترسی عمومی؛ یا `127.0.0.1` برای دسترسی فقط از خود VPS |
| Local listener port | `7589` |
| Server public address | IP عمومی یا دامنهٔ سرور آلمان |
| Server port | `24787` |

**Server endpoint (آلمان)**

| فیلد | مقدار نمونه |
|---|---|
| Listener bind address | `0.0.0.0` |
| Listener port | `24787` |
| Local service address | `127.0.0.1` |
| Local service port | `7589` |

پورت `24787` باید در فیلد Server port سمت Client و Listener port سمت Server یکسان باشد. آدرس مقصد `127.0.0.1:7589` یعنی سرویس روی همان VPS آلمان اجرا می‌شود.

5. در **Choose tunnel layers** ماژول `EncryptionClient ↔ EncryptionServer` را اضافه کنید. سپس **Generate shared password** را بزنید تا یک رمز مشترک قوی برای هر دو سمت ساخته شود. بدون لایهٔ رمزنگاری، زنجیرهٔ TCP ساده و بدون رمزنگاری لایهٔ WaterWall خواهد بود.
6. روی **Build and validate both configs** کلیک کنید. باید هر دو گراف Client و Server با موفقیت ساخته و اعتبارسنجی شوند. این مرحله فقط اعتبارسنجی Schema/Graph/Pair و ساخت خروجی در حافظه است؛ هنوز Core را تغییر نمی‌دهد.
7. روی **Save design** کلیک کنید و فایل `waterwall-modular-profile.json` را ذخیره کنید. این فایل ممکن است شامل رمز مشترک و اطلاعات حساس تونل باشد؛ آن را محرمانه نگه دارید.
8. در بخش **Save this pair to the private tunnel library**:
   - **Shared draft name:** مثلاً `tcp-service-7589`.
   - **This Manager's local endpoint role:** گزینهٔ **CLIENT endpoint (Iran)**.
   - روی **Save as private draft** کلیک کنید.

### ذخیرهٔ همان طرح روی آلمان

1. فایل `waterwall-modular-profile.json` را از یک کانال خصوصی و امن به سیستم مدیر آلمان منتقل کنید. این فایل را در Issue عمومی، چت عمومی یا مخزن Git قرار ندهید.
2. در پنل آلمان به **Tunnel Builder → TCP service forwarding → Guided tunnel builder** بروید.
3. روی **Load design** کلیک کنید و همان فایل را انتخاب کنید.
4. روی **Build and validate both configs** کلیک کنید تا طرح واردشده هم در این Manager دوباره اعتبارسنجی شود.
5. در بخش **Save this pair to the private tunnel library** دقیقاً همان نام `tcp-service-7589` را وارد کنید؛ این بار **SERVER endpoint (Germany)** را انتخاب و **Save as private draft** را بزنید.

هر دو Manager باید همان طراحی کامل، همان نام Draft و همان اثرانگشت طراحی را داشته باشند؛ فقط نقش محلی متفاوت است: ایران CLIENT و آلمان SERVER. بخش Client-only transfer در انتهای Builder برای این مسیر Multi-Tunnel لازم نیست؛ فایل **Save design / Load design** طرح کامل دوطرفه را منتقل می‌کند.

## ۳. آماده‌سازی دو سمت از طریق Peer

این مرحله را از Manager ایران انجام دهید؛ چون ایران Client است و پروفایل Peer آلمان را در اختیار دارد.

1. در پنل ایران به **Tunnel Builder** بروید و بخش **Advanced tools: all graph layouts, multi-tunnel deployment, topology editor and diagnostics** را باز کنید.
2. قسمت **Multi-Tunnel Deployment** را پیدا کنید و **Refresh inputs** را بزنید.
3. در **Paired Manager** همتایی را انتخاب کنید که نقش سمت مقابل آن **SERVER** است. نقش محلی باید **CLIENT** تشخیص داده شود.
4. Draft با نام `tcp-service-7589` را انتخاب کنید.
5. روی **Validate local selection** کلیک کنید. این بررسی فقط Draftهای محلی و اثرانگشت آن‌ها را می‌سنجد؛ هنوز به Peer وصل نمی‌شود و Core را تغییر نمی‌دهد.
6. روی **Prepare both endpoints** کلیک کنید. هر دو Manager باید طرح یکسان را Resolve و Candidateهای متناظر را آماده کنند. در وضعیت **prepared**، فایل فعال Core یا سرویس‌ها هنوز تغییر نکرده‌اند.

## ۴. Deploy زنده و آزمون

**Deploy یک عملیات زنده است.** این مرحله می‌تواند سرویس‌های Manager-owned WaterWall Core روی هر دو سرور را متوقف کند و نسل پیکربندی فعال آن‌ها را جایگزین کند. قبل از آن از تنظیمات فعلی نسخهٔ پشتیبان داشته باشید و فقط در زمان نگهداری مناسب ادامه دهید.

1. در گزارش Deployment، وضعیت هر دو Peer و نسخهٔ WaterWall Core را بررسی کنید. تا زمانی که هر دو endpoint در وضعیت **prepared** نیستند، Deploy نکنید.
2. روی **Confirm live Deploy** کلیک کنید و هشدار Cutover را تأیید کنید.
3. Manager نسخهٔ آماده‌شده را روی هر دو سمت Commit و Verify می‌کند، سپس Server را قبل از Client فعال می‌کند و آزمون‌های TCP reachability را انجام می‌دهد.
4. اگر Deployment شکست خورد و وضعیت `rollback_required` نشان داده شد، از همان دکمهٔ **Retry exact rollback** در پنل استفاده کنید. فایل‌ها یا سرویس‌ها را دستی حذف یا دستکاری نکنید.
5. پس از وضعیت `active`، سرویس نهایی را با خود برنامه آزمایش کنید. موفقیت TCP health فقط دسترسی Listener/Connector را نشان می‌دهد و به‌تنهایی سلامت MTProto، Telegram یا پروتکل برنامه را اثبات نمی‌کند.

اگر Listener ایران روی `0.0.0.0:7589` تنظیم شده باشد، این پورت روی همهٔ رابط‌های IPv4 آن VPS گوش می‌دهد. آن را فقط زمانی عمومی کنید که واقعاً می‌خواهید کاربران اینترنت به سرویس دسترسی داشته باشند. در آلمان پورت مقصد `7589` محلی است و معمولاً نیازی به انتشار عمومی آن نیست.

## مسیر سریع برای یک تونل TCP (بدون Peer deployment)

اگر فقط یک تونل TCP می‌خواهید و نیازی به اجرای Prepare/Deploy از طریق Peer ندارید، از **Quick encrypted TCP tunnel** استفاده کنید:

1. در پنل آلمان، **Tunnel Builder → TCP service forwarding → Quick encrypted TCP tunnel** را باز کنید و **This panel is the Server (foreign)** را انتخاب کنید.
2. Public IP/domain آلمان، پورت WaterWall یعنی `24787`، آدرس سرویس `127.0.0.1` و پورت سرویس `7589` را وارد کنید.
3. روی **Create & start Server, generate Client code** کلیک کنید. کد کامل `WWM1:` را خصوصی به مدیر ایران بدهید.
4. در پنل ایران، همان Quick encrypted TCP tunnel را روی حالت Client قرار دهید، کد `WWM1:` را وارد کنید، Listener محلی را روی `0.0.0.0:7589` (برای کاربران عمومی) یا `127.0.0.1:7589` (فقط محلی) تنظیم کنید و **Import code & start Client** را بزنید.

این روش از کد تونل `WWM1:` استفاده می‌کند و به Pair شدن دو Manager وابسته نیست. کد Peer با پیشوند `WWM1.` و کد تونل با پیشوند `WWM1:` دو چیز متفاوت‌اند و جای یکدیگر استفاده نمی‌شوند.

## عیب‌یابی کوتاه

- **Peer وصل نمی‌شود:** کد Peer پنج دقیقه اعتبار دارد؛ کد تازه بسازید. آدرس Advertised و پورت Agent را بررسی کنید. اتصال مستقیم روی `24786/TCP` ترجیح داده می‌شود و WebSocket پنل مسیر جایگزین است.
- **Peer هست اما Multi-Tunnel آن را نشان نمی‌دهد:** در ایران **Refresh inputs** بزنید، نقش Peer مقابل را بررسی کنید و در آلمان مجوز **Server endpoint** را برای Agent ایران فعال کنید.
- **Prepare رد می‌شود:** مطمئن شوید نام Draft و طراحی ذخیره‌شده در دو Manager دقیقاً یکسان است، هر دو Core نسخهٔ سازگار دارند و پورت‌های Listener با هم تداخل ندارند.
- **Core capability ناشناخته است:** در صفحهٔ WaterWall Core گزارش قابلیت‌ها را بررسی کنید. وضعیت باید `supported` باشد و `unknown_node_types` خالی باشد. این قفل را دور نزنید؛ ابتدا Build دقیق و Nodeهای موردنیاز باید ممیزی شوند.
- **تونل active است ولی برنامه وصل نمی‌شود:** پورت و سرویس محلی مقصد در آلمان، Listener سمت ایران، آدرس/پورت‌های شبکه و تنظیمات خود برنامه را جداگانه بررسی کنید. گزارش TCP health آزمون محتوای برنامه نیست.

## تفاوت سه نوع انتقال

| پیشوند/نوع | کاربرد |
|---|---|
| `WWM1.` | Pairing و اعتماد Agent بین دو Manager |
| فایل `waterwall-modular-profile.json` | انتقال طرح کامل Client/Server برای ذخیرهٔ Draft یکسان روی دو Manager |
| `WWM1:` | کد Client برای Quick encrypted TCP tunnel تک‌تونلی |

هر سه مورد می‌توانند اطلاعات محرمانه داشته باشند. آن‌ها را فقط از کانال خصوصی منتقل کنید. برای توضیح عمیق‌تر دربارهٔ Pairing به [راهنمای Agent pairing](AGENT-PAIRING.md)، برای پروفایل‌های Peer به [Outbound Manager peer profiles](AGENT-OUTBOUND-PEERS.md)، و برای Quick wizard به [Two-panel WWM1 tunnel wizard](TWO-PANEL-WWM1-TUNNEL-WIZARD.md) مراجعه کنید.
