# راه‌اندازی تونل بین دو سرور

این راهنما مسیر فعلی پنل را برای ساخت یک تونل بین دو نصب مستقل WaterWall Manager توضیح می‌دهد. سروری که پنل از آن استفاده می‌کنید «Manager آغازگر» و سرور دوم «Manager مقابل» است. نقش‌های `client` و `server` نقش پروتکل WaterWall هستند، نه موقعیت جغرافیایی.

## پیش‌نیازها

- روی هر دو VPS، Ubuntu 24.04 یا جدیدتر و WaterWall Manager نصب باشد.
- هر دو Manager، Core متعلق به خودشان را داشته باشند. نصب Core به‌تنهایی تونلی نمی‌سازد و سرویس Core تا زمان استقرار یک تنظیم معتبر متوقف می‌ماند.
- ساعت سیستم دو سرور درست باشد.
- برای ارتباط Agent ترجیحاً از VPN یا شبکه خصوصی استفاده کنید. در غیر این صورت، پورت Agent را در فایروال ارائه‌دهنده فقط برای IP سرور آغازگر مجاز کنید.
- پنل فعلی HTTP-only است؛ دعوت‌نامه و عملیات مدیریتی را از شبکه مورد اعتماد یا VPN انجام دهید. TLS 1.3 mTLS مربوط به کانال Agent است و HTTP پنل را رمزنگاری نمی‌کند.

نصب Manager روی سرور دوم:

```bash
curl -fsSL https://raw.githubusercontent.com/hatinati2/WaterWall-Manager/main/scripts/install.sh | sudo bash
```

نصب‌کننده فقط سرویس Manager و Core متعلق به همان نصب را آماده می‌کند. سرویس Core تا زمان ثبت تنظیم معتبر توسط همان Manager متوقف می‌ماند. هیچ WaterWall نصب‌شده یا تونل دستی به مالکیت Manager منتقل نمی‌شود.

اگر Manager روی سرور آغازگر یا سرور دوم از قبل نصب شده است، بعد از انتشار این قابلیت روی `main`، روی هر سرور موجود آن را به‌روز کنید تا CLI جدید و APIهای هماهنگ‌سازی روی هر دو طرف در دسترس باشند:

```bash
curl -fsSL https://raw.githubusercontent.com/hatinati2/WaterWall-Manager/main/scripts/upgrade.sh | sudo bash
```

این ارتقا برای Manager از backup استفاده می‌کند و نسخه/وضعیت Core نصب‌شده را تغییر نمی‌دهد. تا پایان آماده‌سازی دو طرف، Core را دستی Start نکنید.

## ۱. ساخت درخواست هویت روی سرور آغازگر

در پنل سرور مقابل (سرور دوم)، به بخش **Servers** بروید و یک دعوت‌نامه یک‌بارمصرف بسازید. مقدار `Manager ID` و token را در اختیار داشته باشید. token فقط یک بار نشان داده می‌شود و حداکثر ۱۰ دقیقه اعتبار دارد.

روی سرور آغازگر، یک هویت Ed25519 بسازید. این کلید خصوصی فقط روی همین سرور ذخیره می‌شود:

```bash
sudo -u waterwall-manager env WATERWALL_MANAGER_STATE_DIR=/var/lib/waterwall-manager \
  /opt/waterwall-manager/venv/bin/waterwall-manager-agent-enroll identity create
```

سپس درخواست enrollment را بسازید:

```bash
sudo -u waterwall-manager env WATERWALL_MANAGER_STATE_DIR=/var/lib/waterwall-manager \
  /opt/waterwall-manager/venv/bin/waterwall-manager-agent-enroll prepare \
  --manager-id <REMOTE_MANAGER_ID> \
  --display-name "origin-vps"
```

فرمان token را به‌صورت مخفی دریافت می‌کند. فایل درخواست در مسیر زیر ساخته می‌شود و مجوز آن `0600` است:

`/var/lib/waterwall-manager/agent-identity/enrollment-request.json`

این فایل شامل token یک‌بارمصرف و کلید عمومی/اثبات امضا است؛ **کلید خصوصی داخل آن نیست**. فایل را فقط از طریق SSH/SCP یا کانال امن مورد اعتماد به سرور دوم منتقل کنید. پس از پذیرش دعوت‌نامه، فایل را از مسیرهای موقت حذف کنید.

## ۲. ثبت و تأیید هویت در سرور مقابل

روی سرور دوم، فایل درخواست را در یک پوشه خصوصی متعلق به کاربر Manager قرار دهید. در نمونه زیر فرض شده فایل از قبل با SSH به `/root/enrollment-request.json` منتقل شده است:

```bash
sudo install -d -o waterwall-manager -g waterwall-manager -m 0700 \
  /var/lib/waterwall-manager/agent-incoming

sudo install -o waterwall-manager -g waterwall-manager -m 0600 \
  /root/enrollment-request.json \
  /var/lib/waterwall-manager/agent-incoming/enrollment-request.json

sudo -u waterwall-manager env WATERWALL_MANAGER_STATE_DIR=/var/lib/waterwall-manager \
  /opt/waterwall-manager/venv/bin/waterwall-manager-agent-enroll accept \
  --request-file /var/lib/waterwall-manager/agent-incoming/enrollment-request.json
```

خروجی شامل `agent_id` است و وضعیت باید `pending_approval` باشد. در پنل سرور دوم، به **Servers** بروید و همین Agent را به‌صورت دستی تأیید کنید. تأیید pairing به‌تنهایی مجوز استقرار نمی‌دهد؛ برای Agent، دقیقاً نقش محلی سرور دوم را مجاز کنید. اگر قرار است سرور دوم endpoint از نوع server باشد، مجوز `server` را بدهید.

## ۳. صدور گواهی برای Agent تأییدشده

پس از تأیید Agent در پنل سرور دوم، روی همان سرور اجرا کنید:

```bash
sudo -u waterwall-manager env WATERWALL_MANAGER_STATE_DIR=/var/lib/waterwall-manager \
  /opt/waterwall-manager/venv/bin/waterwall-manager-agent-enroll issue-certificate \
  --agent-id <AGENT_ID_FROM_ACCEPT>
```

این فرمان فقط برای Agent تأییدشده گواهی صادر می‌کند. اعتبار پیش‌فرض گواهی ۳۰ روز است (قابل تنظیم تا ۹۰ روز). خروجی، مسیر دو فایل را نشان می‌دهد:

- `agent-client-cert.pem`: گواهی عمومی Agent آغازگر.
- `manager-server-ca.pem`: گواهی عمومی CA برای اعتبارسنجی TLS سرور دوم.

هر دو فایل با مجوز `0600` در یک پوشه خصوصی صادر می‌شوند. **هیچ کلید خصوصی از سرور دوم صادر نمی‌شود.** این دو فایل را با SSH/SCP امن به سرور آغازگر منتقل کنید.

## ۴. ذخیره گواهی‌ها و ساخت پروفایل روی سرور آغازگر

روی سرور آغازگر، فایل‌های دریافتی را در پوشه هویت محلی و با مالکیت/مجوز مناسب ذخیره کنید. نمونه، فرض می‌کند دو فایل در `/root` قرار دارند:

```bash
sudo install -d -o waterwall-manager -g waterwall-manager -m 0700 \
  /var/lib/waterwall-manager/agent-identity

sudo install -o waterwall-manager -g waterwall-manager -m 0600 \
  /root/agent-client-cert.pem \
  /var/lib/waterwall-manager/agent-identity/remote-client-cert.pem

sudo install -o waterwall-manager -g waterwall-manager -m 0600 \
  /root/manager-server-ca.pem \
  /var/lib/waterwall-manager/agent-identity/remote-server-ca.pem
```

سپس پروفایل ثابت مقصد را بسازید:

```bash
sudo -u waterwall-manager env WATERWALL_MANAGER_STATE_DIR=/var/lib/waterwall-manager \
  /opt/waterwall-manager/venv/bin/waterwall-manager-agent-peer configure \
  --remote-manager-id <REMOTE_MANAGER_ID> \
  --remote-agent-id <AGENT_ID_FROM_ACCEPT> \
  --remote-role server \
  --host <REMOTE_REACHABLE_IP_OR_DNS> \
  --port 24786 \
  --server-name <REMOTE_TLS_IP_OR_DNS_NAME> \
  --client-certificate-file /var/lib/waterwall-manager/agent-identity/remote-client-cert.pem \
  --client-private-key-file /var/lib/waterwall-manager/agent-identity/agent-key.pem \
  --server-ca-file /var/lib/waterwall-manager/agent-identity/remote-server-ca.pem
```

`REMOTE_MANAGER_ID` همان شناسه سرور دوم در دعوت‌نامه است. `AGENT_ID_FROM_ACCEPT` شناسه‌ای است که سرور دوم برای کلید عمومی سرور آغازگر ثبت کرده است. مقدار `remote-role` باید با مجوزی که روی سرور دوم داده‌اید یکسان باشد. نام TLS باید دقیقاً با IP یا DNS درج‌شده در گواهی سرور دوم مطابقت کند.

پروفایل immutable است و فقط metadata غیرمحرمانه آن از API پنل برگردانده می‌شود. کلید خصوصی در state خصوصی همان سرور آغازگر باقی می‌ماند.

## ۵. پیکربندی و فعال‌سازی Listener روی سرور دوم

نصب‌کننده و ارتقادهنده، unit اختیاری `waterwall-manager-agent.service` را نصب می‌کنند، اما آن را **disabled و inactive** نگه می‌دارند. پس از pairing، تأیید Agent، صدور گواهی و اعطای مجوز دقیق نقش، روی سرور دوم فایل تنظیمات خصوصی Listener را بسازید:

```bash
sudo -u waterwall-manager env WATERWALL_MANAGER_STATE_DIR=/var/lib/waterwall-manager \
  /opt/waterwall-manager/venv/bin/waterwall-manager-agent-server \
  --write-config \
  --listen-host <REMOTE_PRIVATE_OR_VPN_BIND_IP> \
  --listen-port 24786 \
  --ip-address <REMOTE_TLS_IP>
```

اگر نام دامنه برای TLS دارید، به‌جای `--ip-address` از `--dns-name <REMOTE_TLS_DNS_NAME>` استفاده کنید و همان نام را در `--server-name` پروفایل قرار دهید. IP/DNS انتخابی باید در دسترس سرور آغازگر باشد و با TLS identity سرور دوم منطبق باشد. فرمان فقط فایل `/var/lib/waterwall-manager/agent-listener.json` را با مجوز `0600` می‌سازد؛ سرویس را شروع نمی‌کند.

پورت TCP انتخابی را در فایروال شبکه/ارائه‌دهنده فقط از IP سرور آغازگر یا VPN مجاز کنید. هیچ قانون فایروالی توسط Manager اضافه نمی‌شود. پس از محدودسازی دسترسی شبکه، سرویس را آگاهانه فعال و شروع کنید:

```bash
sudo systemctl enable --now waterwall-manager-agent.service
sudo systemctl is-active waterwall-manager-agent.service
```

اکنون Listener پس از خروج از SSH فعال می‌ماند و چون enable شده است، در reboot نیز بالا می‌آید. برای توقف و غیرفعال‌کردن شروع خودکار:

```bash
sudo systemctl disable --now waterwall-manager-agent.service
```

برای تغییر bind یا TLS identity ابتدا سرویس را stop کنید و فقط پس از بازبینی تنظیمات، فرمان `--write-config --replace-config` را اجرا کنید. Listener فقط درخواست‌های TLS 1.3 mTLS از Agent ثبت‌شده و تأییدشده را می‌پذیرد. هیچ سرویس یا تونل WaterWall خارج از مالکیت Manager تغییر نمی‌کند.

## ۶. ساخت و اجرای تونل از پنل

در پنل سرور آغازگر:

1. وارد **Tunnel Builder** شوید.
2. یک topology بسازید و آدرس/پورت listener سمت server، آدرس مقصد برنامه و listener سمت client را با دقت وارد کنید.
3. ابتدا اعتبارسنجی graph و pair را بررسی کنید. سپس runtime validation را روی Core متعلق به سرور آغازگر اجرا کنید.
4. در بخش **Create and launch a tunnel across two Managers**، نقش همین Manager را انتخاب کنید (در این مثال `client`) و پروفایل سرور مقابل را انتخاب کنید.
5. فقط پس از بازبینی تنظیمات، دکمه **Create and launch tunnel** را بزنید و تأیید نهایی را انجام دهید.

هر دو Manager باید سرویس Core خودشان را پیش از استقرار متوقف داشته باشند. هماهنگ‌کننده هر دو candidate را آماده و اعتبارسنجی می‌کند، هر دو را در حالت متوقف commit/verify می‌کند، ابتدا endpoint سرور و سپس endpoint کلاینت را فعال می‌کند و روی هر دو سمت TCP health check انجام می‌دهد. در صورت شکست، فقط generationهای متعلق به همان deployment را rollback می‌کند. اگر سرور مقابل در زمان rollback در دسترس نباشد، وضعیت `rollback_required` باقی می‌ماند و باید همان rollback مشخص را دوباره اجرا کنید؛ موفقیت توزیع‌شده در زمان قطع شبکه تضمین‌پذیر نیست.

TCP health check فقط دسترسی TCP به listener و target را تأیید می‌کند؛ این بررسی، handshake یا سلامت لایه کاربرد را تضمین نمی‌کند.

## مرزهای ایمنی و محدودیت‌های فعلی

- فقط Core و configهایی قابل استقرارند که هر دو Manager خودشان ایجاد و مالکیتشان را ثبت کرده باشند.
- هیچ تونل دستی، سرویس WaterWall قدیمی، فایل config خارج از مالکیت Manager یا قانون فایروال موجود adopt یا تغییر نمی‌کند.
- private key سرور آغازگر از آن سرور خارج نمی‌شود؛ فایل درخواست enrollment نیز فقط یک token یک‌بارمصرف کوتاه‌عمر دارد.
- Listener به‌صورت unit رسمی اما opt-in مدیریت می‌شود؛ نصب/ارتقا آن را فعال نمی‌کند. پیکربندی و enable/start باید آگاهانه و پس از محدودسازی دسترسی شبکه انجام شود.
- صدور و تمدید گواهی، انتقال فایل‌ها و جفت‌سازی هنوز out-of-band و دستی است؛ خودکارسازی enrollment، rotation و trust distribution در roadmap باقی مانده است.
- قبل از استفاده عملیاتی، زمان انقضای گواهی Agent را در نظر بگیرید. گواهی فعلی حداکثر ۹۰ روز اعتبار دارد و تمدید خودکار ندارد.

برای توضیح APIها و پروتکل هماهنگ‌سازی، به [Agent Listener](AGENT-LISTENER.md)، [Agent enrollment](AGENT-PAIRING.md) و [Two-host deployment](AGENT-DEPLOYMENT-PREPARE.md) مراجعه کنید.
