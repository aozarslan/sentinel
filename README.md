# sentinel

> **English:** sentinel is a personal security-monitoring toolkit: full-history secret scanning (gitleaks) across all of your GitHub repositories, plus breach tracking for your email addresses via HaveIBeenPwned.

Kişisel güvenlik izleme sistemi: GitHub repolarında secret sızıntısı taraması + e-posta veri sızıntısı (breach) takibi.

> ⚠️ **Public repo notu:** HIBP izleme sonuçları Actions loglarında ve `state.json`'da görünür. Gerçek e-posta adreslerinle izlemeyi açacaksan bu repoyu **private fork** olarak çalıştır; Bu repoda `hibp-check` workflow'u bilerek **devre dışı** bırakılmıştır (Actions → hibp-check → Enable workflow ile fork'unda aç).

## 1. GitHub secret taraması (gitleaks)

- `templates/gitleaks-workflow.yml`: her repoya `.github/workflows/gitleaks.yml` olarak eklenen workflow şablonu.
  Push, PR ve haftalık cron'da (Pazartesi 06:00 UTC) tetiklenir, `fetch-depth: 0` ile **tüm git geçmişini** tarar.
  Sızıntı bulunursa gitleaks exit code 1 döner ve workflow **fail** olur.
- `scripts/scan_all_repos.py <github-owner>`: hesaptaki tüm repoları klonlayıp yerelde tam geçmiş taraması yapar,
  bulguları `sentinel-scan-work/reports/SUMMARY.md` dosyasına **maskelenmiş** olarak yazar (secret değerleri
  asla düz metin yazılmaz). Hiçbir şeyi silmez veya rewrite etmez — sadece rapor üretir.
  ```bash
  python3 scripts/scan_all_repos.py aozarslan
  ```
- `scripts/rollout_gitleaks.sh <github-owner>`: her repoyu klonlar, `gitleaks.yml` workflow'unu ekler/günceller,
  commit atıp **doğrudan default branch'e push eder**. Geri dönüşü kolay değildir (public repolar dahil tüm
  hesaba yazar) — çalıştırmadan önce şablonu ve repo listesini gözden geçirin.
  ```bash
  ./scripts/rollout_gitleaks.sh aozarslan
  ```

Bir bulgu gerçek bir secret çıkarsa: önce ilgili servisteki anahtarı **rotate/revoke** edin, sonra gerekirse
`git filter-repo` / BFG ile geçmişten temizleyin. Bu repo geçmiş temizleme işlemini otomatik yapmaz.

## 2. E-posta sızıntı takibi (HaveIBeenPwned)

`scripts/hibp_check.py`, `MONITORED_EMAILS` içindeki adresleri HIBP `breachedaccount` API'siyle kontrol eder.
Sonuçlar `state.json`'da tutulur; her çalıştırmada sadece **yeni** sızıntılar raporlanır ve bildirim gönderilir.

### Kurulum

1. [haveibeenpwned.com/API/Key](https://haveibeenpwned.com/API/Key) adresinden API key alın (ücretli, aylık abonelik).
2. Bu repoyu **private** olarak GitHub'a push edin.
3. Repo Settings → Secrets and variables → Actions altında şu secret'ları ekleyin:
   - `HIBP_API_KEY` — HIBP API anahtarınız
   - `MONITORED_EMAILS` — virgülle ayrılmış e-posta listesi (örn. `you@example.com`)
   - Bildirim için **en az birini** ayarlayın:
     - Telegram: `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` ([@BotFather](https://t.me/BotFather) ile bot oluşturup
       chat_id'nizi `https://api.telegram.org/bot<token>/getUpdates` üzerinden öğrenebilirsiniz)
     - E-posta/SMTP: `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `NOTIFY_EMAIL_TO`
       (Gmail için [uygulama şifresi](https://myaccount.google.com/apppasswords) gerekir)
4. `.github/workflows/hibp-check.yml` her Pazartesi 08:00 UTC'de otomatik çalışır; elle tetiklemek için
   Actions sekmesinden `workflow_dispatch` kullanın.

### Yerel test

```bash
cp .env.example .env   # değerleri doldurun, .env asla commit edilmez
export $(grep -v '^#' .env | xargs)
python3 scripts/hibp_check.py
```

## Güvenlik notları

- `.env` `.gitignore`'dadır; gerçek API key'ler yalnızca GitHub Actions secrets içinde tutulur.
- `state.json` hassas veri içermez (sadece breach adları), commit edilmesi güvenlidir.
- Bu araçlar hiçbir zaman gerçek secret değerlerini log'a veya rapora düz metin yazmaz.
