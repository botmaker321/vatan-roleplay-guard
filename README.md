# Vatan Roleplay — Discord Guard, Blacklist & Oto-Backup Botu

Sunucu güvenliği, yetki yükseltme engelleme, anti-nuke surge koruması, risk skorlama, honeypot tuzak kanal, davet takibi, kara liste ve şifreli/bütünlük doğrulamalı otomatik yedekleme sistemi.

> **Güvenlik Notu:** Gerçek `TOKEN`, `CLIENT_ID`, `GUILD_ID`, `OWNER_IDS`, `WEBHOOK_LOG_URL` ve `BACKUP_SECRET` değerlerini **asla** GitHub'a yüklemeyin. Tüm gizli bilgiler yalnızca yerel `.env` dosyasında tutulmalıdır (`.gitignore` tarafından korunur).

---

## Öne Çıkan Özellikler

### Koruma (Guard) Modülleri
- **Sunucu & Yapı:** Kanal, rol, yetki yükseltme (`Permission Escalation`), sunucu ayarları, Vanity URL (`REST PATCH`), emoji ve sticker geri alma.
- **Üye & Moderasyon:** Anti-Ban (opsiyonel `auto_unban`), Anti-Kick, Anti-Timeout, Anti-Prune, Anti-Bot (ekleyen + bot ban), Member Role Guard, Alt-Account koruması ve Self-Guard.
- **Anti-Nuke Surge Kalkanı:** Kısa pencerede modüller arası toplu yıkım algılandığında whitelist olsa bile anında `BAN` + otomatik `Panic/Lockdown` + kritik alarm.
- **Raid, Tuzak & İçerik:** Join Flood (otomatik `Panic/Lockdown`), Honeypot tuzak kanalı, Anti-Ghost Ping, Mesaj Düzenleme bypass koruması (`messageUpdate`), Link Flood, `@everyone`/`@here` flood, mention (5+), davet/scam linkleri, tekrarlı mesaj ve CAPS flood.
- **Homoglyph & Zero-Width Koruması:** Görünmez Unicode karakterleri ve Kiril/Yunan benzeri harfler normalize edilerek filtre atlatma engellenir.
- **Risk Skoru Motoru:** Kullanıcı bazlı ağırlıklı tehdit puanlama, otomatik kademeli yaptırım (`TIMEOUT` → `JAIL` → `BAN`) ve günlük zaman aşımı düşüşü.
- **Davet Takipçisi (`Invite Tracker`):** Girişlerde kullanılan davet kodu ve davet eden hesap yakalanır.
- **İnteraktif Müdahale Butonları:** Kritik alarmlarda sadece `OWNER_IDS` tarafından kullanılabilen **Banla**, **Karantinaya Al**, **Rolleri Sök**, **Rolleri İade Et** ve **Panic Aç/Kapat** butonları.
- **Test (Dry-Run) & Panic Modu:** `/guard test-modu ac` ile yalnızca loglama; `/panic ac` veya owner için acil `!panic` ile geri alınabilir lockdown.

### Yetki Hiyerarşisi & Whitelist
- `OWNER_IDS` mutlak muaftır ve yönetim komutlarını çalıştırabilen tek katmandır.
- 20 granüler modül, kullanıcı veya rol bazlı, süreli (`30m`, `1h`, `7d`, `permanent`) ve kotalı (örn. 10 dakikada en fazla 3 ban) whitelist.

### Kara Liste (`Blacklist`)
- `USER`, `BOT`, `WORD`, `DOMAIN`, `INVITE` türleri; önem derecesi, kanıt linki, süreli/kalıcı kayıt ve JSON `export`/`import`.

### Otomatik Yedekleme (`Backup`)
- SQLite (`better-sqlite3` `WAL`) + `backups/` dizininde JSON yedek.
- `BACKUP_SECRET` tanımlanırsa disk yedekleri **AES-256-GCM** ile şifrelenir.
- Her yedekte **SHA-256** bütünlük doğrulaması (`/backup butunluk`).
- Saatlik/ayarlanabilir oto-backup, günlük `04:00` tam yedek, debounce'lu `DELTA` yedek, retention (son 24 + 14 gün, `pinned = 1` korumalı), diff karşılaştırma ve 6 geri yükleme modu (`FULL`, `ROLES_ONLY`, `CHANNELS_ONLY`, `PERMISSIONS_ONLY`, `SINGLE_ROLE`, `SINGLE_CHANNEL`).
- Her gün `09:00`'da `#guard-log` kanalına günlük güvenlik özeti raporu.

---

## Dosya Yapısı

```text
.
├── .env.example     # Ortam değişkenleri şablonu (gerçek değer içermez)
├── .gitignore       # .env, veritabanı ve yedek sızıntı koruması
├── LICENSE          # MIT Lisansı
├── SECURITY.md      # Güvenlik ve sızıntı önleme rehberi
├── package.json     # Node.js >=20 bağımlılıkları
├── index.js         # Giriş noktası, otomatik slash komut kaydı ve shutdown
├── database.js      # better-sqlite3 şeması, otomatik migration ve CRUD
├── utils.js         # Embed, Audit retry, ActionLock, TaskQueue, Whitelist/Kota
├── security.js      # Risk motoru, Anti-Nuke Surge, homoglyph, invite tracker, butonlar
├── backup.js        # Oto/Delta/Manuel backup, AES-256-GCM, SHA-256, restore & cron
├── guards.js        # Tüm Discord guard event dinleyicileri ve Panic/Jail yönetimi
└── commands.js      # Tüm slash komutları ve interaktif buton işleyicileri
```

---

## Kurulum

1. **Bağımlılıkları yükle** (Node.js v20+ gerekir):
   ```bash
   npm install
   ```
2. **Ortam dosyasını oluştur:**
   ```bash
   cp .env.example .env
   ```
   `.env` dosyasına aşağıdaki değerleri gir:

   | Değişken | Açıklama | Zorunlu |
   | --- | --- | --- |
   | `TOKEN` | Discord Bot Token | Evet |
   | `CLIENT_ID` | Discord Application Client ID | Evet |
   | `GUILD_ID` | Korunacak Discord Sunucu ID | Evet |
   | `OWNER_IDS` | Root Owner kullanıcı ID'leri (virgülle ayrılmış) | Evet |
   | `WEBHOOK_LOG_URL` | Kritik alarm Discord Webhook URL | Hayır |
   | `PREFIX` | Acil `!panic` öneki (varsayılan `!`) | Hayır |
   | `DB_PATH` | SQLite dosya yolu (varsayılan `./data/vatan_guard.sqlite`) | Hayır |
   | `BACKUP_DIR` | Yedek JSON dizini (varsayılan `./backups`) | Hayır |
   | `BACKUP_SECRET` | Disk yedekleri için AES-256-GCM şifreleme anahtarı | Hayır |

3. **Discord Developer Portal Intent'leri:**
   **Bot → Privileged Gateway Intents** altından **Server Members Intent** ve **Message Content Intent** seçeneklerini açın. Botu `bot` + `applications.commands` scope'ları ve **Administrator** yetkisiyle davet edin.

4. **Rol Sırası:**
   Botun rolünü `@Karantina` ve tüm yetkili/moderatör rollerinin **en üstüne** taşıyın.

5. **Başlat ve Kur:**
   ```bash
   npm start
   ```
   Bot açıldığında slash komutları otomatik kaydedilir. Ardından sunucuda `/kurulum` çalıştırarak `Vatan Guard` kategorisi, 6 log kanalı ve `@Karantina` rolünü oluşturun.

---

## Başlıca Komut Grupları

- `/kurulum` — Otomatik kategori, log kanalları, `@Karantina` rolü ve ilk yedek.
- `/whitelist` — `ekle`, `cikar`, `liste`, `bilgi`, `sifirla`
- `/blacklist` — `ekle`, `cikar`, `sorgula`, `liste`, `export`, `import`, `temizle`
- `/guard` — `durum`, `modul`, `rol-geri-ver`, `test-modu`
- `/guvenlik` — `risk`, `risk-sifirla`, `not-ekle`, `not-sil`, `tehdit-raporu`, `olaylar`, `tuzak-kur`, `tuzak-kapat`, `anti-nuke`, `alt-ayar`, `raid-ayar`, `ghost-ping`, `davet-takip`
- `/panic` — `ac`, `kapat` *(veya acil `!panic` / `!panic kapat`)*
- `/backup` — `al`, `liste`, `bilgi`, `karsilastir`, `yukle`, `sabitle`, `sil`, `oto-ayar`, `indir`, `butunluk`

---

## Lisans

Bu proje [MIT](LICENSE) lisansı ile lisanslanmıştır.
