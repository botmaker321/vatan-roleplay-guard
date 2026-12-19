# Güvenlik Politikası

## Gizli Bilgilerin Korunması

Bu repoya **kesinlikle** aşağıdaki dosya ve bilgiler yüklenmemelidir:

- `.env` dosyası veya gerçek `TOKEN`, `CLIENT_ID`, `GUILD_ID`, `OWNER_IDS`, `WEBHOOK_LOG_URL`, `BACKUP_SECRET` değerleri
- `data/` klasörü ve `*.sqlite` veritabanı dosyaları (üye rolleri, jail ve blacklist kayıtları içerir)
- `backups/` klasörü ve `*.json` / `*.enc.json` yedek dosyaları

`.gitignore` bu dosyaların tamamını otomatik olarak hariç tutar.

## Sızıntı Durumunda Yapılması Gerekenler

1. Discord Developer Portal → **Bot → Reset Token** ile bot tokenini anında yenileyin.
2. Sızan Webhook URL'sini Discord kanal ayarlarından silip yenisini oluşturun.
3. `BACKUP_SECRET` sızdıysa yeni bir anahtar oluşturun ve eski yedekleri güvenli şekilde yenileyin.
4. Gizli bilgi içeren commit varsa Git geçmişinden temizleyin (`git filter-repo` veya yeni temiz commit geçmişi).
