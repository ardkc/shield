# shield — Yerel Context Leak Firewall

Geliştiricilerin ve güvenlik araştırmacılarının AI araçlarına (ChatGPT, Claude, Gemini vb.) log, config, nmap/burp çıktısı veya hata metni gönderirken hassas verilerini sızdırmamasını sağlayan **sıfır bağımlılıklı, deterministik ve tersine çevrilebilir** bir CLI aracı.

Tamamen Python standart kütüphanesiyle çalışır; hiçbir veri dışarı gönderilmez.

---

## Önce → Maskelenmiş (AI'a giden) → Geri Çözülmüş (yerel)

**1. Önce (gerçek log / HTTP çıktısı):**
```text
GET /api/v1/profile HTTP/1.1
Host: api.example.com
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
Cookie: session=abc123; theme=dark
Kaynak IP: 203.0.113.10 (tekrar: 203.0.113.10), yerel: 127.0.0.1
Bildirim: admin@example.com
```

**2. Maskelenmiş (`shield mask` sonrası — AI'a güvenle yapıştırılan):**
```text
GET /api/v1/profile HTTP/1.1
Host: api.example.com
Authorization: Bearer <AUTH_1>
Cookie: <COOKIE_1>
Kaynak IP: <IP_1> (tekrar: <IP_1>), yerel: 127.0.0.1
Bildirim: <EMAIL_1>
```

**3. Geri Çözülmüş (`shield unmask` sonrası — AI cevabı yerelinizde açılır):**
```text
İncelediğimde 203.0.113.10 adresinden gelen isteklerde admin@example.com
hesabının Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
başlığıyla 401 aldığını görüyorum.
```

---

## Kurulum (Opsiyonel)

Sıfır dış bağımlılıkla yerel olarak kurup her klasörden doğrudan `shield` komutuyla çalıştırabilirsiniz:

```bash
pip install -e .
```

Kurmadan da doğrudan `python -m shield` şeklinde çalışır.

## Kullanım

Python 3.9+:

### Pano (`--clip`) ile (önerilen günlük akış)
```bash
# Kopyaladığınız log/çıktıyı maskeleyip tekrar panoya yazar
shield mask --clip

# AI'dan kopyaladığınız cevabı yerelinizde geri çözüp panoya yazar
shield unmask --clip

# İşiniz bitince eşleşme dosyasını siler
shield clear
```
> Windows'ta PowerShell (`Get-Clipboard`/`Set-Clipboard`), macOS'ta `pbpaste`/`pbcopy`, Linux'ta `wl-clipboard`, `xclip` veya `xsel` kullanılır. `--clip` bayrağı `-i` veya `-o` ile birlikte kullanılmaz.

### Dosya ile
```bash
# Maskele (.shield_map.json dosyasını yerel olarak oluşturur/günceller)
python -m shield mask -i log.txt -o masked.txt

# AI'dan dönen cevabı geri çöz
python -m shield unmask -i ai_reply.txt -o restored.txt

# İşin bitince yerel eşleşme dosyasını sil
python -m shield clear
```

### `stdin` / `stdout` (pipe) ile
```bash
python -m shield mask < log.txt > masked.txt
python -m shield unmask < ai_reply.txt > restored.txt
```

### Özel eşleşme dosyası yolu
```bash
python -m shield mask -i log.txt --map /tmp/oturum.shield_map.json
python -m shield unmask -i ai_reply.txt --map /tmp/oturum.shield_map.json
python -m shield clear --map /tmp/oturum.shield_map.json
```

---

## Desteklenen Veri Tipleri (v1)

Kurallar en spesifikten en genele şu öncelik sırasıyla uygulanır:

| Kural | Örnek | Çıktı |
|---|---|---|
| `Authorization` / `Proxy-Authorization` | `Authorization: Bearer ...` | `Authorization: Bearer <AUTH_1>` |
| `Cookie` / `Set-Cookie` | `Cookie: session=...` | `Cookie: <COOKIE_1>` |
| `JWT` | `eyJ... . ... . ...` | `<JWT_1>` |
| Bilinen API key / token önekleri | `sk-...`, `sk-ant-...`, `ghp_...`, `AKIA...`, `AIza...`, `xoxb-...`, `sk_live_...` | `<TOKEN_1>` |
| E-posta | `admin@example.com` | `<EMAIL_1>` |
| IPv4 / IPv6 | `203.0.113.10`, `2001:db8::1` | `<IP_1>`, `<IP_2>` |

- IPv4 ve IPv6 eşleşmeleri Python'ın yerleşik `ipaddress` modülüyle doğrulanır; geçersiz sayılar atlanır.
- Loopback (`127.0.0.1`, `::1`) ve belirtilmemiş adresler (`0.0.0.0`, `::`) yerel debug bağlamını bozmamak için maskelenmez.
- Aynı gerçek değer metin içinde kaç kez geçerse geçsin her zaman aynı etiketi alır.
- `unmask` komutu `<IP_1>` ile `<IP_10>` çakışmalarını önlemek için uzundan kısaya tek geçişli regex kullanır.

---

## Güvenlik Modeli ve Bilinen Sınırlar

- **Sıfır LLM / sıfır ağ trafiği:** Araç tamamen yerel ve deterministik regex kurallarıyla çalışır.
- **Atomik yerel depolama:** Eşleşme dosyası (`.shield_map.json`) hedef klasörde oluşturulan geçici dosyaya yazılıp `fsync` + `os.replace` ile atomik olarak güncellenir; hata halinde geçici dosya silinir.
- **Dosya izinleri:** POSIX sistemlerde (Linux/macOS) eşleşme dosyası `0o600` (yalnızca sahibi okuyup yazabilir) izniyle kaydedilir.
- **Git koruması:** `.gitignore` varsayılan olarak `.shield_map.json` ve `*.shield_map.json` dosyalarını hariç tutar.
- **Bilinçli saklama:** AI ile birden fazla tur konuşabilmek için `unmask` eşleşme dosyasını otomatik silmez. İşiniz bitince `python -m shield clear` çalıştırın.
- **Bilinen sınırlar:**
  - Eşleşme dosyası diskte düz JSON olarak saklanır (v1'de şifreleme yoktur).
  - Regex tabanlıdır; bilinmeyen özel formatlı parolaları, serbest metin içindeki şirket/proje sırlarını veya özel domain/hostname'leri kaçırabilir. Göndermeden önce maskelenmiş çıktıyı gözle kontrol etmeniz önerilir.
  - Windows'ta dosya izinleri POSIX `chmod(0o600)` gibi davranmaz; klasör erişimini işletim sistemi hesabınız belirler.

---

## Testleri Çalıştırma

```bash
python -m unittest discover -s tests -v
```
