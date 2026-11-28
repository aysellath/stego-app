# Steqanoqrafiya veb tətbiqi

Şəkil (PNG/JPG/BMP), səs (WAV) və video fayllarında mətn mesajını LSB üsulu ilə gizlədən və çıxaran Flask tətbiqi.

## Qurulum (VS Code terminalında)

```bash
python -m venv venv
venv\Scripts\activate        # Windows
# source venv/bin/activate   # Linux/macOS
pip install -r requirements.txt
python app.py
```

Brauzerdə aç: http://127.0.0.1:5000

## Necə işləyir

Gizlədilən məlumatın formatı: `STG1` (4 bayt) + mesaj uzunluğu (4 bayt) + mesaj (UTF-8).
Hər bit faylın bir baytının ən kiçik bitinə (LSB) yazılır.

| Növ   | Daşıyıcı                          | Nəticə |
|-------|-----------------------------------|--------|
| Şəkil | RGB piksel kanalları              | PNG    |
| Səs   | Hər nümunənin ən kiçik baytı      | WAV    |
| Video | Kadrların piksel kanalları        | AVI (FFV1, itkisiz) |

**Vacib:** nəticə faylları itkili formata (JPG, MP4/H.264, MP3) çevrilsə və ya
messencerlərdə göndərilərkən sıxılsa, mesaj itəcək. Video çıxışı səssizdir (OpenCV səsi köçürmür).

## Təhlükəsizlik

- Şifrələr `werkzeug` ilə hash-lənir (açıq mətn saxlanılmır)
- Secret key kodda deyil: `SECRET_KEY` mühit dəyişəni və ya avtomatik yaradılan `.secret_key`
- CSRF token, giriş cəhdlərinə limit, 50 MB yükləmə limiti
- Hər istifadəçinin ayrıca qovluğu; yükləmə yalnız giriş etmiş istifadəçi üçün və path traversal-dan qorunur
- Şablonlarda avtomatik escape (XSS qoruması), təhlükəsizlik başlıqları (CSP və s.)
- Debug rejimi yalnız `FLASK_DEBUG=1` olduqda

**Qeyd:** bu, tədris layihəsidir. LSB steqanoqrafiyası şifrələmə deyil: mesajı gizlədir, amma qorumur.
Həqiqətən məxfi məlumat üçün mesajı əvvəlcə şifrələyin.
