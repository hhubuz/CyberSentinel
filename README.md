<p align="center"><img src="cybersentinel/web/logo.png" width="150" alt="Hackers Hub"></p>

# CyberSentinel

**[O'rnatish va foydalanish qo'llanmasi](docs/QOLLANMA.md)** | [Lab mashqlari](docs/LAB.md)

Linux kompyuter va serverlar uchun hujumlarni aniqlash va bloklash tizimi. **Hackers Hub** jamoasidan.

CyberSentinel kiruvchi paketlar hamda SSH va veb-server jurnallarini kuzatadi, hujum belgisini topadi va xohlasangiz, manbani nftables orqali vaqtincha bloklaydi. Boshqaruv terminal konsoli yoki veb-panel orqali.

![Veb-panel](docs/panel.png)

## Nimalarni aniqlaydi

| Hujum | Misol | Avtomatik blok |
|---|---|---|
| Port skanerlash (TCP va UDP) | `nmap -sS`, `-sT`, `-sU` | ha |
| Yashirin skanerlash | `nmap -sX`, `-sN`, `-sF` | ha |
| Tuzoq portga urinish | siz tanlagan yopiq portlar | ha |
| SYN flood | `hping3 -S` | ha |
| Ping flood | `ping -f` | ha |
| SSH parol terish | `hydra` | ha |
| SQL injection, XSS, path traversal va boshqalar | Nginx/Apache jurnali | ha |
| Veb-skanerlash | `gobuster`, `nikto` | ha |
| Xatolardan keyin muvaffaqiyatli SSH kirish | parol topilgan bo'lishi mumkin | faqat ogohlantiradi |
| ARP spoofing | shlyuz MAC manzili almashishi | faqat ogohlantiradi |
| Ko'p manbali SYN flood | soxta manzillar | faqat ogohlantiradi |

## O'rnatish

Talablar: Linux, Python 3.9+, nftables. Tashqi Python kutubxonasi kerak emas.

```bash
git clone https://github.com/hhubuz/CyberSentinel.git
cd CyberSentinel
sudo bash install.sh
```

O'rnatuvchi dasturni xizmat sifatida ishga tushiradi. Boshida **kuzatish** rejimi yoqilgan: hujumlar ko'rsatiladi, lekin hech kim bloklanmaydi.

```bash
sudo cybersentinel console    # terminal konsoli
sudo cybersentinel panel      # veb-panel havolasi
```

Konsol ichida `help` yozsangiz, barcha buyruqlar chiqadi. Git'siz yuklab olish: **Code > Download ZIP**. Bosqichma-bosqich tushuntirish: [docs/QOLLANMA.md](docs/QOLLANMA.md).

Systemd bo'lmasa: `sudo cybersentinel run`.

## Himoyani yoqish

1. O'zingizning manzilingizni ishonchli ro'yxatga qo'shing: `allow add <IP>`
2. Bir-ikki kun kuzatish rejimida ishlating va `events` ro'yxatida begunoh manbalar yo'qligini tekshiring.
3. `/etc/cybersentinel/cybersentinel.conf` faylida `mode = protect` deb yozing.
4. `sudo cybersentinel check && sudo systemctl restart cybersentinel`

Vaqtincha sinash uchun konsolda `mode protect` deb yozish yetarli.

## Konsol

```
sentinel > status
sentinel > events 20 PORT_SCAN
sentinel > info 203.0.113.7
sentinel > block 203.0.113.7 1h
sentinel > unblock 203.0.113.7
sentinel > limit port_scan 10/10
sentinel > watch
```

Eng kerakli buyruqlar yuqorida. To'liq ro'yxat konsolda `help`, misollari bilan [qo'llanmada](docs/QOLLANMA.md#6-barcha-konsol-buyruqlari).

Bitta buyruqni konsolga kirmasdan bajarish: `sudo cybersentinel exec blocked`

## Laboratoriyada sinash

Ikkita kompyuter bilan sinash tartibi: [docs/LAB.md](docs/LAB.md).

Bitta kompyuterda, ajratilgan tarmoq ichida avtomatik sinov:

```bash
sudo apt install nmap hping3 hydra openssh-server iputils-ping curl
sudo bash tests/lab.sh
```

## Sozlamalar

Fayl: `/etc/cybersentinel/cybersentinel.conf`, har bir qator izohlangan.

- **Veb-server:** `[web]` bo'limida `logs = /var/log/nginx/access.log`. Sayt Cloudflare yoki boshqa proksi ortida bo'lsa, avval jurnalga mijozning haqiqiy IP manzili yozilishini sozlang, aks holda proksi bloklanib qoladi.
- **Telegram xabarlari:** `[telegram]` bo'limida o'z botingiz `token` va `chat_id` qiymatlari. Xabarda qurilma nomi va manba IP manzili bo'ladi.
- **Panelga masofadan kirish:** panel faqat `127.0.0.1` da ochiladi. SSH tunnel ishlating: `ssh -L 8765:127.0.0.1:8765 user@server`

## Xavfsizlik va maxfiylik

- Dastur hech qayerga ma'lumot yubormaydi. Yagona istisno: siz o'zingiz sozlagan Telegram bot.
- Shlyuz, DNS server, o'z manzilingiz va ishonchli ro'yxat hech qachon bloklanmaydi.
- Bloklar alohida `inet cybersentinel` jadvalida turadi, mavjud firewall qoidalariga tegilmaydi. Dastur to'xtaganda jadval o'chadi, tugamagan bloklar qayta ishga tushganda tiklanadi.
- Konsol faqat o'z buyruqlarini biladi, tizim shell'iga chiqmaydi.

## Cheklovlar

- Bu antivirus emas va yangilanishlar, kuchli parollar hamda SSH kalitlari o'rnini bosmaydi.
- Juda sekin skanerlash (`nmap -T1`) va ACK skanerlash (`nmap -sA`) aniqlanmaydi.
- Internet kanalini to'ldiradigan yirik DDoS'ni kompyuterning o'zida to'xtatib bo'lmaydi, buning uchun provayder himoyasi kerak.
- Hujumchi soxta manba manzili ishlatishi mumkin. Muhim manzillarni oldindan ishonchli ro'yxatga qo'shing.

## O'chirish

```bash
sudo bash uninstall.sh            # sozlamalar saqlanadi
sudo bash uninstall.sh --purge    # hammasi o'chadi
```

## Mas'uliyat

Sinov hujumlarini faqat o'zingizga tegishli yoki yozma ruxsat olingan tarmoqda bajaring. Dastur "borligicha" taqdim etiladi, kafolat berilmaydi.

## Aloqa

Telegram: [@hhubuz](https://t.me/hhubuz) | Instagram: [@hhub.uz](https://www.instagram.com/hhub.uz)

Litsenziya: [MIT](LICENSE)
