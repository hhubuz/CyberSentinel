# Foydalanish qo'llanmasi

Bu qo'llanma CyberSentinel'ni birinchi marta o'rnatayotganlar uchun. Buyruqlarni tartib bilan bajaring.

## 1. Yuklab olish

Kerak: Linux (Kali, Ubuntu, Debian, Fedora, Arch) va `sudo` huquqi. Windows va macOS qo'llab-quvvatlanmaydi, lekin virtual mashinadagi Linux'da ishlatsa bo'ladi.

**Git orqali (tavsiya etiladi):**

```bash
sudo apt update && sudo apt install -y git
git clone https://github.com/hhubuz/CyberSentinel.git
cd CyberSentinel
```

**ZIP orqali:** repo sahifasida yashil **Code** tugmasi, keyin **Download ZIP**. So'ng:

```bash
cd ~/Downloads
unzip CyberSentinel-main.zip
cd CyberSentinel-main
```

## 2. O'rnatish

```bash
sudo bash install.sh
```

Yetishmagan paketlar (python3, nftables, iproute2) avtomatik o'rnatiladi. Oxirida "CyberSentinel o'rnatildi va ishga tushdi" yozuvi chiqadi. Tekshirish:

```bash
sudo cybersentinel exec status
```

"Paket sensori: ishlayapti" yozuvi bo'lsa, hammasi joyida. Kompyuter qayta yonganda dastur o'zi ishga tushadi.

## 3. Konsol

```bash
sudo cybersentinel console
```

`help` barcha buyruqlarni, `help block` bitta buyruqni misoli bilan ko'rsatadi. Tab tugmasi buyruqni to'ldiradi, `exit` konsoldan chiqaradi, himoya esa ishlayveradi.

## 4. Veb-panel

```bash
sudo cybersentinel panel
```

Chiqqan havolani shu kompyuterning brauzerida **to'liq** oching: `#` dan keyingi qism kirish kaliti, uni hech kimga bermang. Panel pastidagi konsolda ham `help` ishlaydi.

## 5. Himoyani yoqish

O'rnatilgandan keyin dastur faqat kuzatadi. Avval o'zingiz ulanadigan kompyuterni ishonchli qiling, keyin himoyani yoqing:

```
sentinel > allow add 192.0.2.10
sentinel > mode protect
```

`192.0.2.10` o'rniga o'z manzilingizni yozing. Himoya qayta ishga tushgandan keyin ham yoqiq qolishi uchun:

```bash
sudo nano /etc/cybersentinel/cybersentinel.conf      # mode = protect
sudo cybersentinel check
sudo systemctl restart cybersentinel
```

## 6. Barcha konsol buyruqlari

| Buyruq | Vazifasi | Misol |
|---|---|---|
| `status` | Umumiy holat, sensorlar va xatolar | `status` |
| `events [soni] [IP\|KOD]` | So'nggi hodisalar | `events 20 PORT_SCAN` |
| `top` | So'nggi 24 soatdagi eng faol manbalar | `top` |
| `info <IP>` | Bitta manzil haqida to'liq ma'lumot | `info 203.0.113.7` |
| `kinds` | Hujum turlari va ularning kodlari | `kinds` |
| `export [json\|csv]` | Hodisalarni faylga saqlash | `export csv` |
| `blocked` | Hozir bloklangan manzillar | `blocked` |
| `block <IP> [vaqt]` | Manzilni qo'lda bloklash (vaqt: 90, 10m, 2h, 1d) | `block 203.0.113.7 1h` |
| `unblock <IP\|all>` | Bitta yoki hamma manzilni blokdan chiqarish | `unblock 203.0.113.7` |
| `allow` | Ishonchli manzillar ro'yxati | `allow` |
| `allow add <IP\|tarmoq>` | Ishonchli ro'yxatga qo'shish, u hech qachon bloklanmaydi | `allow add 192.0.2.0/24` |
| `allow del <IP\|tarmoq>` | Ishonchli ro'yxatdan o'chirish | `allow del 192.0.2.0/24` |
| `mode` | Hozirgi rejim | `mode` |
| `mode protect` | Hujumchini avtomatik bloklash | `mode protect` |
| `mode monitor` | Faqat kuzatish, bloklamaslik | `mode monitor` |
| `limits` | Aniqlash chegaralari | `limits` |
| `limit <nomi> <soni/soniya>` | Chegarani o'zgartirish | `limit port_scan 10/10` |
| `version` | Dastur versiyasi | `version` |
| `help [buyruq]` | Barcha buyruqlar yoki bittasi haqida | `help block` |
| `clear` | Ekranni tozalash | `clear` |
| `watch` | Hodisalarni jonli kuzatish, Ctrl+C to'xtatadi | `watch` |
| `mask` | IP manzillarni yashirish yoki ko'rsatish (video uchun) | `mask` |
| `exit` | Konsoldan chiqish, himoya ishlashda davom etadi | `exit` |

Vaqt birliklari: `90` (soniya), `10m` (daqiqa), `2h` (soat), `1d` (kun).

## 7. Linux terminalidagi buyruqlar

| Buyruq | Vazifasi |
|---|---|
| `sudo cybersentinel console` | Terminal konsolini ochish (--mask: IP'lar yashirin) |
| `sudo cybersentinel panel` | Veb-panel havolasini olish |
| `sudo cybersentinel exec <buyruq>` | Konsolga kirmasdan bitta buyruq bajarish |
| `sudo cybersentinel check` | Sozlamalar faylini tekshirish |
| `sudo cybersentinel run` | Xizmatsiz, qo'lda ishga tushirish |
| `sudo systemctl start\|stop\|restart cybersentinel` | Xizmatni boshqarish |
| `cybersentinel help` | Shu ro'yxat |

## 8. Yangilash va o'chirish

```bash
cd CyberSentinel
git pull
sudo bash install.sh        # sozlamalaringiz saqlanib qoladi
```

```bash
sudo bash uninstall.sh            # dasturni o'chirish
sudo bash uninstall.sh --purge    # sozlama va hodisalarni ham o'chirish
```

## 9. Tez-tez uchraydigan muammolar

| Muammo | Yechim |
|---|---|
| "CyberSentinel ishlamayapti" | `sudo systemctl start cybersentinel`, sababi: `sudo journalctl -u cybersentinel -n 30` |
| "cybersentinel: command not found" | `git pull && sudo bash install.sh` (1.0.1 versiyada tuzatilgan) |
| "Root huquqi kerak" | buyruq oldiga `sudo` yozing |
| Sozlamadan keyin ishga tushmayapti | `sudo cybersentinel check` xatoni ko'rsatadi |
| Panel "Kalit noto'g'ri" deyapti | havolani qayta oling: `sudo cybersentinel panel` |
| Hujum ko'rinyapti, lekin bloklanmayapti | `mode` buyrug'i `protect` ko'rsatishi kerak, "Holat" ustuni sababni yozadi |
| Kerakli odam bloklandi | `unblock <IP>`, keyin `allow add <IP>` |
| O'zingizni bloklab qo'ydingiz | 10 daqiqa kuting yoki kompyuterning o'zidan `sudo cybersentinel exec unblock all` |

Labda sinash mashqlari: [LAB.md](LAB.md). Savollar: [@hhubuz](https://t.me/hhubuz)
