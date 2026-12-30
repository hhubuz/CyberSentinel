# Laboratoriya qo'llanmasi

Kerak bo'ladi: bitta tarmoqdagi ikkita kompyuter yoki virtual mashina. Birida CyberSentinel (himoyachi), ikkinchisida Kali Linux (hujumchi). Faqat o'zingizning tarmog'ingizda ishlang.

Quyida `HIMOYACHI` o'rniga himoyachining IP manzilini yozing (`ip -br addr`).

## 1. Tayyorlash

Himoyachida:

```bash
sudo cybersentinel console
```

```
sentinel > mode protect
sentinel > allow
sentinel > watch
```

Hujumchi manzili ishonchli ro'yxatda bo'lmasligi kerak. Virtual mashinalarda tarmoqni "Bridged" yoki "Host-only" qiling: "NAT" rejimida manba manzili shlyuzniki bo'lib ko'rinadi va bloklanmaydi.

## 2. Hujumlar

| Mashq | Hujumchida | Kutilgan natija |
|---|---|---|
| Port skanerlash | `sudo nmap -sS -Pn HIMOYACHI` | Port skanerlash |
| Yashirin skanerlash | `sudo nmap -sX -Pn HIMOYACHI` | Yashirin skanerlash |
| Ping flood | `sudo ping -f -c 500 HIMOYACHI` | Ping flood |
| SYN flood | `sudo hping3 -S -p 80 -i u500 -c 2000 HIMOYACHI` | SYN flood |
| SSH parol terish | `hydra -l test -P parollar.txt ssh://HIMOYACHI` | SSH parol terish |

SSH mashqi uchun himoyachida SSH server yoqilgan bo'lsin. `parollar.txt` ga 10 ta soxta parol yozing.

Har bir mashqdan keyin manbani blokdan chiqaring:

```
sentinel > unblock all
```

## 3. Blokni tekshirish

Hujumchida `ping HIMOYACHI` javobsiz qoladi. Himoyachida:

```
sentinel > blocked
sentinel > status
```

"To'xtatilgan" soni o'sib borishi kerak.

## 4. Sezgirlik

Oddiy tezlikdagi ping ham aniqlansin desangiz, sozlamalarda `profile = lab` qiling yoki vaqtincha:

```
sentinel > limit icmp_flood 4/10
```

## 5. Muhokama uchun savollar

1. `nmap -T1` nega aniqlanmaydi? Chegarani qanday o'zgartirsa bo'ladi va bu qanday yolg'on signallarga olib keladi?
2. Nega shlyuz manzilini bloklash xavfli?
3. Manba manzili soxta bo'lsa, avtomatik bloklash kimga zarar qiladi?

## Muammolar

- **Hodisa ko'rinmayapti:** `status` da "Paket sensori: ishlayapti" yozuvi va "Bizning manzil" to'g'riligini tekshiring.
- **Hodisa bor, blok yo'q:** "Holat" ustuni sababini ko'rsatadi: kuzatildi, ishonchli manzil yoki bloklanmadi.
- **Xizmat ishga tushmayapti:** `sudo cybersentinel check` va `sudo journalctl -u cybersentinel -n 30`
