"""Telegram orqali ogohlantirish (ixtiyoriy)."""

import json
import queue
import threading
import urllib.error
import urllib.request

API = "https://api.telegram.org"


class Telegram:
    def __init__(self, token, chat):
        self.token, self.chat = token, chat
        self.queue = queue.Queue(maxsize=100)
        self.error = ""

    def start(self, stop):
        threading.Thread(target=self._loop, args=(stop,), daemon=True).start()

    def push(self, text):
        try:
            self.queue.put_nowait(text)
        except queue.Full:
            pass

    def send(self, text):
        body = json.dumps({"chat_id": self.chat, "text": text, "disable_web_page_preview": True}).encode()
        request = urllib.request.Request(
            f"{API}/bot{self.token}/sendMessage", body, {"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                response.read()
            self.error = ""
        except urllib.error.HTTPError as exc:
            self.error = f"Telegram {exc.code}: token yoki chat_id ni tekshiring"
        except (OSError, ValueError):
            # Xato matnida token bo'lishi mumkin, shuning uchun u chiqarilmaydi.
            self.error = "Telegram serveriga ulanib bo'lmadi"

    def _loop(self, stop):
        while not stop.is_set():
            try:
                lines = [self.queue.get(timeout=1)]
            except queue.Empty:
                continue
            while len(lines) < 10 and not self.queue.empty():
                lines.append(self.queue.get_nowait())
            self.send("\n\n".join(lines))
            stop.wait(3)
