"""
client.py - לקוח TCP עם הצפנה מקצה לקצה ואימות משתמש
תהליך החיבור:
  1. Handshake  — קבלת RSA ציבורי, יצירת AES session key, שליחתו מוצפן ב-RSA
  2. Login      — שליחת שם משתמש וסיסמה (מוצפן ב-AES)
  3. פעולות     — כל הודעה מוצפנת AES-GCM בשני הכיוונים
"""

from __future__ import annotations

import socket
import json
import threading
import os
import logging
from filescanner import FileScanner
from virusScan import VirusScan
from rootkitDetector import RootkitDetector
from encryption import EncryptionManager
from config import CLIENT_DEFAULT_HOST, CLIENT_DEFAULT_PORT, VT_API_KEY as CONFIG_API_KEY, MAX_PACKET_MB

logging.basicConfig(level=logging.INFO, format="[%(levelname)s] %(message)s")

# API KEY נטען ממשתנה סביבה — אין לשמור מפתחות בקוד!
# API Key: מ-config.py או ממשתנה סביבה
API_KEY = CONFIG_API_KEY or os.getenv("VT_API_KEY", "")

MAX_PACKET = MAX_PACKET_MB * 1024 * 1024


class ScanClient:
    """
    לקוח סריקה המתחבר לשרת עם הצפנה מקצה לקצה ואימות משתמש.
    שימוש:
        client = ScanClient()
        client.connect()
        client.login("username", "password")
        client.full_scan("/path/to/folder")
        client.disconnect()
    """

    def __init__(self, host: str = CLIENT_DEFAULT_HOST, port: int = CLIENT_DEFAULT_PORT):
        """
        :param host: כתובת השרת
        :param port: פורט השרת
        """
        self.host             = host
        self.port             = port
        self.sock             = None
        self.session_key      = None   # AES key מוצפן לשני הכיוונים
        self._lock            = threading.Lock()
        self.virus_scanner    = VirusScan(API_KEY)
        self.rootkit_detector = RootkitDetector()
        self.logged_in        = False
        self.role             = None

    # ─── חיבור ─────────────────────────────────────────────────────

    def connect(self):
        """
        התחברות לשרת וביצוע handshake (חילוף AES session key)
        """
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.settimeout(15)
        self.sock.connect((self.host, self.port))
        print(f"[CLIENT] ✅ מחובר לשרת {self.host}:{self.port}")
        self._handshake()

    def _handshake(self):
        """
        Handshake: קבלת RSA ציבורי → יצירת AES session key → שליחתו מוצפן
        לאחר Handshake: כל התקשורת מוצפנת AES-GCM בשני הכיוונים
        """
        # קבלת מפתח RSA ציבורי
        size_data = self._recv_raw_bytes(4)
        size      = int.from_bytes(size_data, "big")
        pem       = self._recv_raw_bytes(size)
        pub_key   = EncryptionManager.load_public_key(pem)

        # יצירת session key AES-256 אקראי
        self.session_key = EncryptionManager.generate_session_key()

        # שליחת session key מוצפן ב-RSA
        enc_key = EncryptionManager.encrypt_session_key(self.session_key, pub_key)
        self.sock.sendall(len(enc_key).to_bytes(4, "big") + enc_key)
        print("[CLIENT] 🔑 Handshake הושלם — ערוץ מוצפן AES-256-GCM ✓")

    def disconnect(self):
        """סגירת החיבור לשרת"""
        if self.sock:
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock       = None
            self.logged_in  = False
            print("[CLIENT] 🔴 מנותק")

    # ─── תקשורת AES מוצפנת ────────────────────────────────────────

    def _recv_raw_bytes(self, n: int) -> bytes:
        """
        קריאת בדיוק n bytes מה-socket
        :param n: מספר bytes לקריאה
        :return: bytes שנקראו
        :raises ConnectionError: בניתוק
        """
        data = b""
        while len(data) < n:
            chunk = self.sock.recv(min(4096, n - len(data)))
            if not chunk:
                raise ConnectionError("חיבור נסגר")
            data += chunk
        return data

    def _send(self, data: dict) -> dict | None:
        """
        הצפנת הבקשה ב-AES-GCM ושליחה + קבלת תגובה מוצפנת
        :param data: dict עם הבקשה
        :return: dict עם תגובת השרת, או None בשגיאה
        """
        with self._lock:
            try:
                msg       = json.dumps(data, ensure_ascii=False)
                encrypted = EncryptionManager.aes_encrypt(self.session_key, msg)
                self.sock.sendall(len(encrypted).to_bytes(4, "big") + encrypted)

                # קבלת תגובה מוצפנת
                size = int.from_bytes(self._recv_raw_bytes(4), "big")
                if size > MAX_PACKET:
                    raise ValueError(f"Packet גדול מדי: {size}")
                enc_resp = self._recv_raw_bytes(size)
                resp_str = EncryptionManager.aes_decrypt(self.session_key, enc_resp)
                return json.loads(resp_str)
            except Exception as e:
                logging.error(f"שגיאת תקשורת: {e}")
                return None

    # ─── אימות ────────────────────────────────────────────────────

    def login(self, username: str, password: str) -> bool:
        """
        אימות מול השרת — חובה לפני כל פעולה אחרת
        :param username: שם המשתמש
        :param password: הסיסמה
        :return: True אם Login הצליח
        """
        resp = self._send({
            "action":   "login",
            "username": username,
            "password": password,
        })
        if resp and resp.get("success"):
            self.logged_in = True
            self.role      = resp.get("role")
            print(f"[CLIENT] ✅ {resp['message']}")
            return True
        else:
            msg = resp.get("message", "Login נכשל") if resp else "אין תגובה מהשרת"
            print(f"[CLIENT] ❌ {msg}")
            return False

    def register(self, username: str, password: str, role: str = "user") -> tuple[bool, str]:
        """
        הרשמת משתמש חדש מול השרת.
        ההרשמה נשלחת דרך הערוץ המוצפן לאחר Handshake, ונשמרת ב-users.db בצד השרת.
        :param username: שם משתמש חדש
        :param password: סיסמה חדשה
        :param role: admin / user
        :return: (success, message)

        תהליך העבודה:
        1. הלקוח מתחבר לשרת ומבצע Handshake.
        2. נוצר מפתח AES זמני, וכל ההודעות הבאות מוצפנות.
        3. הלקוח שולח action=register עם פרטי המשתמש.
        4. השרת בודק אם שם המשתמש כבר קיים ושומר אותו רק אם הוא חדש.
        5. לאחר הרשמה צריך לבצע login רגיל כדי להתחיל לעבוד במערכת.
        """
        resp = self._send({
            "action": "register",
            "username": username,
            "password": password,
            "role": role,
        })
        if not resp:
            return False, "אין תגובה מהשרת"
        return bool(resp.get("success")), resp.get("message", "")

    # ─── סריקה ────────────────────────────────────────────────────

    def full_scan(self, scan_path: str, hash_type: str = "md5") -> list:
        """
        סריקה מלאה של תיקייה + שליחת תוצאות לשרת
        :param scan_path: נתיב התיקייה לסריקה
        :param hash_type: "md5" או "sha256"
        :return: רשימת תוצאות
        """
        print(f"\n[CLIENT] 🔍 סריקה: {scan_path}")
        scanner = FileScanner(scan_path, hash_type)
        files   = scanner.scan_all()
        print(f"[CLIENT] נמצאו {len(files)} קבצים")

        cached = self.lookup_hashes([f.get("hash") for f in files]) if self.logged_in else {}
        results = []
        for f in files:
            result = dict(f)
            old = cached.get(f.get("hash"))
            if old:
                result["risk_level"] = old.get("risk_level", "UNKNOWN")
                result["icon"]       = "↻"
                result["malicious"]  = int(old.get("malicious", 0))
                result["rootkit"]    = int(old.get("rootkit", 0))
                result["cached"]     = True
            else:
                vt_stats     = self.virus_scanner.get_virus_total_score(f["hash"])
                risk, icon   = self.virus_scanner.get_risk_level(vt_stats or {})
                result["risk_level"] = risk
                result["icon"]       = icon
                result["malicious"]  = (vt_stats or {}).get("malicious", 0)
                is_rootkit           = self.rootkit_detector.scan_file(f["path"])
                result["rootkit"]    = 1 if is_rootkit else 0
                result["cached"]     = False
                if is_rootkit and risk == "CLEAN":
                    result["risk_level"] = "MEDIUM"
            print(f"  {result['icon']} {f['name']:30s} | {result['risk_level']}"
                  + (" | ⚠ROOTKIT" if result.get("rootkit") else "")
                  + (" | cached" if result.get("cached") else ""))
            results.append(result)

        if self.logged_in:
            resp = self._send({
                "action":    "submit_results",
                "scan_path": scan_path,
                "results":   results,
            })
            if resp:
                print(f"\n[CLIENT] שרת: {resp.get('message', '')}")

        return results

    # ─── שאילתות ──────────────────────────────────────────────────

    def get_threats(self) -> list:
        """שליפת איומים מהשרת"""
        resp = self._send({"action": "get_threats"})
        return resp.get("threats", []) if resp else []

    def get_all_results(self) -> list:
        """שליפת כל תוצאות הסריקה מהשרת"""
        resp = self._send({"action": "get_results"})
        return resp.get("results", []) if resp else []

    def lookup_hashes(self, hashes: list) -> dict:
        """בדיקת Hashים שכבר נסרקו ונשמרו בשרת."""
        resp = self._send({"action": "lookup_hashes", "hashes": hashes})
        return resp.get("cache", {}) if resp else {}

    def get_clients(self) -> list:
        """שליפת רשימת הלקוחות הרשומים (admin בלבד)"""
        resp = self._send({"action": "get_clients"})
        return resp.get("clients", []) if resp else []

    def ping(self) -> bool:
        """בדיקת חיבור לשרת"""
        resp = self._send({"action": "ping"})
        return bool(resp and resp.get("message") == "pong")


def main():
    """הרצת הלקוח בצורה טקסטואלית (ללא GUI)"""
    client = ScanClient()
    try:
        client.connect()
        username = input("שם משתמש: ").strip()
        password = input("סיסמה: ").strip()
        if not client.login(username, password):
            return

        path      = input("\nנתיב לסריקה: ").strip()
        hash_type = input("סוג Hash (md5 / sha256): ").strip() or "md5"
        client.full_scan(path, hash_type)

        threats = client.get_threats()
        if threats:
            print(f"\n⚠️  {len(threats)} איומים:")
            for t in threats:
                print(f"  ☠️  {t['file_name']} — {t['risk_level']}")
        else:
            print("\n✅ לא נמצאו איומים")
    finally:
        client.disconnect()


if __name__ == "__main__":
    main()
