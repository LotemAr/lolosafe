"""
auth.py - מחלקת אימות משתמשים (Authentication)
מנהלת הרשמה, התחברות ואחסון סיסמאות מוצפנות עם bcrypt-style (PBKDF2+salt).

שלושה תפקידים במערכת:
  - admin  : גישה מלאה — צפייה בכל התוצאות, ניהול לקוחות
  - user   : סריקה ושליחת תוצאות
  - viewer : צפייה בתוצאות בלבד (ללא סריקה)
"""

from __future__ import annotations

import hashlib
import os
import sqlite3
import threading


ROLES = {"admin", "user", "viewer"}


class AuthManager:
    """
    ניהול משתמשים, סיסמאות ותפקידים.
    סיסמאות נשמרות כ-PBKDF2-HMAC-SHA256 עם salt אקראי — לעולם לא בטקסט גלוי.

    users.db הוא מסד הנתונים שאחראי לכך שהמערכת "זוכרת" משתמשים:
    לאחר הרשמה מוצלחת המשתמש נשמר בטבלת users, ולכן ניתן להתחבר איתו גם
    אחרי שסוגרים ופותחים מחדש את השרת או את הממשק.

    username מוגדר כמפתח ראשי (PRIMARY KEY), ולכן SQLite לא מאפשר ליצור
    שני משתמשים עם אותו שם. המתודה register מחזירה False אם השם כבר קיים.
    """

    def __init__(self, db_path: str = "users.db"):
        """
        אתחול מנהל האימות ויצירת מסד נתונים
        :param db_path: נתיב קובץ SQLite למשתמשים
        """
        self.db_path = db_path
        self.lock    = threading.Lock()
        self._init_db()
        self._create_default_admin()

    def _connect(self):
        """חיבור ל-SQLite"""
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self):
        """יצירת טבלת משתמשים"""
        with self.lock:
            conn = self._connect()
            conn.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    username   TEXT PRIMARY KEY,
                    salt       TEXT NOT NULL,
                    hash       TEXT NOT NULL,
                    role       TEXT NOT NULL DEFAULT 'user',
                    created_at TEXT
                )""")
            conn.commit()
            conn.close()

    def _hash_password(self, password: str, salt: bytes = None) -> tuple:
        """
        הצפנת סיסמה עם PBKDF2-HMAC-SHA256 + salt אקראי
        :param password: הסיסמה בטקסט גלוי
        :param salt: salt קיים (לאימות) או None ליצירת salt חדש
        :return: (salt_hex, hash_hex)
        """
        if salt is None:
            salt = os.urandom(32)
        key = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            iterations=260_000   # OWASP recommended 2023
        )
        return salt.hex(), key.hex()

    def _create_default_admin(self):
        """יצירת מנהל ברירת מחדל אם אין עדיין אף משתמש"""
        with self.lock:
            conn = self._connect()
            count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            conn.close()
        if count == 0:
            self.register("admin", "Admin@1234", "admin")
            print("[AUTH] ✅ נוצר מנהל ברירת מחדל: admin / Admin@1234")
            print("[AUTH] ⚠  שנה את הסיסמה לאחר ההתחברות הראשונה!")

    def register(self, username: str, password: str, role: str = "user") -> bool:
        """
        הרשמת משתמש חדש
        :param username: שם משתמש (3-20 תווים, אותיות/מספרים בלבד)
        :param password: סיסמה (לפחות 8 תווים)
        :param role: "admin" / "user" / "viewer"
        :return: True אם נרשם, False אם כבר קיים או שגיאה
        :raises ValueError: אם הקלט לא תקין

        הערת אבטחה:
        הסיסמה לא נשמרת במסד הנתונים. במקום זאת נשמרים salt אקראי ו-hash
        מסוג PBKDF2-HMAC-SHA256. בעת התחברות מחשבים שוב hash ומשווים אותו
        בעזרת hmac.compare_digest כדי להימנע מ-Timing Attack.
        """
        if not (3 <= len(username) <= 20) or not username.isalnum():
            raise ValueError("שם משתמש: 3-20 תווים, אותיות ומספרים בלבד")
        if len(password) < 8:
            raise ValueError("סיסמה חייבת להיות לפחות 8 תווים")
        if role not in ROLES:
            raise ValueError(f"תפקיד לא חוקי: {role}. אפשרויות: {ROLES}")

        salt_hex, hash_hex = self._hash_password(password)
        from datetime import datetime
        with self.lock:
            conn = self._connect()
            try:
                conn.execute(
                    "INSERT INTO users (username,salt,hash,role,created_at) VALUES (?,?,?,?,?)",
                    (username, salt_hex, hash_hex, role, datetime.now().isoformat())
                )
                conn.commit()
                return True
            except sqlite3.IntegrityError:
                return False   # משתמש כבר קיים
            finally:
                conn.close()

    def authenticate(self, username: str, password: str) -> str | None:
        """
        אימות משתמש — בדיקת שם וסיסמה
        :param username: שם המשתמש
        :param password: הסיסמה שהוזנה
        :return: תפקיד המשתמש ("admin"/"user"/"viewer"), או None אם נכשל
        """
        with self.lock:
            conn = self._connect()
            row = conn.execute(
                "SELECT salt, hash, role FROM users WHERE username=?",
                (username,)
            ).fetchone()
            conn.close()

        if row is None:
            return None  # משתמש לא קיים

        salt   = bytes.fromhex(row["salt"])
        _, computed = self._hash_password(password, salt)
        # השוואה קבועה-בזמן למניעת timing attack
        if not self._constant_time_compare(computed, row["hash"]):
            return None
        return row["role"]

    @staticmethod
    def _constant_time_compare(a: str, b: str) -> bool:
        """
        השוואה קבועה-בזמן למניעת Timing Attack
        :param a: מחרוזת ראשונה
        :param b: מחרוזת שנייה
        :return: True אם שוות
        """
        import hmac
        return hmac.compare_digest(a.encode(), b.encode())

    def get_role(self, username: str) -> str | None:
        """
        שליפת תפקיד משתמש קיים
        :param username: שם המשתמש
        :return: תפקיד, או None אם לא קיים
        """
        with self.lock:
            conn = self._connect()
            row = conn.execute(
                "SELECT role FROM users WHERE username=?", (username,)
            ).fetchone()
            conn.close()
        return row["role"] if row else None

    def change_password(self, username: str, old_password: str, new_password: str) -> bool:
        """
        שינוי סיסמה — דורש אימות הסיסמה הישנה
        :param username: שם המשתמש
        :param old_password: הסיסמה הנוכחית
        :param new_password: הסיסמה החדשה (לפחות 8 תווים)
        :return: True אם עודכן, False אם הסיסמה הישנה שגויה
        """
        if not self.authenticate(username, old_password):
            return False
        if len(new_password) < 8:
            raise ValueError("סיסמה חייבת להיות לפחות 8 תווים")
        salt_hex, hash_hex = self._hash_password(new_password)
        with self.lock:
            conn = self._connect()
            conn.execute(
                "UPDATE users SET salt=?, hash=? WHERE username=?",
                (salt_hex, hash_hex, username)
            )
            conn.commit()
            conn.close()
        return True
