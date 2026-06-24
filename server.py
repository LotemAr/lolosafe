"""
server.py - שרת TCP עם Threads, הצפנה מקצה-לקצה ואימות משתמשים
ארכיטקטורה:
  Server        ← מאזין לחיבורים ומפעיל Thread לכל לקוח
  ClientHandler ← Thread לכל לקוח, מטפל בתקשורת מוצפנת ומאמת זהות
  ScanDatabase  ← SQLite עם נעילת Thread, שאילתות Parameterized (הגנה מ-SQL Injection)

פרוטוקול הצפנה (מקצה לקצה, שני הכיוונים):
  לקוח → שרת : RSA+AES-GCM  (handshake + payload)
  שרת → לקוח : AES-256-GCM  (מפתח AES מוחלף ב-handshake)

אימות:
  כל לקוח חייב לשלוח {"action":"login","username":"...","password":"..."}
  לפני כל פעולה אחרת. ללא login תקין — החיבור נסגר.
"""

from __future__ import annotations

import socket
import threading
import json
import sqlite3
import os
import logging
from datetime import datetime
from encryption import EncryptionManager
from auth import AuthManager
from config import SERVER_HOST, SERVER_PORT, MAX_PACKET_MB, MAX_LOGIN_TRIES

logging.basicConfig(level=logging.INFO, format="[%(levelname)s] %(message)s")

MAX_PACKET         = MAX_PACKET_MB * 1024 * 1024
MAX_LOGIN_ATTEMPTS = MAX_LOGIN_TRIES


# ══════════════════════════════════════════════════════════════════════
#  מסד נתונים — SQLite עם Parameterized Queries (הגנה מ-SQL Injection)
# ══════════════════════════════════════════════════════════════════════

class ScanDatabase:
    """
    מסד נתונים לשמירת תוצאות סריקה ומידע לקוחות.
    כל השאילתות Parameterized — הגנה מלאה מ-SQL Injection.
    """

    def __init__(self, db_path: str = "scan_results.db"):
        """
        אתחול מסד הנתונים
        :param db_path: נתיב קובץ SQLite
        """
        self.db_path = db_path
        self.lock    = threading.Lock()
        self._init()

    def _connect(self):
        """יצירת חיבור SQLite"""
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init(self):
        """יצירת טבלאות אם לא קיימות"""
        with self.lock:
            conn = self._connect()
            conn.execute("""
                CREATE TABLE IF NOT EXISTS scan_results (
                    id         INTEGER PRIMARY KEY AUTOINCREMENT,
                    client_id  TEXT,
                    username   TEXT,
                    file_name  TEXT,
                    file_hash  TEXT,
                    hash_type  TEXT,
                    risk_level TEXT,
                    malicious  INTEGER DEFAULT 0,
                    rootkit    INTEGER DEFAULT 0,
                    scan_path  TEXT,
                    scanned_at TEXT
                )""")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS clients (
                    id           TEXT PRIMARY KEY,
                    username     TEXT,
                    address      TEXT,
                    connected_at TEXT,
                    last_seen    TEXT,
                    scan_count   INTEGER DEFAULT 0
                )""")
            conn.commit()
            conn.close()

    def save_results(self, client_id: str, username: str,
                     scan_path: str, results: list):
        """
        שמירת תוצאות סריקה — Parameterized query, ללא SQL Injection
        :param client_id: מזהה הלקוח (IP:port)
        :param username:  שם המשתמש המחובר
        :param scan_path: הנתיב שנסרק
        :param results:   רשימת dict עם תוצאות
        """
        with self.lock:
            conn = self._connect()
            now = datetime.now().isoformat()
            for r in results:
                # Parameterized — ערכי הלקוח לא נשרשרים לשאילתה
                conn.execute("""
                    INSERT INTO scan_results
                    (client_id,username,file_name,file_hash,hash_type,
                     risk_level,malicious,rootkit,scan_path,scanned_at)
                    VALUES (?,?,?,?,?,?,?,?,?,?)""",
                    (client_id, username,
                     str(r.get("name",   ""))[:500],   # חיתוך מניעת overflow
                     str(r.get("hash",   ""))[:128],
                     str(r.get("hash_type",""))[:10],
                     str(r.get("risk_level","UNKNOWN"))[:20],
                     int(r.get("malicious", 0)),
                     int(r.get("rootkit",   0)),
                     str(scan_path)[:1000],
                     now))
            conn.execute(
                "UPDATE clients SET last_seen=?, scan_count=scan_count+1 WHERE id=?",
                (now, client_id))
            conn.commit()
            conn.close()

    def register_client(self, client_id: str, username: str, address: str):
        """
        רישום לקוח מחובר
        :param client_id: מזהה ייחודי
        :param username:  שם המשתמש
        :param address:   כתובת IP
        """
        with self.lock:
            conn = self._connect()
            now = datetime.now().isoformat()
            conn.execute(
                "INSERT OR REPLACE INTO clients "
                "(id,username,address,connected_at,last_seen) VALUES (?,?,?,?,?)",
                (client_id, username, address, now, now))
            conn.commit()
            conn.close()

    def get_all_results(self) -> list:
        """שליפת 200 תוצאות אחרונות"""
        with self.lock:
            conn = self._connect()
            rows = conn.execute(
                "SELECT * FROM scan_results ORDER BY scanned_at DESC LIMIT 200"
            ).fetchall()
            conn.close()
            return [dict(r) for r in rows]

    def get_results_for_user(self, username: str) -> list:
        """שליפת תוצאות של משתמש מסוים בלבד."""
        with self.lock:
            conn = self._connect()
            rows = conn.execute(
                "SELECT * FROM scan_results WHERE username=? "
                "ORDER BY scanned_at DESC LIMIT 200",
                (username,),
            ).fetchall()
            conn.close()
            return [dict(r) for r in rows]

    def get_cached_by_hashes(self, hashes: list) -> dict:
        """
        שליפת תוצאה אחרונה לפי Hash.
        משמש כ-cache: אם קובץ עם אותו Hash כבר נסרק, אפשר להשתמש בסיכון
        ובנתוני הזיהוי האחרונים במקום לבצע בדיקה חיצונית מחדש.
        """
        clean_hashes = [str(h)[:128] for h in hashes if h]
        if not clean_hashes:
            return {}
        placeholders = ",".join("?" for _ in clean_hashes)
        with self.lock:
            conn = self._connect()
            rows = conn.execute(f"""
                SELECT sr.*
                FROM scan_results sr
                JOIN (
                    SELECT file_hash, MAX(id) AS max_id
                    FROM scan_results
                    WHERE file_hash IN ({placeholders})
                    GROUP BY file_hash
                ) latest ON latest.max_id = sr.id
            """, clean_hashes).fetchall()
            conn.close()
            return {row["file_hash"]: dict(row) for row in rows}

    def get_threats(self) -> list:
        """שליפת תוצאות עם רמת סיכון גבוהה (Parameterized)"""
        with self.lock:
            conn = self._connect()
            rows = conn.execute("""
                SELECT * FROM scan_results
                WHERE risk_level IN ('HIGH','CRITICAL','MEDIUM') OR rootkit=1
                ORDER BY scanned_at DESC""").fetchall()
            conn.close()
            return [dict(r) for r in rows]

    def get_clients(self) -> list:
        """שליפת רשימת כל הלקוחות הרשומים"""
        with self.lock:
            conn = self._connect()
            rows = conn.execute("SELECT * FROM clients").fetchall()
            conn.close()
            return [dict(r) for r in rows]


# ══════════════════════════════════════════════════════════════════════
#  טיפול בלקוח — Thread נפרד עם אימות + הצפנה מקצה לקצה
# ══════════════════════════════════════════════════════════════════════

class ClientHandler(threading.Thread):
    """
    Thread נפרד לכל לקוח — מבצע:
    1. Handshake הצפנה (RSA → AES session key)
    2. Login — אימות שם משתמש וסיסמה
    3. Authorization — בדיקת הרשאות לפי תפקיד
    4. טיפול בבקשות מוצפנות
    """

    # הרשאות לפי תפקיד
    ROLE_PERMISSIONS = {
        "admin":  {"submit_results","get_results","get_threats","get_clients","lookup_hashes","ping"},
        "user":   {"submit_results","get_results","get_threats","lookup_hashes","ping"},
    }

    def __init__(self, conn: socket.socket, addr, db: ScanDatabase,
                 crypto: EncryptionManager, auth: AuthManager):
        """
        :param conn:   socket של הלקוח
        :param addr:   כתובת הלקוח
        :param db:     מסד הנתונים
        :param crypto: מנהל הצפנה (RSA+AES)
        :param auth:   מנהל האימות
        """
        super().__init__(daemon=True)
        self.conn      = conn
        self.addr      = addr
        self.db        = db
        self.crypto    = crypto
        self.auth      = auth
        self.client_id = f"{addr[0]}:{addr[1]}"
        self.username  = None   # מוגדר לאחר login מוצלח
        self.role      = None
        self.session_key = None  # מפתח AES לתגובות שרת→לקוח

    def run(self):
        """לולאת חיים — handshake, login, לולאת בקשות"""
        logging.info(f"🔌 לקוח חדש: {self.client_id}")
        # סריקה יכולה לקחת יותר מ-30 שניות, במיוחד בתיקייה גדולה.
        # לכן אחרי שהלקוח התחבר, נותנים חיבור ארוך יותר כדי שהשרת
        # לא יסגור אותו בזמן שהלקוח עסוק בסריקה מקומית.
        self.conn.settimeout(600)
        try:
            # 1. Handshake — שליחת מפתח RSA ציבורי
            session_key = self._handshake()
            if not session_key:
                return
            self.session_key = session_key

            # 2. Login — חובה לפני כל פעולה אחרת
            if not self._require_login():
                return

            # 3. לולאת בקשות
            while True:
                data = self._recv_encrypted()
                if data is None:
                    break
                try:
                    request = json.loads(data)
                except json.JSONDecodeError:
                    self._send({"success": False, "message": "JSON לא תקין"})
                    continue

                response = self._dispatch(request)
                self._send(response)

        except (ConnectionResetError, BrokenPipeError):
            logging.warning(f"לקוח {self.client_id} התנתק")
        except Exception as e:
            logging.error(f"שגיאה עם {self.client_id}: {e}")
        finally:
            try:
                self.conn.close()
            except Exception:
                pass
            logging.info(f"🔴 סגור: {self.client_id}")

    # ─── Handshake ──────────────────────────────────────────────────

    def _handshake(self) -> bytes | None:
        """
        שלב 1: שליחת מפתח RSA ציבורי + קבלת מפתח AES session מוצפן.
        הלקוח שולח מפתח AES אקראי מוצפן ב-RSA.
        מכאן והלאה שני הכיוונים מוצפנים ב-AES.
        :return: session key bytes, או None בשגיאה
        """
        try:
            # שליחת מפתח RSA ציבורי
            pem  = self.crypto.get_public_key_pem()
            self.conn.sendall(len(pem).to_bytes(4, "big") + pem)

            # קבלת session key מוצפן מהלקוח
            size_data = self.conn.recv(4)
            if not size_data or len(size_data) < 4:
                return None
            size = int.from_bytes(size_data, "big")
            enc_session_key = b""
            while len(enc_session_key) < size:
                chunk = self.conn.recv(min(4096, size - len(enc_session_key)))
                if not chunk:
                    return None
                enc_session_key += chunk

            # פענוח session key עם RSA פרטי
            import rsa as rsa_lib
            session_key = rsa_lib.decrypt(enc_session_key, self.crypto.private_key)
            logging.info(f"🔑 Handshake הושלם עם {self.client_id}")
            return session_key

        except Exception as e:
            logging.error(f"Handshake נכשל עם {self.client_id}: {e}")
            return None

    # ─── Login ──────────────────────────────────────────────────────

    def _require_login(self) -> bool:
        """
        שלב 2: דרישת login לפני כל גישה.
        מאפשר MAX_LOGIN_ATTEMPTS ניסיונות לפני ניתוק.

        בנוסף ל-login, הפונקציה מטפלת גם ב-register:
        - הרשמה מתבצעת רק אחרי Handshake, לכן גם פרטי ההרשמה מוצפנים.
        - המשתמש נשמר ב-users.db דרך AuthManager.register.
        - לא ניתן ליצור משתמש admin דרך הרשמה רגילה כדי למנוע הסלמת הרשאות.
        - אם שם המשתמש כבר קיים, AuthManager מחזיר False והשרת מודיע ללקוח.
        - אחרי הרשמה מוצלחת החיבור נשאר פתוח, אך הלקוח עדיין צריך לבצע login.
        :return: True אם login הצליח
        """
        for attempt in range(MAX_LOGIN_ATTEMPTS):
            data = self._recv_encrypted()
            if data is None:
                return False
            try:
                req = json.loads(data)
            except Exception:
                continue

            if req.get("action") == "register":
                username = str(req.get("username", "")).strip()
                password = str(req.get("password", ""))
                role = str(req.get("role", "user")).strip() or "user"

                # Registration is allowed before login, but not for creating admins.
                # Admin users should be created manually by the project owner.
                if role == "admin":
                    self._send({"success": False,
                                "message": "לא ניתן ליצור מנהל דרך הרשמה רגילה"})
                    continue

                try:
                    created = self.auth.register(username, password, role)
                    if created:
                        self._send({"success": True,
                                    "message": f"המשתמש {username} נרשם בהצלחה"})
                        logging.info(f"✅ Register: {username} ({role}) מ-{self.client_id}")
                    else:
                        self._send({"success": False,
                                    "message": "שם המשתמש כבר קיים במערכת"})
                except ValueError as e:
                    self._send({"success": False, "message": str(e)})
                except Exception:
                    self._send({"success": False, "message": "שגיאה בהרשמה"})
                continue

            if req.get("action") != "login":
                self._send({"success": False,
                            "message": "חובה להתחבר תחילה (action: login)"})
                continue

            username = str(req.get("username", ""))
            password = str(req.get("password", ""))
            role = self.auth.authenticate(username, password)

            if role:
                self.username  = username
                self.role      = role
                self.db.register_client(self.client_id, username, str(self.addr))
                self._send({"success": True,
                            "message": f"ברוך הבא, {username}! תפקיד: {role}",
                            "role":    role})
                logging.info(f"✅ Login: {username} ({role}) מ-{self.client_id}")
                return True
            else:
                remaining = MAX_LOGIN_ATTEMPTS - attempt - 1
                self._send({"success": False,
                            "message": f"שם משתמש או סיסמה שגויים. {remaining} ניסיונות נותרו"})
                logging.warning(f"❌ Login נכשל: '{username}' מ-{self.client_id}")

        logging.warning(f"⛔ חסום לאחר {MAX_LOGIN_ATTEMPTS} ניסיונות: {self.client_id}")
        return False

    # ─── תקשורת מוצפנת (AES-GCM שני הכיוונים) ──────────────────────

    def _send(self, data: dict):
        """
        שליחת תגובה מוצפנת (שרת → לקוח)
        :param data: dict עם התגובה
        """
        try:
            msg = json.dumps(data, ensure_ascii=False)
            payload = EncryptionManager.aes_encrypt(self.session_key, msg)
            self.conn.sendall(len(payload).to_bytes(4, "big") + payload)
        except Exception as e:
            logging.warning(f"שגיאת שליחה ל-{self.client_id}: {e}")

    def _recv_encrypted(self) -> str | None:
        """
        קבלת הודעה מוצפנת מהלקוח ופענוחה
        :return: JSON string מפוענח, או None בניתוק/שגיאה
        """
        try:
            size_data = self.conn.recv(4)
            if not size_data or len(size_data) < 4:
                return None
            size = int.from_bytes(size_data, "big")
            if size > MAX_PACKET:
                raise ValueError(f"Packet גדול מדי: {size} bytes")
            raw = b""
            while len(raw) < size:
                chunk = self.conn.recv(min(4096, size - len(raw)))
                if not chunk:
                    return None
                raw += chunk

            return EncryptionManager.aes_decrypt(self.session_key, raw)
        except Exception as e:
            logging.warning(f"שגיאת קבלה מ-{self.client_id}: {e}")
            return None

    # ─── ניתוב בקשות + הרשאות ───────────────────────────────────────

    def _dispatch(self, req: dict) -> dict:
        """
        ניתוב בקשות לפי action + בדיקת הרשאות לפי תפקיד
        :param req: dict עם הבקשה
        :return: dict עם התגובה
        """
        action = req.get("action", "")
        allowed = self.ROLE_PERMISSIONS.get(self.role, set())

        if action not in allowed:
            return {"success": False,
                    "message": f"אין הרשאה לפעולה '{action}' (תפקיד: {self.role})"}

        logging.info(f"[{self.username}@{self.client_id}] {action}")

        if action == "submit_results":
            results   = req.get("results", [])
            scan_path = str(req.get("scan_path", ""))
            self.db.save_results(self.client_id, self.username, scan_path, results)
            threats = sum(1 for r in results
                          if r.get("risk_level") in ("HIGH","CRITICAL","MEDIUM")
                          or r.get("rootkit"))
            return {"success": True,
                    "message": f"נשמרו {len(results)} תוצאות, {threats} איומים"}

        elif action == "get_results":
            if self.role == "user":
                return {"success": True, "results": self.db.get_results_for_user(self.username)}
            return {"success": True, "results": self.db.get_all_results()}

        elif action == "get_threats":
            return {"success": True, "threats": self.db.get_threats()}

        elif action == "get_clients":
            return {"success": True, "clients": self.db.get_clients()}

        elif action == "lookup_hashes":
            hashes = req.get("hashes", [])
            return {"success": True, "cache": self.db.get_cached_by_hashes(hashes)}

        elif action == "ping":
            return {"success": True, "message": "pong"}

        return {"success": False, "message": f"פעולה לא מוכרת: {action}"}


# ══════════════════════════════════════════════════════════════════════
#  שרת ראשי
# ══════════════════════════════════════════════════════════════════════

class Server:
    """שרת TCP המנהל חיבורי לקוחות מרובים עם Threads, הצפנה ואימות"""

    def __init__(self, host: str = SERVER_HOST, port: int = SERVER_PORT):
        """
        :param host: כתובת IP להאזנה — "0.0.0.0" = קבל חיבורים מכל מחשב ברשת
        :param port: פורט TCP
        """
        self.host    = host
        self.port    = port
        self.db      = ScanDatabase()
        self.crypto  = EncryptionManager()
        self.auth    = AuthManager()
        self.clients = []
        self._lock   = threading.Lock()

    def start(self):
        """הפעלת השרת — יצירת מפתחות RSA והאזנה לחיבורים"""
        self.crypto.generate_keys()

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.port))
        sock.listen(20)
        logging.info(f"✅ שרת פועל על {self.host}:{self.port}")

        try:
            while True:
                try:
                    conn, addr = sock.accept()
                except OSError:
                    break
                handler = ClientHandler(conn, addr, self.db, self.crypto, self.auth)
                handler.start()
                with self._lock:
                    self.clients.append(handler)
                    self.clients = [c for c in self.clients if c.is_alive()]
                logging.info(f"לקוחות פעילים: {len(self.clients)}")
        except KeyboardInterrupt:
            print("\n[SERVER] מכבה...")
        finally:
            sock.close()


if __name__ == "__main__":
    Server().start()
