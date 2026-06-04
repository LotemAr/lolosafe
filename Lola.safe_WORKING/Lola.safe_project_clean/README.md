# Lola.safe — מערכת הגנת סייבר

מערכת לסריקת קבצים, זיהוי Rootkits ובדיקת מוניטין מול VirusTotal,
עם ארכיטקטורת שרת-לקוח, תקשורת מוצפנת RSA+AES ומסד נתונים SQLite.

## מבנה הפרויקט

```
lotems_upgraded/
├── main.py             ← נקודת כניסה ראשית (מפעיל GUI)
├── gui.py              ← ממשק גרפי (tkinter) — App, CyberButton
├── server.py           ← שרת TCP (Server, ClientHandler, ScanDatabase)
├── client.py           ← לקוח TCP (ScanClient)
├── filescanner.py      ← סריקת קבצים (FileScanner)
├── encoder.py          ← מעטפת Hash (Encoder)
├── hash_base.py        ← מחלקת בסיס אבסטרקטית (BaseHash)
├── md5_hash.py         ← MD5 (MD5Hash יורש מ-BaseHash)
├── sha256_hash.py      ← SHA256 (SHA256Hash יורש מ-BaseHash)
├── encryption.py       ← הצפנה RSA+AES-GCM (EncryptionManager)
├── virusScan.py        ← VirusTotal API (VirusScan)
├── rootkitDetector.py  ← זיהוי Rootkit (RootkitDetector)
├── MAI.py              ← כלי debug — סריקה מקומית ללא שרת
└── requirements.txt    ← ספריות נדרשות
```

## הפעלה

### 1. התקנת ספריות
```bash
pip install -r requirements.txt
```

### 2. הגדרת API Key (VirusTotal)
```bash
# Windows
set VT_API_KEY=your_key_here

# Linux / Mac
export VT_API_KEY=your_key_here
```

### 3. הפעלת השרת
```bash
python server.py
```

### 4. הפעלת הממשק הגרפי
```bash
python main.py
```

## התחברות והרשמה

במסך הראשי יש פאנל ACCOUNT:

- `Server IP` — במחשב אחד משתמשים ב-`127.0.0.1`; מכמה מחשבים משתמשים ב-IP של מחשב השרת.
- `Port` — ברירת מחדל `9999`.
- `Username` / `Password` — פרטי משתמש.
- `Role for new user` — אפשר לבחור `user` או `viewer`.
- `Login` — התחברות למשתמש קיים.
- `Register new user` — יצירת משתמש חדש ושמירתו ב-`users.db`.

המערכת לא מאפשרת להירשם פעמיים עם אותו שם משתמש. אם שם המשתמש כבר קיים, השרת מחזיר הודעת שגיאה והמשתמש לא נוצר שוב.

משתמשים נשמרים במסד הנתונים `users.db`, ולכן הם נשארים במערכת גם אחרי שסוגרים ופותחים מחדש את השרת.

## פרוטוקול תקשורת

| כיוון | הצפנה | פורמט |
|-------|--------|--------|
| לקוח → שרת | RSA+AES-GCM | `[4B גודל] + [12B nonce] + [AES ciphertext + tag]` |
| שרת → לקוח | AES-256-GCM | `[4B גודל] + [12B nonce] + [AES ciphertext + tag]` |

### פעולות (שדה `action` ב-JSON)

| action | תיאור |
|--------|--------|
| `register` | הרשמת משתמש חדש ושמירתו במסד המשתמשים |
| `login` | התחברות משתמש קיים |
| `submit_results` | שליחת תוצאות סריקה לשרת |
| `get_results` | שליפת כל תוצאות הסריקה |
| `get_threats` | שליפת איומים בלבד |
| `get_clients` | שליפת רשימת לקוחות |
| `ping` | בדיקת חיבור |

## ארכיטקטורת OOP

```
BaseHash (ABC)
├── MD5Hash
└── SHA256Hash

Encoder          ← מכיל BaseHash (הכלה + פולימורפיזם)
FileScanner      ← מכיל Encoder

threading.Thread
└── ClientHandler ← מכיל ScanDatabase + EncryptionManager

Server           ← מכיל ScanDatabase + EncryptionManager
ScanClient       ← מכיל VirusScan + RootkitDetector

tk.Tk
└── App          ← ממשק ראשי, מכיל ScanClient
tk.Frame
└── CyberButton  ← כפתור מותאם עם hover effect
```

## אימות משתמשים

| תפקיד  | הרשאות |
|--------|--------|
| admin  | סריקה, צפייה בכל, ניהול לקוחות |
| user   | סריקה + צפייה באיומים |
| viewer | צפייה בתוצאות בלבד |

מנהל ברירת מחדל: `admin` / `Admin@1234` — **שנה לאחר ההתחברות הראשונה!**

סיסמאות מאוחסנות כ-PBKDF2-HMAC-SHA256 עם salt אקראי (260,000 iterations).

## אבטחה

- הצפנה **מקצה לקצה בשני הכיוונים** — AES-256-GCM
- Handshake: session key AES מוצפן ב-RSA 2048
- SQL Injection: כל השאילתות Parameterized
- Timing Attack: השוואת סיסמאות קבועה-בזמן (`hmac.compare_digest`)
- Brute Force: חסימה לאחר 3 ניסיונות login כושלים
- Packet flood: מגבלת גודל packet 10MB
