"""
filescanner.py - סריקת קבצים ברקורסיה עם חישוב Hash
משתמש ב-Encoder (הכלה) כדי לחשב Hash — כך ניתן להחליף
את אלגוריתם ה-Hash (MD5 / SHA256) בלי לשנות את הסורק.
"""

from __future__ import annotations

import os
from encoder import Encoder
from md5_hash import MD5Hash
from sha256_hash import SHA256Hash

# סיומות קבצים שנסרקים.
# מעבר לקובצי הרצה, הוספתי גם מסמכים ותמונות כדי שבהדגמה בכיתה
# תיקיית Documents רגילה לא תחזיר 0 תוצאות.
SCAN_EXTENSIONS = {
    ".exe", ".dll", ".com", ".bat", ".ps1", ".py",
    ".txt", ".zip", ".pdf", ".doc", ".docx", ".ppt", ".pptx",
    ".xls", ".xlsx", ".jpg", ".jpeg", ".png",
}


class FileScanner:
    """
    סורק קבצים רקורסיבי — עובר על תיקייה ומחשב Hash לכל קובץ.
    משתמש ב-Encoder (הכלה) ובפולימורפיזם של BaseHash:
      - hash_type="md5"    → MD5Hash
      - hash_type="sha256" → SHA256Hash
    """

    def __init__(self, folder_path: str, hash_type: str = "md5"):
        """
        אתחול הסורק
        :param folder_path: נתיב התיקייה לסריקה
        :param hash_type: "md5" או "sha256"
        :raises ValueError: אם hash_type לא נתמך
        """
        self.folder_path = folder_path

        if hash_type.lower() == "md5":
            algorithm       = MD5Hash()
            self.hash_type  = "MD5"
        elif hash_type.lower() == "sha256":
            algorithm       = SHA256Hash()
            self.hash_type  = "SHA256"
        else:
            raise ValueError(f"Hash type לא נתמך: {hash_type}. השתמש ב-'md5' או 'sha256'")

        # הכלה: FileScanner מכיל Encoder, ו-Encoder מכיל את אלגוריתם ה-Hash
        self.encoder = Encoder(algorithm)

    def get_all_files(self) -> list:
        """
        סריקה רקורסיבית של התיקייה
        :return: רשימת טאפלים [(שם_קובץ, נתיב_מלא), ...]
        """
        if not os.path.exists(self.folder_path):
            print(f"[SCANNER] נתיב לא קיים: {self.folder_path}")
            return []
        file_list = []
        for root, dirs, files in os.walk(self.folder_path):
            for file in files:
                if os.path.splitext(file)[1].lower() in SCAN_EXTENSIONS:
                    full_path = os.path.join(root, file)
                    file_list.append((file, full_path))
        return file_list

    def read_file_content(self, file_path: str) -> bytes | None:
        """
        קריאת תוכן קובץ בינארי עם טיפול בשגיאות
        :param file_path: נתיב הקובץ
        :return: bytes של תוכן הקובץ, או None בשגיאה
        """
        if not os.path.exists(file_path):
            print(f"[SCANNER] קובץ לא קיים: {file_path}")
            return None
        if os.path.getsize(file_path) == 0:
            return b""
        try:
            with open(file_path, "rb") as f:
                return f.read()
        except PermissionError:
            print(f"[SCANNER] אין הרשאות לקרוא: {file_path}")
            return None
        except Exception as e:
            print(f"[SCANNER] שגיאה בקריאת קובץ: {e}")
            return None

    def calculate_file_hash(self, file_path: str) -> str | None:
        """
        חישוב Hash לקובץ דרך ה-Encoder
        :param file_path: נתיב הקובץ
        :return: מחרוזת hash, או None אם לא ניתן לקרוא
        """
        content = self.read_file_content(file_path)
        if content is None:
            return None
        # שימוש ב-Encoder — הכלה + פולימורפיזם
        return self.encoder.calculate_hash_value(content)

    def scan_all(self) -> list:
        """
        סריקה מלאה של כל הקבצים בתיקייה
        :return: רשימת dict עם פרטי כל קובץ
        """
        results = []
        for name, path in self.get_all_files():
            try:
                size = os.stat(path).st_size
            except Exception:
                size = 0
            results.append({
                "name":      name,
                "path":      path,
                "hash":      self.calculate_file_hash(path),
                "hash_type": self.hash_type,
                "size":      size,
            })
        return results
