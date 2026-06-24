"""
rootkitDetector.py - זיהוי Rootkit בקבצים
בודק שם קובץ ותוכן בינארי לזיהוי דפוסים חשודים
"""

import os

MAX_FILE_SIZE = 50 * 1024 * 1024  # 50MB — גבול לקריאת תוכן קובץ


class RootkitDetector:
    """מחלקה לזיהוי קבצים עם מאפייני Rootkit"""

    def __init__(self):
        # מילות מפתח חשודות בשם הקובץ
        self.suspicious_names = ["hook", "kernel", "inject", "driver", "rootkit"]
        # דפוסים בינאריים האופייניים ל-Rootkits (API calls ידועים)
        self.suspicious_bytes = [
            b"ZwSetSystemInformation",
            b"NtLoadDriver",
            b"DriverEntry",
            b"ObRegisterCallbacks",
            b"PsSetCreateProcessNotifyRoutine",
            b"MmMapIoSpace",
            b"rootkit",
            b"kernel32.dll",
        ]

    def scan_file(self, file_path: str) -> bool:
        """
        סריקת קובץ לזיהוי Rootkit.
        בדיקה 1: שם קובץ — בדיקה 2: תוכן בינארי (עד MAX_FILE_SIZE)
        :param file_path: נתיב מלא לקובץ
        :return: True אם נמצא חשד ל-Rootkit, False אחרת
        """
        try:
            # בדיקה 1: שם הקובץ
            file_name = os.path.basename(file_path).lower()
            for keyword in self.suspicious_names:
                if keyword in file_name:
                    print(f"[ROOTKIT] ⚠ שם חשוד: '{keyword}' ב-{file_name}")
                    return True

            # בדיקה 2: תוכן הקובץ — עם הגבלת גודל
            try:
                file_size = os.path.getsize(file_path)
                if file_size > MAX_FILE_SIZE:
                    print(f"[ROOTKIT] קובץ גדול מדי לסריקת תוכן ({file_size} bytes): {file_name}")
                    return False

                with open(file_path, "rb") as f:
                    content = f.read()
                content_lower = content.lower()
                for pattern in self.suspicious_bytes:
                    if pattern.lower() in content_lower:
                        print(f"[ROOTKIT] ⚠ נמצא: '{pattern.decode('utf-8', 'ignore')}' ב-{file_name}")
                        return True

            except PermissionError:
                print(f"[ROOTKIT] אין הרשאות לקריאה: {file_path}")
            except Exception:
                pass

            return False

        except Exception:
            return False
