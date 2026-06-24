"""
MAI.py - כלי ניפוי שגיאות (Debug Tool) לסריקה מקומית ללא שרת
מאפשר בדיקת הרכיבים בנפרד: FileScanner, VirusScan, RootkitDetector
להפעלה רגילה — הרץ main.py שיפתח את הממשק הגרפי עם חיבור לשרת.

שימוש:
    python MAI.py
    > הזן נתיב תיקייה
    > בחר MD5 / SHA256
"""

import os
from filescanner import FileScanner
from virusScan import VirusScan
from rootkitDetector import RootkitDetector

# API KEY נטען ממשתנה סביבה — אין לשמור מפתחות בקוד!
API_KEY = os.getenv("VT_API_KEY", "DEMO_KEY")


def main():
    """הרצת סריקה מקומית לבדיקת הרכיבים — ללא חיבור לשרת"""
    print("=" * 50)
    print("  M-TECH Debug Scanner (ללא שרת)")
    print("=" * 50)

    folder = input("Enter folder path: ").strip()
    hash_choice = input("Choose hash (md5 / sha256): ").strip() or "md5"

    scanner          = FileScanner(folder, hash_choice)
    virus_scanner    = VirusScan(API_KEY)
    rootkit_detector = RootkitDetector()

    # get_all_files מחזיר רשימת (שם, נתיב)
    files = scanner.get_all_files()

    if not files:
        print("[MAI] לא נמצאו קבצים לסריקה")
        return

    print(f"\n[MAI] נמצאו {len(files)} קבצים:\n")
    for name, file_path in files:
        print(f"Checking: {name}")
        file_hash = scanner.calculate_file_hash(file_path)
        print(f"  Hash ({hash_choice.upper()}): {file_hash}")

        vt_result = virus_scanner.get_virus_total_score(file_hash)
        risk, icon = virus_scanner.get_risk_level(vt_result or {})
        print(f"  VirusTotal: {icon} {risk}")

        is_rootkit = rootkit_detector.scan_file(file_path)
        if is_rootkit:
            print("  ⚠ ROOTKIT suspected!")
        else:
            print("  ✅ No rootkit detected")
        print()


if __name__ == "__main__":
    main()
