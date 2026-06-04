"""
md5_hash.py - מימוש MD5 Hash
יורש מ-BaseHash ומממש חישוב MD5 על תוכן בינארי
"""

import hashlib
from hash_base import BaseHash


class MD5Hash(BaseHash):
    """חישוב MD5 Hash — מהיר, מתאים לסריקת קבצים רבים"""

    def calculate(self, file_content: bytes) -> str:
        """
        חישוב MD5 לתוכן בינארי
        :param file_content: תוכן הקובץ כ-bytes
        :return: MD5 Hash כמחרוזת hex בת 32 תווים
        """
        return hashlib.md5(file_content).hexdigest()
