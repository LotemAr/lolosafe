"""
sha256_hash.py - מימוש SHA256 Hash
יורש מ-BaseHash ומממש חישוב SHA256 על תוכן בינארי
"""

import hashlib
from hash_base import BaseHash


class SHA256Hash(BaseHash):
    """חישוב SHA256 Hash — מאובטח יותר מ-MD5, מתאים לקבצים קריטיים"""

    def calculate(self, file_content: bytes) -> str:
        """
        חישוב SHA256 לתוכן בינארי
        :param file_content: תוכן הקובץ כ-bytes
        :return: SHA256 Hash כמחרוזת hex בת 64 תווים
        """
        return hashlib.sha256(file_content).hexdigest()
