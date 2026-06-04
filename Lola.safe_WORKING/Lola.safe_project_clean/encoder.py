"""
encoder.py - מעטפת (Wrapper) לאלגוריתמי Hash
מאפשר שימוש אחיד בכל אלגוריתם hash דרך ממשק אחד
"""

from hash_base import BaseHash


class Encoder:
    """
    מחלקת Encoder — עוטפת אלגוריתם hash ומספקת ממשק פשוט
    דוגמה לשימוש בהכלה (Composition) ופולימורפיזם
    """

    def __init__(self, hash_algorithm: BaseHash):
        """
        אתחול עם אלגוריתם hash כלשהו היורש מ-BaseHash
        :param hash_algorithm: אובייקט MD5Hash או SHA256Hash
        """
        self.hash_algorithm = hash_algorithm

    def calculate_hash_value(self, data: bytes) -> str:
        """
        חישוב hash לנתונים בינאריים
        :param data: הנתונים לחישוב — חייבים להיות bytes
        :return: ערך ה-hash כמחרוזת
        :raises TypeError: אם הנתונים אינם bytes
        """
        if not isinstance(data, bytes):
            raise TypeError("המידע חייב להיות בפורמט בינארי (bytes)")
        return self.hash_algorithm.calculate(data)
