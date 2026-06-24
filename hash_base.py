"""
hash_base.py - מחלקת בסיס אבסטרקטית לאלגוריתמי Hash
כל אלגוריתם hash חייב לרשת ממחלקה זו ולממש calculate()
"""

from abc import ABC, abstractmethod


class BaseHash(ABC):
    """מחלקת בסיס לחישוב Hash — ממשק אחיד לכל האלגוריתמים"""

    @abstractmethod
    def calculate(self, file_content: bytes) -> str:
        """
        חישוב Hash לתוכן בינארי
        :param file_content: תוכן הקובץ כ-bytes
        :return: ערך ה-Hash כמחרוזת hex
        """
        pass
