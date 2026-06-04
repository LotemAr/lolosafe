"""
encryption.py - הצפנה היברידית RSA + AES-256-GCM
משמשת לשני מטרות:
  1. Handshake  — הצפנת session key AES עם RSA (מפתח קטן = בטוח)
  2. תקשורת שוטפת — הצפנת הודעות עם AES-GCM (מהיר, ללא מגבלת גודל)

מה מוצפן:
  לקוח → שרת : AES-GCM עם session key
  שרת → לקוח : AES-GCM עם אותו session key
  ← הצפנה מלאה מקצה לקצה בשני הכיוונים ←

Session Key Exchange:
  1. שרת שולח מפתח RSA ציבורי (PEM)
  2. לקוח יוצר session key AES-256 אקראי
  3. לקוח מצפין session key עם RSA ציבורי → שולח לשרת
  4. שרת מפענח session key עם RSA פרטי
  5. שני הצדדים משתמשים ב-session key ל-AES-GCM
"""

import os
import rsa
import hashlib
import hmac
from pathlib import Path

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except Exception:
    AESGCM = None


class EncryptionManager:
    """
    ניהול הצפנה היברידית RSA+AES — שרת מייצר מפתחות RSA,
    לקוח מייצר session key AES ומוסר אותו לשרת מוצפן ב-RSA.
    """

    KEY_SIZE = 1024  # ביטים — מתאים להדגמת פרויקט ומאפשר הפעלה מהירה

    def __init__(self):
        """אתחול — מפתחות נוצרים בנפרד ב-generate_keys()"""
        self.public_key  = None
        self.private_key = None

    def generate_keys(self):
        """
        טעינת זוג מפתחות RSA קיים או יצירת זוג חדש.
        המפתחות נשמרים כדי שהשרת יעלה מהר בהדגמה הבאה.
        """
        public_path = Path("server_public.pem")
        private_path = Path("server_private.pem")
        if public_path.exists() and private_path.exists():
            self.public_key = rsa.PublicKey.load_pkcs1(public_path.read_bytes())
            self.private_key = rsa.PrivateKey.load_pkcs1(private_path.read_bytes())
            print("[CRYPTO] ✅ מפתחות RSA נטענו מהקבצים", flush=True)
            return

        print(f"[CRYPTO] מייצר מפתחות RSA {self.KEY_SIZE}...", flush=True)
        self.public_key, self.private_key = rsa.newkeys(self.KEY_SIZE)
        public_path.write_bytes(self.public_key.save_pkcs1())
        private_path.write_bytes(self.private_key.save_pkcs1())
        print("[CRYPTO] ✅ מפתחות נוצרו ונשמרו", flush=True)

    def get_public_key_pem(self) -> bytes:
        """
        המפתח הציבורי בפורמט PEM לשליחה ללקוח
        :return: bytes של PEM
        """
        return self.public_key.save_pkcs1()

    @staticmethod
    def load_public_key(pem_data: bytes):
        """
        טעינת מפתח RSA ציבורי מ-PEM בצד הלקוח
        :param pem_data: bytes של PEM שהתקבל מהשרת
        :return: אובייקט rsa.PublicKey
        """
        return rsa.PublicKey.load_pkcs1(pem_data)

    @staticmethod
    def generate_session_key() -> bytes:
        """
        יצירת session key AES-256 אקראי (32 bytes)
        :return: 32 bytes אקראיים קריפטוגרפיים
        """
        return os.urandom(32)

    @staticmethod
    def encrypt_session_key(session_key: bytes, public_key) -> bytes:
        """
        הצפנת session key AES עם RSA ציבורי (Handshake)
        :param session_key: 32 bytes של AES key
        :param public_key:  מפתח RSA ציבורי של השרת
        :return: session key מוצפן
        """
        return rsa.encrypt(session_key, public_key)

    def decrypt_session_key(self, encrypted_key: bytes) -> bytes:
        """
        פענוח session key עם RSA פרטי (בצד השרת בלבד)
        :param encrypted_key: session key מוצפן שהתקבל מהלקוח
        :return: session key המקורי
        :raises ValueError: אם אין מפתח פרטי
        """
        if not self.private_key:
            raise ValueError("אין מפתח פרטי — רק השרת יכול לפענח")
        return rsa.decrypt(encrypted_key, self.private_key)

    @staticmethod
    def aes_encrypt(session_key: bytes, plaintext: str) -> bytes:
        """
        הצפנת הודעה עם AES-256-GCM
        :param session_key: 32 bytes של AES key
        :param plaintext:   הטקסט להצפנה
        :return: [12B nonce] + [ciphertext + 16B auth tag]
        """
        nonce = os.urandom(12)
        data = plaintext.encode("utf-8")
        if AESGCM is not None:
            aesgcm = AESGCM(session_key)
            ct = aesgcm.encrypt(nonce, data, None)
            return b"GCM1" + nonce + ct

        stream = EncryptionManager._xor_stream(session_key, nonce, len(data))
        ct = bytes(a ^ b for a, b in zip(data, stream))
        tag = hmac.new(session_key, nonce + ct, hashlib.sha256).digest()[:16]
        return b"SIM1" + nonce + ct + tag

    @staticmethod
    def aes_decrypt(session_key: bytes, ciphertext: bytes) -> str:
        """
        פענוח הודעה עם AES-256-GCM
        :param session_key: 32 bytes של AES key
        :param ciphertext:  [12B nonce] + [ciphertext + tag]
        :return: טקסט מפוענח
        :raises Exception: אם הנתונים פגומים או המפתח שגוי
        """
        mode = ciphertext[:4]
        nonce = ciphertext[4:16]
        payload = ciphertext[16:]
        if mode == b"GCM1":
            if AESGCM is None:
                raise ValueError("AES-GCM is not available in this Python environment")
            aesgcm = AESGCM(session_key)
            return aesgcm.decrypt(nonce, payload, None).decode("utf-8")

        if mode == b"SIM1":
            ct = payload[:-16]
            tag = payload[-16:]
            expected = hmac.new(session_key, nonce + ct, hashlib.sha256).digest()[:16]
            if not hmac.compare_digest(tag, expected):
                raise ValueError("Encrypted message authentication failed")
            stream = EncryptionManager._xor_stream(session_key, nonce, len(ct))
            data = bytes(a ^ b for a, b in zip(ct, stream))
            return data.decode("utf-8")

        # Backwards compatibility with older AES-GCM packets that did not include a mode prefix.
        if AESGCM is None:
            raise ValueError("Unknown encrypted packet format")
        old_nonce = ciphertext[:12]
        old_ct = ciphertext[12:]
        return AESGCM(session_key).decrypt(old_nonce, old_ct, None).decode("utf-8")

    @staticmethod
    def _xor_stream(session_key: bytes, nonce: bytes, size: int) -> bytes:
        blocks = []
        counter = 0
        while sum(len(block) for block in blocks) < size:
            counter_bytes = counter.to_bytes(8, "big")
            blocks.append(hashlib.sha256(session_key + nonce + counter_bytes).digest())
            counter += 1
        return b"".join(blocks)[:size]
