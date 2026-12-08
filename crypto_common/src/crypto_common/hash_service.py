import hashlib
import hmac


class HashService:
    def compute_hash(self, text: str) -> str:
        return hashlib.sha256(text.encode("utf-8")).hexdigest()

    def verify(self, text: str, expected_hash: str) -> bool:
        return hmac.compare_digest(self.compute_hash(text), expected_hash.lower())
