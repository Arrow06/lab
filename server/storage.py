import itertools
import random
import threading

from crypto_common import AesKey, RsaKeys


class RsaKeyStorage:
    def __init__(self) -> None:
        self._keys: dict[int, RsaKeys] = {}
        self._ids = itertools.count(1)
        self._lock = threading.Lock()

    def add(self, keys: RsaKeys) -> int:
        with self._lock:
            key_id = next(self._ids)
            self._keys[key_id] = keys
            return key_id

    def get(self, key_id: int) -> RsaKeys | None:
        with self._lock:
            return self._keys.get(key_id)

    def get_random(self) -> tuple[int, RsaKeys] | None:
        with self._lock:
            if not self._keys:
                return None
            key_id = random.choice(list(self._keys))
            return key_id, self._keys[key_id]

    def __len__(self) -> int:
        with self._lock:
            return len(self._keys)


class SessionStorage:
    def __init__(self) -> None:
        self._sessions: dict[int, AesKey] = {}
        self._lock = threading.Lock()

    def add(self, session_id: int, aes_key: AesKey) -> bool:
        with self._lock:
            if session_id in self._sessions:
                return False
            self._sessions[session_id] = aes_key
            return True

    def get(self, session_id: int) -> AesKey | None:
        with self._lock:
            return self._sessions.get(session_id)
