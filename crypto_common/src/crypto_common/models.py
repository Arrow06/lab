from dataclasses import dataclass


@dataclass(frozen=True)
class RsaKeys:
    public_key: str
    private_key: str


@dataclass(frozen=True)
class AesKey:
    key: str
    iv: str
