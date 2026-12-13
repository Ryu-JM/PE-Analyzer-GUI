"""페이로드 복원에 쓰는 바이트 연산."""
from __future__ import annotations


def xor_bytes(data: bytes, key: bytes) -> bytes:
    """data ^ (key 반복). 큰 정수 XOR을 이용해 C 속도로 처리한다."""
    if not data:
        return b""
    if len(key) < len(data):
        key = (key * (len(data) // len(key) + 1))[:len(data)]
    n = len(data)
    return (int.from_bytes(data, "little") ^ int.from_bytes(key[:n], "little")).to_bytes(n, "little")
