"""Public data only. Ethereum Keccak-256, EIP-55, and secp256k1 signature recovery.

Ethereum Keccak-256 uses original Keccak padding byte 0x01 (not FIPS-202 SHA3-256 0x06).
No signing function or private-key handling exists in this module.
"""
import re

_MASK = (1 << 64) - 1
_ROT = (
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
)
_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)


def _rol(x: int, k: int) -> int:
    return ((x << k) | (x >> (64 - k))) & _MASK if k else x


def _sponge256(data: bytes, pad_byte: int) -> bytes:
    rate = 136
    buf = bytearray(data)
    buf.append(pad_byte)
    buf.extend(bytes(-len(buf) % rate))
    buf[-1] |= 0x80
    a = [0] * 25
    for start in range(0, len(buf), rate):
        for i in range(rate // 8):
            pos = start + i * 8
            a[i] ^= int.from_bytes(buf[pos:pos + 8], "little")
        for rc in _RC:
            c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
            d = [c[x - 1] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
            b = [0] * 25
            for i, rot in enumerate(_ROT):
                x, y = i % 5, i // 5
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol(a[i] ^ d[x], rot)
            for i in range(0, 25, 5):
                row = b[i:i + 5]
                for x in range(5):
                    a[i + x] = row[x] ^ (~row[(x + 1) % 5] & row[(x + 2) % 5])
            a[0] ^= rc
    return b"".join(x.to_bytes(8, "little") for x in a[:4])


def keccak256(data: bytes) -> bytes:
    """Ethereum Keccak-256 (padding byte 0x01)."""
    return _sponge256(data, 0x01)


def sha3_256_sponge(data: bytes) -> bytes:
    """FIPS-202 SHA3-256 through the same sponge (padding byte 0x06), for differential self-tests."""
    return _sponge256(data, 0x06)


def checksum_address(address: str) -> str:
    if not isinstance(address, str) or not re.fullmatch(r"0x[0-9a-fA-F]{40}", address):
        raise ValueError("Expected a 20-byte EVM address")
    body = address[2:].lower()
    digest = keccak256(body.encode("ascii")).hex()
    return "0x" + "".join(c.upper() if int(h, 16) >= 8 else c for c, h in zip(body, digest))


def strict_checksum_address(address: str) -> str:
    expected = checksum_address(address)
    if address != expected:
        raise ValueError("Address must be EIP-55 checksummed")
    return address.lower()


def normalize_address(address: str) -> str:
    expected = checksum_address(address)
    if address[2:] not in (address[2:].lower(), address[2:].upper(), expected[2:]):
        raise ValueError("Invalid mixed-case EIP-55 checksum")
    return address.lower()


P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def _add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    x, y = a
    u, v = b
    if x == u:
        if (y + v) % P == 0:
            return None
        slope = (3 * x * x * pow(2 * y, -1, P)) % P
    else:
        slope = ((v - y) * pow(u - x, -1, P)) % P
    w = (slope * slope - x - u) % P
    return w, (slope * (x - w) - y) % P


def _mul(k: int, point):
    result = None
    while k:
        if k & 1:
            result = _add(result, point)
        k >>= 1
        point = _add(point, point)
    return result


def personal_hash(message: str) -> bytes:
    body = message.encode("utf-8")
    return keccak256(b"\x19Ethereum Signed Message:\n" + str(len(body)).encode("ascii") + body)


def ecrecover(digest: bytes, signature: str) -> str:
    if len(digest) != 32 or not isinstance(signature, str) or not re.fullmatch(r"0x[0-9a-fA-F]{130}", signature):
        raise ValueError("Expected a 32-byte digest and a 65-byte hex signature")
    r, s, v = (int(signature[i:j], 16) for i, j in ((2, 66), (66, 130), (130, 132)))
    if v in (27, 28):
        v -= 27
    if v not in (0, 1) or not (0 < r < N and 0 < s < N):
        raise ValueError("Invalid signature scalars")
    y2 = (pow(r, 3, P) + 7) % P
    y = pow(y2, (P + 1) // 4, P)
    if y * y % P != y2:
        raise ValueError("Point off curve")
    if y % 2 != v:
        y = P - y
    inv = pow(r, -1, N)
    z = int.from_bytes(digest, "big")
    point = _add(_mul(s * inv % N, (r, y)), _mul(-z * inv % N, G))
    if point is None:
        raise ValueError("Point at infinity")
    public = b"".join(i.to_bytes(32, "big") for i in point)
    return "0x" + keccak256(public)[-20:].hex()


def check_attestation(address: str, expected: str, signed) -> str:
    if signed is None:
        return "NOT_PROVIDED"
    try:
        if isinstance(signed, dict) and signed.get("message") == expected:
            signer = ecrecover(personal_hash(expected), signed["signature"])
            if signer == normalize_address(address):
                return "SIG_VALID"
    except (ValueError, KeyError, TypeError):
        pass
    return "SIG_INVALID"
