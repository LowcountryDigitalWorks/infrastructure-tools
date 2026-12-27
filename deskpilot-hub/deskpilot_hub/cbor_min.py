"""Minimal CBOR decoder/encoder for WebAuthn attestation objects and COSE keys."""
from __future__ import annotations


class CborError(ValueError):
    pass


def decode(data: bytes) -> object:
    value, offset = _decode(data, 0)
    if offset != len(data):
        raise CborError("CBOR_TRAILING_BYTES")
    return value


def encode(value: object) -> bytes:
    return _encode(value)


def _decode(data: bytes, offset: int) -> tuple[object, int]:
    if offset >= len(data):
        raise CborError("CBOR_TRUNCATED")
    initial = data[offset]
    major = initial >> 5
    additional = initial & 0x1F
    offset += 1
    if additional == 31:
        raise CborError("CBOR_INDEFINITE_UNSUPPORTED")
    length, offset = _read_length(data, offset, additional)
    if major == 0:
        return length, offset
    if major == 1:
        return -1 - length, offset
    if major == 2:
        end = offset + length
        if end > len(data):
            raise CborError("CBOR_TRUNCATED")
        return data[offset:end], end
    if major == 3:
        end = offset + length
        if end > len(data):
            raise CborError("CBOR_TRUNCATED")
        try:
            return data[offset:end].decode("utf-8"), end
        except UnicodeDecodeError as exc:
            raise CborError("CBOR_INVALID_UTF8") from exc
    if major == 4:
        items = []
        for _ in range(length):
            item, offset = _decode(data, offset)
            items.append(item)
        return items, offset
    if major == 5:
        mapping: dict = {}
        for _ in range(length):
            key, offset = _decode(data, offset)
            item, offset = _decode(data, offset)
            mapping[key] = item
        return mapping, offset
    if major == 6:
        tagged, offset = _decode(data, offset)
        return tagged, offset
    if major == 7:
        if additional == 20:
            return False, offset
        if additional == 21:
            return True, offset
        if additional == 22:
            return None, offset
        raise CborError("CBOR_SIMPLE_UNSUPPORTED")
    raise CborError("CBOR_MAJOR_UNSUPPORTED")


def _read_length(data: bytes, offset: int, additional: int) -> tuple[int, int]:
    if additional < 24:
        return additional, offset
    sizes = {24: 1, 25: 2, 26: 4, 27: 8}
    size = sizes.get(additional)
    if size is None:
        raise CborError("CBOR_LENGTH_UNSUPPORTED")
    end = offset + size
    if end > len(data):
        raise CborError("CBOR_TRUNCATED")
    return int.from_bytes(data[offset:end], "big"), end


def _encode(value: object) -> bytes:
    if value is False:
        return b"\xf4"
    if value is True:
        return b"\xf5"
    if value is None:
        return b"\xf6"
    if isinstance(value, bool):
        raise CborError("CBOR_BOOL")
    if isinstance(value, int):
        if value >= 0:
            return _encode_type(0, value)
        return _encode_type(1, -1 - value)
    if isinstance(value, bytes):
        return _encode_type(2, len(value)) + value
    if isinstance(value, str):
        encoded = value.encode("utf-8")
        return _encode_type(3, len(encoded)) + encoded
    if isinstance(value, list):
        out = _encode_type(4, len(value))
        for item in value:
            out += _encode(item)
        return out
    if isinstance(value, dict):
        out = _encode_type(5, len(value))
        for key, item in value.items():
            out += _encode(key)
            out += _encode(item)
        return out
    raise CborError("CBOR_ENCODE_UNSUPPORTED")


def _encode_type(major: int, length: int) -> bytes:
    prefix = major << 5
    if length < 24:
        return bytes([prefix | length])
    if length < 256:
        return bytes([prefix | 24, length])
    if length < 65536:
        return bytes([prefix | 25]) + length.to_bytes(2, "big")
    if length < 2**32:
        return bytes([prefix | 26]) + length.to_bytes(4, "big")
    return bytes([prefix | 27]) + length.to_bytes(8, "big")
