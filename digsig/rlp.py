#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Strict RLP encoding/decoding of bytes and nested lists (as pyrlp)."""


class RLPException(Exception):
    pass


class EncodingError(RLPException):
    pass


class DecodingError(RLPException):
    pass


class DeserializationError(RLPException):
    pass


class ObjectDeserializationError(DeserializationError):
    pass


def int_to_big_endian(value: int) -> bytes:
    """Minimal big-endian bytes of a non-negative integer (0 is empty)."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise EncodingError(f'Cannot serialize {value!r} as a non-negative integer')
    return value.to_bytes((value.bit_length() + 7) // 8, 'big')


def big_endian_to_int(value: bytes, strict: bool = True) -> int:
    if strict and value[:1] == b'\x00':
        raise DeserializationError('Invalid serialization (not minimal length)')
    return int.from_bytes(value, 'big')


def _length_prefix(length: int, offset: int) -> bytes:
    if length < 56:
        return bytes([offset + length])
    if length >= 256**8:
        raise EncodingError('Item too big to encode')
    length_bytes = int_to_big_endian(length)
    return bytes([offset + 55 + len(length_bytes)]) + length_bytes


def encode(item) -> bytes:
    if isinstance(item, (bytes, bytearray, memoryview)):
        item = bytes(item)
        if len(item) == 1 and item[0] < 0x80:
            return item
        return _length_prefix(len(item), 0x80) + item
    if isinstance(item, (list, tuple)):
        payload = b''.join(encode(element) for element in item)
        return _length_prefix(len(payload), 0xC0) + payload
    if isinstance(item, int) and not isinstance(item, bool):
        return encode(int_to_big_endian(item))
    raise EncodingError(f'Cannot encode object of type {type(item).__name__}')


def _consume_length_prefix(rlp, start):
    b0 = rlp[start]
    if b0 < 128:
        return (b'', bytes, 1, start)
    if b0 < 128 + 56:
        if b0 - 128 == 1 and rlp[start + 1] < 128:
            raise DecodingError('Encoded as short string although single byte was possible')
        return (rlp[start:start + 1], bytes, b0 - 128, start + 1)
    if b0 < 192:
        ll = b0 - 183
        if rlp[start + 1:start + 2] == b'\x00':
            raise DecodingError('Length starts with zero bytes')
        length = int.from_bytes(rlp[start + 1:start + 1 + ll], 'big')
        if length < 56:
            raise DecodingError('Long string prefix used for short string')
        return (None, bytes, length, start + 1 + ll)
    if b0 < 192 + 56:
        return (None, list, b0 - 192, start + 1)
    ll = b0 - 192 - 56 + 1
    if rlp[start + 1:start + 2] == b'\x00':
        raise DecodingError('Length starts with zero bytes')
    length = int.from_bytes(rlp[start + 1:start + 1 + ll], 'big')
    if length < 56:
        raise DecodingError('Long list prefix used for short list')
    return (None, list, length, start + 1 + ll)


def _consume_payload(rlp, start, type_, length):
    if type_ is bytes:
        return rlp[start:start + length], start + length
    items = []
    next_item_start = start
    end = next_item_start + length
    while next_item_start < end:
        _, item_type, item_length, item_start = _consume_length_prefix(rlp, next_item_start)
        item, next_item_start = _consume_payload(rlp, item_start, item_type, item_length)
        items.append(item)
    if next_item_start > end:
        raise DecodingError('List length prefix announced a too small length')
    return items, next_item_start


def decode(rlp):
    """Decode one RLP item exactly like ``rlp.decode`` (strict) of pyrlp.

    Byte strings are slices of the input, so HexBytes input yields HexBytes.
    """
    if not isinstance(rlp, (bytes, bytearray)):
        raise DecodingError(f'Can only decode RLP bytes, got type {type(rlp).__name__}')
    try:
        _, item_type, length, start = _consume_length_prefix(rlp, 0)
        item, end = _consume_payload(rlp, start, item_type, length)
    except IndexError:
        raise DecodingError('RLP string too short')
    if end != len(rlp):
        raise DecodingError(f'RLP string ends with {len(rlp) - end} superfluous bytes')
    return item
