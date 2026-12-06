#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Legacy (pre-EIP-2718) Ethereum transactions: signing, raw encoding,
hash and sender recovery.

Byte-identical to ``eth_account.Account.sign_transaction`` and
``recover_transaction`` for legacy transactions, with (EIP-155) or without
a chain id. Typed transactions (EIP-1559, EIP-2930...) are not supported.
"""

from collections.abc import Mapping
from typing import NamedTuple

from . import ethereum, rlp, secp256k1

_ALLOWED_KEYS = {'nonce', 'gasPrice', 'gas', 'to', 'value', 'data', 'chainId'}
_DEFAULTS = {'to': b'', 'value': 0, 'data': b'', 'chainId': None}
_REQUIRED_KEYS = _ALLOWED_KEYS.difference(_DEFAULTS)
_TYPED_KEYS = ('accessList', 'maxFeePerGas', 'maxPriorityFeePerGas', 'maxFeePerBlobGas',
               'blobVersionedHashes', 'authorizationList', 'type')
_SIGNED_FIELDS = ('nonce', 'gasPrice', 'gas', 'to', 'value', 'data', 'v', 'r', 's')
CHAIN_ID_OFFSET = 35
V_OFFSET = 27


class _SignedTransaction(NamedTuple):
    raw_transaction: bytes
    hash: bytes
    r: int
    s: int
    v: int


class SignedTransaction(_SignedTransaction):
    """A signed legacy transaction; also readable as ``signed['hash']``."""

    __slots__ = ()

    def __getitem__(self, index):
        if isinstance(index, str):
            return getattr(self, index)
        return super().__getitem__(index)


def _is_integer(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_int_or_prefixed_hexstr(value) -> bool:
    return _is_integer(value) or (isinstance(value, str) and value[:2] in ('0x', '0X'))


def _is_valid_to(value) -> bool:
    if value is None or value == b'' or value == '':
        return True
    if isinstance(value, (bytes, bytearray)):
        return len(value) == 20
    return ethereum.is_checksum_address(value)


_VALIDATORS = {
    'nonce': _is_int_or_prefixed_hexstr,
    'gasPrice': _is_int_or_prefixed_hexstr,
    'gas': _is_int_or_prefixed_hexstr,
    'to': _is_valid_to,
    'value': _is_int_or_prefixed_hexstr,
    'data': lambda value: isinstance(value, (int, str, bytes, bytearray)),
    'chainId': lambda value: value is None or _is_int_or_prefixed_hexstr(value),
}


def _hexstr(value: str) -> str:
    text = value[2:] if value[:2] in ('0x', '0X') else value
    int(text or '0', 16)
    return text


def _to_int(value) -> int:
    if isinstance(value, str):
        return int(_hexstr(value) or '0', 16)
    return int(value)


def _to_bytes(value) -> bytes:
    if isinstance(value, str):
        return ethereum.hex_to_bytes(_hexstr(value))
    if value is None:
        return b''
    if _is_integer(value):
        return ethereum.to_bytes(primitive=value)
    return bytes(value)


def _encode_int(value: int, name: str) -> bytes:
    if not _is_integer(value) or value < 0:
        raise rlp.EncodingError(f'Serialization failed because of field {name}')
    return rlp.int_to_big_endian(value)


def private_key_bytes(private_key) -> bytes:
    """32-byte private key from bytes, an int or hexadecimal text."""
    if _is_integer(private_key):
        if not 0 <= private_key < 2**256:
            raise ValueError('The private key must be exactly 32 bytes long')
        private_key = private_key.to_bytes(32, 'big')
    key = ethereum.hex_to_bytes(private_key)
    if len(key) != 32:
        raise ValueError('The private key must be exactly 32 bytes long')
    return key


def _unsigned_fields(transaction: Mapping):
    """Validated legacy fields and the chain id (None for pre-EIP-155)."""
    if any(key in transaction for key in _TYPED_KEYS):
        raise TypeError('Only legacy transactions (gasPrice, no type) are supported')
    missing = _REQUIRED_KEYS.difference(transaction.keys())
    if missing:
        raise TypeError(f'Transaction must include these fields: {missing!r}')
    superfluous = set(transaction.keys()).difference(_ALLOWED_KEYS)
    if superfluous:
        raise TypeError(f'Transaction must not include unrecognized fields: {superfluous!r}')
    invalid = {key: value for key, value in transaction.items() if not _VALIDATORS[key](value)}
    if invalid:
        raise TypeError(f'Transaction had invalid fields: {invalid!r}')
    filled = {**_DEFAULTS, **transaction}
    to = _to_bytes(filled['to'])
    if len(to) not in (0, 20):
        raise rlp.EncodingError('Serialization failed because of field to')
    fields = [
        _encode_int(_to_int(filled['nonce']), 'nonce'),
        _encode_int(_to_int(filled['gasPrice']), 'gasPrice'),
        _encode_int(_to_int(filled['gas']), 'gas'),
        to,
        _encode_int(_to_int(filled['value']), 'value'),
        _to_bytes(filled['data']),
    ]
    chain_id = None if filled['chainId'] is None else _to_int(filled['chainId'])
    return fields, chain_id


def _signing_hash(fields, chain_id) -> bytes:
    if chain_id is None:
        return ethereum.keccak256(rlp.encode(fields))
    return ethereum.keccak256(rlp.encode(fields + [_encode_int(chain_id, 'v'), b'', b'']))


def sign_transaction(transaction: Mapping, private_key) -> SignedTransaction:
    """Sign a legacy transaction dict.

    Keys: ``nonce``, ``gasPrice``, ``gas`` (required), ``to``, ``value``,
    ``data``, ``chainId`` (``None`` or absent: unprotected, ``v`` 27/28) and
    an optional ``from`` that must be the signer's checksum address.
    """
    if not isinstance(transaction, Mapping):
        raise TypeError(f'transaction_dict must be dict-like, got {transaction!r}')
    key = private_key_bytes(private_key)
    if 'from' in transaction:
        address = ethereum.private_key_to_address(key)
        if transaction['from'] != address:
            sender = transaction['from']
            sender = sender.decode() if isinstance(sender, bytes) else sender
            raise TypeError(f"from field must match key's {address}, but it was {sender}")
        transaction = {name: value for name, value in transaction.items() if name != 'from'}
    fields, chain_id = _unsigned_fields(transaction)
    v_raw, r, s = secp256k1.sign(_signing_hash(fields, chain_id), key)
    v = v_raw + V_OFFSET if chain_id is None else v_raw + CHAIN_ID_OFFSET + 2 * chain_id
    raw = rlp.encode(fields + [rlp.int_to_big_endian(v), rlp.int_to_big_endian(r),
                               rlp.int_to_big_endian(s)])
    return SignedTransaction(raw_transaction=raw, hash=ethereum.keccak256(raw), r=r, s=s, v=v)


def transaction_hash(raw_transaction) -> bytes:
    """Hash (keccak-256) of a raw signed transaction."""
    return ethereum.keccak256(ethereum.hex_to_bytes(raw_transaction))


def extract_chain_id(raw_v: int):
    """``(chain_id, v)`` with ``v`` in {27, 28}, as EIP-155 defines."""
    above_id_offset = raw_v - CHAIN_ID_OFFSET
    if above_id_offset < 0:
        if raw_v in {0, 1}:
            return None, raw_v + V_OFFSET
        if raw_v in {27, 28}:
            return None, raw_v
        raise ValueError(f'v {raw_v!r} is invalid, must be one of: 0, 1, 27, 28, 35+')
    chain_id, v_bit = divmod(above_id_offset, 2)
    return chain_id, v_bit + V_OFFSET


def decode_transaction(raw_transaction) -> dict:
    """Fields of a raw signed legacy transaction, strictly validated.

    Integers for ``nonce``, ``gasPrice``, ``gas``, ``value``, ``v``, ``r``
    and ``s``; bytes for ``to`` (empty for a contract creation) and ``data``.
    """
    raw = ethereum.hex_to_bytes(raw_transaction)
    if len(raw) > 0 and raw[0] <= 0x7F:
        raise TypeError('Typed transactions are not supported')
    items = rlp.decode(raw)
    if not isinstance(items, list) or len(items) != len(_SIGNED_FIELDS):
        length = len(items) if isinstance(items, list) else 'not a list'
        raise rlp.ObjectDeserializationError(
            'Deserialization failed because of underlying list ("Deserializing list length '
            f'({length}) does not match sedes ({len(_SIGNED_FIELDS)})")')
    values = {}
    for name, item in zip(_SIGNED_FIELDS, items):
        if name in ('to', 'data'):
            if isinstance(item, list):
                raise rlp.ObjectDeserializationError(
                    f'Deserialization failed because of field {name} '
                    '("Objects of type list cannot be deserialized")')
            if name == 'to' and len(item) not in (0, 20):
                raise rlp.ObjectDeserializationError(
                    f'Deserialization failed because of field to ("{type(item)} has invalid length")')
            values[name] = bytes(item)
            continue
        if len(item) > 0 and item[0:1] == b'\x00':
            raise rlp.ObjectDeserializationError(
                f'Deserialization failed because of field {name} '
                '("Invalid serialization (not minimal length)")')
        # As pyrlp: an empty list reads as 0 and other lists raise TypeError.
        values[name] = int.from_bytes(item or b'\x00', 'big')
    return values


def recover_transaction(raw_transaction) -> str:
    """Checksum address of the signer of a raw legacy transaction."""
    fields = decode_transaction(raw_transaction)
    chain_id, standard_v = extract_chain_id(fields['v'])
    unsigned = [rlp.int_to_big_endian(fields['nonce']), rlp.int_to_big_endian(fields['gasPrice']),
                rlp.int_to_big_endian(fields['gas']), fields['to'],
                rlp.int_to_big_endian(fields['value']), fields['data']]
    r, s = fields['r'], fields['s']
    if not (0 <= r < secp256k1.N and 0 <= s < secp256k1.N):
        raise secp256k1.BadSignature('Signature r and s must be lower than the curve order')
    return ethereum.public_key_to_address(
        secp256k1.recover(_signing_hash(unsigned, chain_id), standard_v - V_OFFSET, r, s))
