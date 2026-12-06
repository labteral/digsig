#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""secp256k1 keys, recoverable signatures and public key recovery.

Every curve operation runs in libsecp256k1 through ``btclib-secp256k1``.
Signatures use the RFC 6979 nonce without extra entropy and a low ``s``,
so they are deterministic and byte-identical to eth-keys / eth-account.
"""

from btclib_secp256k1 import keys as _keys, recovery as _recovery

# Order of the secp256k1 group.
N = 115792089237316195423570985008687907852837564279074904382605163141518161494337


class BadSignature(ValueError):
    pass


def _private_key_bytes(private_key: bytes) -> bytes:
    private_key = bytes(private_key)
    if len(private_key) != 32:
        raise ValueError('Expected a 32-byte private key')
    if not 0 < int.from_bytes(private_key, 'big') < N:
        raise ValueError('Private key out of the secp256k1 range')
    return private_key


def private_key_to_public_key(private_key: bytes) -> bytes:
    """64-byte uncompressed public key (``x || y``, no ``04`` prefix)."""
    return _keys.pubkey_from_prvkey(_private_key_bytes(private_key), compressed=False)[1:]


def sign(msg_hash: bytes, private_key: bytes):
    """``(v, r, s)`` of a recoverable signature; ``v`` is the y-parity (0 or 1)."""
    msg_hash = bytes(msg_hash)
    if len(msg_hash) != 32:
        raise ValueError('The message hash must be exactly 32 bytes')
    signature, recovery_id = _recovery.sign(msg_hash, _private_key_bytes(private_key))
    if recovery_id not in (0, 1):
        # Only for a nonce point with x >= n (probability ~2**-127); such a
        # signature has no Ethereum ``v``.
        raise ValueError('Unsupported recovery id')
    return recovery_id, int.from_bytes(signature[:32], 'big'), int.from_bytes(signature[32:], 'big')


def recover(msg_hash: bytes, v: int, r: int, s: int) -> bytes:
    """64-byte public key that produced ``(r, s)`` over ``msg_hash``."""
    msg_hash = bytes(msg_hash)
    if len(msg_hash) != 32:
        raise ValueError('The message hash must be exactly 32 bytes')
    if v not in (0, 1):
        raise BadSignature(f'value of v, aka y-parity, was {v}, must be either 0 or 1')
    if not (0 <= r < N and 0 <= s < N):
        raise BadSignature('Signature r and s must be lower than the curve order')
    try:
        public_key = _recovery.recover(
            msg_hash, r.to_bytes(32, 'big') + s.to_bytes(32, 'big'), v, compressed=False)
    except ValueError as error:
        raise BadSignature('Invalid signature') from error
    return public_key[1:]
