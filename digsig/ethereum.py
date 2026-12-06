#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Ethereum keys, addresses, personal messages and v3 keystores.

Replacement for the parts of eth-account / eth-keys / eth-keyfile that
digsig and its consumers use, with byte-identical output. Curve operations
run in libsecp256k1 (``digsig.secp256k1``); keccak-256, scrypt, PBKDF2 and
AES-128-CTR come from pycryptodome.
"""

import hmac
import json
import os
import uuid

from Crypto.Cipher import AES
from Crypto.Hash import SHA1, SHA224, SHA256, SHA384, SHA512
from Crypto.Protocol.KDF import PBKDF2, scrypt
from Crypto.Util import Counter

from . import secp256k1
from .errors import InvalidSignatureError
from .hashing import hash_message, HashFunctions

KEYSTORE_KDFS = ('pbkdf2', 'scrypt')
_DKLEN = 32
_SCRYPT_R = 8
_SCRYPT_P = 1
_DEFAULT_WORK_FACTOR = {'pbkdf2': 1000000, 'scrypt': 262144}
_PBKDF2_HASHES = {'sha1': SHA1, 'sha224': SHA224, 'sha256': SHA256, 'sha384': SHA384,
                  'sha512': SHA512}


def keccak256(data: bytes) -> bytes:
    return hash_message(bytes(data), HashFunctions.KECCAK_256)


def hex_to_bytes(value) -> bytes:
    """Bytes from bytes-like or (optionally 0x-prefixed) hexadecimal text."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, str):
        text = value[2:] if value[:2] in ('0x', '0X') else value
        if len(text) % 2:
            text = '0' + text
        return bytes.fromhex(text)
    raise TypeError(f'Cannot convert {type(value).__name__} to bytes')


def to_checksum_address(address) -> str:
    """EIP-55 checksum form of a 20-byte address (bytes or hex text)."""
    if isinstance(address, (bytes, bytearray)) and len(address) == 20:
        lowered = bytes(address).hex()
    elif isinstance(address, str):
        text = address[2:] if address[:2] in ('0x', '0X') else address
        if len(text) != 40:
            raise ValueError(f'Unknown format {address!r}, attempted to normalize to a 20-byte address')
        lowered = text.lower()
        bytes.fromhex(lowered)
    else:
        raise ValueError(f'Unknown format {address!r}, attempted to normalize to a 20-byte address')
    digest = keccak256(lowered.encode('ascii')).hex()
    return '0x' + ''.join(
        char.upper() if int(digest[index], 16) > 7 else char
        for index, char in enumerate(lowered)
    )


def is_checksum_address(value) -> bool:
    if not isinstance(value, str) or len(value) != 42 or value[:2] != '0x':
        return False
    try:
        return value == to_checksum_address(value)
    except ValueError:
        return False


def public_key_to_address(public_key: bytes) -> str:
    """Checksum address of a 64-byte uncompressed public key."""
    if len(public_key) != 64:
        raise ValueError('Expected a 64-byte public key')
    return to_checksum_address(keccak256(public_key)[-20:])


def private_key_to_address(private_key: bytes) -> str:
    return public_key_to_address(secp256k1.private_key_to_public_key(private_key))


def to_bytes(primitive=None, hexstr=None, text=None) -> bytes:
    """Bytes of exactly one of a primitive (bytes, int, bool), hex text or text."""
    if sum(value is not None for value in (primitive, hexstr, text)) != 1:
        raise TypeError('Exactly one of primitive, hexstr or text is required')
    if text is not None:
        return text.encode('utf-8')
    if hexstr is not None:
        return hex_to_bytes(hexstr)
    if isinstance(primitive, bool):
        return b'\x01' if primitive else b'\x00'
    if isinstance(primitive, (bytes, bytearray, memoryview)):
        return bytes(primitive)
    if isinstance(primitive, int):
        return hex_to_bytes(hex(primitive))
    raise TypeError('The primitive argument must be bytes, bytearray, int or bool')


def defunct_hash_message(primitive=None, hexstr=None, text=None) -> bytes:
    """EIP-191 version ``E`` (personal_sign) hash of a message."""
    message = to_bytes(primitive, hexstr, text)
    return keccak256(b'\x19Ethereum Signed Message:\n' + str(len(message)).encode('ascii') + message)


def sign_hash(private_key: bytes, message_hash: bytes) -> bytes:
    """65-byte ``r || s || v`` signature of a hash, ``v`` in {27, 28}."""
    v, r, s = secp256k1.sign(message_hash, private_key)
    return r.to_bytes(32, 'big') + s.to_bytes(32, 'big') + bytes([v + 27])


def sign_message(private_key: bytes, message) -> bytes:
    """personal_sign signature of ``message`` (bytes or text)."""
    if isinstance(message, str):
        message = message.encode('utf-8')
    return sign_hash(private_key, defunct_hash_message(primitive=message))


def standard_v(v: int) -> int:
    """y-parity of a legacy, EIP-155 or raw ``v`` value."""
    if v in (0, 1):
        return v
    if v in (27, 28):
        return v - 27
    if v >= 35:
        return (v - 35) % 2
    raise InvalidSignatureError(f'v {v!r} is invalid, must be one of: 0, 1, 27, 28, 35+')


def recover_public_key(message_hash: bytes, v: int, r: int, s: int) -> bytes:
    """64-byte public key; ``v`` is the raw y-parity (0 or 1)."""
    try:
        return secp256k1.recover(bytes(message_hash), v, r, s)
    except ValueError as error:
        raise InvalidSignatureError(str(error)) from error


def recover_hash(message_hash, signature) -> str:
    """Checksum address that signed ``message_hash`` (65-byte signature)."""
    message_hash = hex_to_bytes(message_hash)
    if len(message_hash) != 32:
        raise ValueError('The message hash must be exactly 32-bytes')
    signature = hex_to_bytes(signature)
    if len(signature) != 65:
        raise InvalidSignatureError('Expected a 65-byte signature')
    v = standard_v(signature[64])
    return public_key_to_address(recover_public_key(
        message_hash, v, int.from_bytes(signature[:32], 'big'),
        int.from_bytes(signature[32:64], 'big')))


def recover_message(message, signature) -> str:
    """Checksum address of a personal_sign signature of ``message`` bytes."""
    if isinstance(message, str):
        message = message.encode('utf-8')
    return recover_hash(defunct_hash_message(primitive=message), signature)


def _password_bytes(password) -> bytes:
    if isinstance(password, str):
        return password.encode('utf-8')
    if isinstance(password, (bytes, bytearray)):
        return bytes(password)
    raise TypeError(f'Unsupported password type {type(password).__name__}')


def _scrypt(password: bytes, salt: bytes, n: int, r: int, p: int, dklen: int) -> bytes:
    return scrypt(password, salt, dklen, N=n, r=r, p=p)


def _pbkdf2(password: bytes, salt: bytes, iterations: int, dklen: int,
            hash_name: str = 'sha256') -> bytes:
    if hash_name not in _PBKDF2_HASHES:
        raise ValueError(f'Unsupported PBKDF2 hash: {hash_name}')
    return PBKDF2(password, salt, dklen, count=iterations,
                  hmac_hash_module=_PBKDF2_HASHES[hash_name])


def _aes_128_ctr(data: bytes, key: bytes, iv: bytes) -> bytes:
    # As eth-keyfile: the IV is the initial value of a 128-bit counter.
    counter = Counter.new(128, initial_value=int.from_bytes(iv, 'big'))
    return AES.new(key, AES.MODE_CTR, counter=counter).encrypt(data)


def _normalize_keys(value):
    if isinstance(value, dict):
        return {(key.lower() if isinstance(key, str) else key): _normalize_keys(item)
                for key, item in value.items()}
    return value


def encrypt_keystore(private_key: bytes, password, kdf: str = None,
                     iterations: int = None) -> dict:
    """Version 3 keystore of a 32-byte key (scrypt by default, like eth-account)."""
    private_key = bytes(private_key)
    if len(private_key) != 32:
        raise ValueError('Expected a 32-byte private key')
    if kdf is None:
        kdf = os.getenv('ETH_ACCOUNT_KDF', 'scrypt')
    if kdf not in KEYSTORE_KDFS:
        raise ValueError(f"Invalid KDF type: {kdf}. Must be one of 'pbkdf2' or 'scrypt'")
    password = _password_bytes(password)
    work_factor = iterations if iterations is not None else _DEFAULT_WORK_FACTOR[kdf]
    if int.from_bytes(private_key, 'big') > secp256k1.N - 1:
        raise ValueError('Invalid private key, exceeds the maximum secp256k1 key')
    salt = os.urandom(16)
    if kdf == 'pbkdf2':
        derived_key = _pbkdf2(password, salt, work_factor, _DKLEN)
        kdfparams = {'c': work_factor, 'dklen': _DKLEN, 'prf': 'hmac-sha256',
                     'salt': salt.hex()}
    else:
        derived_key = _scrypt(password, salt, work_factor, _SCRYPT_R, _SCRYPT_P, _DKLEN)
        kdfparams = {'dklen': _DKLEN, 'n': work_factor, 'r': _SCRYPT_R,
                     'p': _SCRYPT_P, 'salt': salt.hex()}
    iv = os.urandom(16)
    ciphertext = _aes_128_ctr(private_key, derived_key[:16], iv)
    mac = keccak256(derived_key[16:32] + ciphertext)
    return {
        'address': private_key_to_address(private_key)[2:],
        'crypto': {
            'cipher': 'aes-128-ctr',
            'cipherparams': {'iv': iv.hex()},
            'ciphertext': ciphertext.hex(),
            'kdf': kdf,
            'kdfparams': kdfparams,
            'mac': mac.hex(),
        },
        'id': str(uuid.uuid4()),
        'version': 3,
    }


def decrypt_keystore(keystore, password) -> bytes:
    """Private key bytes of a version 3 keystore (dict or JSON text)."""
    if isinstance(keystore, (str, bytes, bytearray)):
        keystore = json.loads(keystore)
    elif not isinstance(keystore, dict):
        raise TypeError('The keyfile should be supplied as a JSON string, or a dictionary.')
    password = _password_bytes(password)
    keystore = _normalize_keys(keystore)
    if keystore['version'] != 3:
        raise NotImplementedError('Only version 3 keystores are supported')
    crypto = keystore['crypto']
    params = crypto['kdfparams']
    if crypto['kdf'] == 'pbkdf2':
        should_be_hmac, _, hash_name = params['prf'].partition('-')
        if should_be_hmac != 'hmac':
            raise ValueError(f"Unsupported PBKDF2 PRF: {params['prf']}")
        derived_key = _pbkdf2(password, hex_to_bytes(params['salt']), params['c'],
                              params['dklen'], hash_name)
    elif crypto['kdf'] == 'scrypt':
        derived_key = _scrypt(password, hex_to_bytes(params['salt']), params['n'],
                              params['r'], params['p'], params['dklen'])
    else:
        raise TypeError(f"Unsupported key derivation function: {crypto['kdf']}")
    ciphertext = hex_to_bytes(crypto['ciphertext'])
    if not hmac.compare_digest(keccak256(derived_key[16:32] + ciphertext),
                               hex_to_bytes(crypto['mac'])):
        raise ValueError('MAC mismatch')
    return _aes_128_ctr(ciphertext, derived_key[:16], hex_to_bytes(crypto['cipherparams']['iv']))
