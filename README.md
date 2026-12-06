<h1 align="center">
DigSig
</h1>

<p align="center">
    <a href="https://pepy.tech/project/digsig/"><img alt="Downloads" src="https://img.shields.io/badge/dynamic/json?style=flat-square&maxAge=3600&label=downloads&query=$.total_downloads&url=https://api.pepy.tech/api/projects/digsig"></a>
    <a href="https://pypi.python.org/pypi/digsig/"><img alt="PyPi" src="https://img.shields.io/pypi/v/digsig.svg?style=flat-square"></a>
    <a href="https://github.com/labteral/digsig/releases"><img alt="GitHub releases" src="https://img.shields.io/github/release/labteral/digsig.svg?style=flat-square"></a>
    <a href="https://github.com/labteral/digsig/blob/master/LICENSE"><img alt="License" src="https://img.shields.io/github/license/labteral/digsig.svg?style=flat-square&color=green"></a>
</p>

<h3 align="center">
<b>Digital signatures with Python</b>
</h3>

<p align="center">
    <a href="https://www.buymeacoffee.com/brunneis" target="_blank"><img src="https://cdn.buymeacoffee.com/buttons/default-orange.png" alt="Buy Me A Coffee" height="35px"></a>
</p>

The private key detection is automatic with the class `PrivateKey`. It currently works with RSA (`X.509` with `PKCS#12` files: `.p12`, or `.pfx`) and with ECDSA (Ethereum account exported in a `JSON` file).

## Install
```bash
pip install digsig
```

# Load keys
## Automatic detection
RSA (X.509)
```python
from digsig import PrivateKey, PublicKey

private_key = PrivateKey.get_instance('fnmt.p12', 'p4ssw0rd')
signature = private_key.sign('message')

# public_key = private_key.public_key
public_key = PublicKey.get_instance('fnmt.pem')
```

ECDSA (Ethereum)
```python
from digsig import PrivateKey, PublicKey

private_key = PrivateKey.get_instance('ethereum.json', 'p4ssw0rd')

signature = private_key.sign('message')

public_key = private_key.public_key
```

## RSA
```python
from digsig import RsaPrivateKey, RsaModes, RsaFormats

private_key = RsaPrivateKey('fnmt.p12', 'p4ssw0rd', mode=RsaModes.PSS_MGF1_SHA3_256)
signature = private_key.sign('message')

# public_key = private_key.public_key
public_key = RsaPublicKey('fnmt.pem', mode=RsaModes.PSS_MGF1_SHA3_256)
```

## ECDSA
```python
from digsig import EcdsaPrivateKey, EcdsaModes

private_key = EcdsaPrivateKey('account.json', 'p4ssw0rd', mode=EcdsaModes.SECP256K1_SHA3_256)
signature = private_key.sign('message')

public_key = private_key.public_key
```

# Verify signature
```python
from digsig.errors import InvalidSignatureError

try:
    public_key.verify(signature)
except InvalidSignatureError:
    print('Invalid signature.')
```

# Generate keys
## RSA
```python
from digsig import RsaPrivateKey, RsaModes

private_key = RsaPrivateKey(mode=RsaModes.PSS_MGF1_SHA256)
public_key = private_key.public_key
```

## ECDSA
```python
from digsig import EcdsaPrivateKey, EcdsaModes

private_key = EcdsaPrivateKey(mode=EcdsaModes.SECP256K1_KECCAK_256_ETHEREUM)
public_key = private_key.public_key
```

# Export keys
## RSA
```python
private_pem = private_key.private_pem
public_pem = private_key.public_key.public_pem
```

## ECDSA
```python
private_value = private_key.private_value
private_value_bytes = private_key.private_value_bytes
private_value_hex = private_key.private_value_hex
private_value_base64 = private_key.private_value_base64
ethereum_keystore = private_key.get_ethereum_account()

public_value = private_key.public_key.public_value
public_bytes = private_key.public_key.public_bytes
public_base64 = private_key.public_key.public_base64
ethereum_address = private_key.public_key.ethereum_address
```
# Supported modes
## RSA
> To-Do

## ECDSA
> To-Do


# Supported formats
## RSA
> To-Do

## ECDSA
> To-Do

# Ethereum
The `SECP256K1_KECCAK_256_ETHEREUM` mode and the modules below produce the same bytes as eth-account / eth-keys:
curve operations run in [libsecp256k1](https://github.com/bitcoin-core/secp256k1) (through `btclib-secp256k1`,
deterministic RFC 6979 signatures with low `s`), and keccak-256, scrypt, PBKDF2 and AES-128-CTR come from
pycryptodome.

## Keys, addresses and messages (`digsig.ethereum`)
```python
from digsig import ethereum

address = ethereum.private_key_to_address(private_key)    # EIP-55 checksum address
ethereum.to_checksum_address('0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed')
ethereum.keccak256(b'data')

signature = ethereum.sign_message(private_key, b'message')  # personal_sign, 65 bytes r || s || v (27/28)
ethereum.recover_message(b'message', signature)             # checksum address of the signer
signature = ethereum.sign_hash(private_key, message_hash)   # any 32-byte hash
ethereum.recover_hash(message_hash, signature)
```

## Keystores (version 3)
Compatible both ways with eth-account / geth keystores (scrypt by default, or PBKDF2; AES-128-CTR).
```python
keystore = ethereum.encrypt_keystore(private_key, 'p4ssw0rd')               # scrypt, n=262144
keystore = ethereum.encrypt_keystore(private_key, 'p4ssw0rd', kdf='pbkdf2')
private_key = ethereum.decrypt_keystore(keystore, 'p4ssw0rd')               # dict or JSON text
```

## Legacy transactions (`digsig.transactions`)
Legacy (pre-EIP-2718) transactions, with an EIP-155 chain id or unprotected (`v` 27/28).
```python
from digsig import transactions

signed = transactions.sign_transaction({
    'nonce': 0, 'gasPrice': 10**9, 'gas': 21000,
    'to': '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed', 'value': 0, 'data': b'',
    'chainId': 1,  # omit (or None) for an unprotected transaction
}, private_key)
signed.raw_transaction   # bytes for eth_sendRawTransaction
signed.hash              # keccak-256 of the raw transaction
signed.v, signed.r, signed.s

transactions.recover_transaction(signed.raw_transaction)  # checksum address of the sender
transactions.decode_transaction(signed.raw_transaction)   # dict of the nine fields
transactions.transaction_hash(signed.raw_transaction)
```

## RLP (`digsig.rlp`)
```python
from digsig import rlp

rlp.encode([b'cat', b'dog', 1024])   # bytes, lists and non-negative integers
rlp.decode(data)                     # strict: non-canonical encodings raise rlp.DecodingError
```
