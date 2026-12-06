"""Ethereum mode against fixtures produced by digsig 2.2610.0 on eth-account.

The fixture was generated with digsig 2.2610.0, eth-account 0.14.0,
eth-keys 0.8.0, eth-keyfile 0.10.0 and pycryptodome 3.24.1. Every value must
match byte for byte. Malformed signatures that eth-keys rejected with its own
ValidationError now raise InvalidSignatureError.
"""
import json
from pathlib import Path

import pytest

from digsig import EcdsaFormats, EcdsaModes, EcdsaPrivateKey, ethereum, secp256k1
from digsig.errors import InvalidSignatureError

GOLDEN = json.loads((Path(__file__).parent / 'fixtures' / 'ethereum_golden.json').read_text())
ETH = EcdsaModes.SECP256K1_KECCAK_256_ETHEREUM


@pytest.mark.parametrize('entry', GOLDEN['keys'], ids=lambda entry: entry['private'][:8])
def test_keys_addresses_and_signatures(entry):
    private = bytes.fromhex(entry['private'])
    key = EcdsaPrivateKey(key=private, mode=ETH, key_format=EcdsaFormats.RAW_VALUE)
    assert key.public_key.public_bytes.hex() == entry['public']
    assert key.public_key.ethereum_address == entry['digsig_address']
    assert ethereum.private_key_to_address(private) == entry['checksum_address']
    assert ethereum.to_checksum_address(entry['keys_address']) == entry['checksum_address']
    for case in entry['signatures']:
        message = bytes.fromhex(case['message'])
        assert ethereum.defunct_hash_message(message).hex() == case['defunct_hash']
        assert key.sign(message).hex() == case['signature']
        key.public_key.verify(message, case['signature'])
        assert ethereum.recover_message(message, case['signature']) == entry['checksum_address']
    for case in entry['hash_signatures']:
        assert list(secp256k1.sign(bytes.fromhex(case['hash']), private)) == case['vrs']


@pytest.mark.parametrize('case', GOLDEN['verify'], ids=lambda case: case['name'])
def test_verify_outcomes(case):
    key = EcdsaPrivateKey(key=12345, mode=ETH, key_format=EcdsaFormats.RAW_VALUE)
    message, signature = bytes.fromhex(case['message']), bytes.fromhex(case['signature'])
    if case['result'] == 'valid':
        assert key.public_key.verify(message, signature) is None
    else:
        assert case['result'] in ('InvalidSignatureError', 'ValidationError')
        with pytest.raises(InvalidSignatureError):
            key.public_key.verify(message, signature)


def _signature(case):
    for verify in GOLDEN['verify']:
        if verify['name'] == case['name']:
            signature = verify['signature']
    return {'bytes': bytes.fromhex(signature), 'hex': signature, '0xhex': '0x' + signature}[case['form']]


@pytest.mark.parametrize('case', GOLDEN['recover_message'], ids=lambda case: f"{case['name']}-{case['form']}")
def test_recover_message_outcomes(case):
    message = bytes.fromhex(case['message'])
    if 'ok' in case['result']:
        assert ethereum.recover_message(message, _signature(case)) == case['result']['ok']
    else:
        with pytest.raises(Exception):
            ethereum.recover_message(message, _signature(case))


@pytest.mark.parametrize('case', GOLDEN['keystores'], ids=lambda case: case['keystore']['crypto']['kdf'])
def test_old_keystores_decrypt(case):
    assert ethereum.decrypt_keystore(case['keystore'], case['password']).hex() == case['private']
    assert ethereum.decrypt_keystore(json.dumps(case['keystore']), case['password']).hex() == case['private']
    with pytest.raises(ValueError, match='MAC mismatch'):
        ethereum.decrypt_keystore(case['keystore'], case['password'] + '-wrong')
    key = EcdsaPrivateKey(key=json.dumps(case['keystore']), password=case['password'], mode=ETH,
                          key_format=EcdsaFormats.ETHEREUM_JSON)
    assert key.private_bytes.hex() == case['private']


def test_new_keystore_has_the_old_layout():
    old = GOLDEN['keystores'][-1]['keystore']
    new = EcdsaPrivateKey(key=777, mode=ETH, key_format=EcdsaFormats.RAW_VALUE).get_ethereum_account()
    assert new['address'] == old['address']
    assert new['crypto']['kdfparams'].keys() == old['crypto']['kdfparams'].keys()
    for name in ('dklen', 'n', 'r', 'p'):
        assert new['crypto']['kdfparams'][name] == old['crypto']['kdfparams'][name]
    assert {key: value for key, value in new.items() if key not in ('crypto', 'id')} == \
        {key: value for key, value in old.items() if key not in ('crypto', 'id')}
    assert sorted(new['crypto']) == sorted(old['crypto'])
    assert ethereum.decrypt_keystore(new, '') == (777).to_bytes(32, 'big')
