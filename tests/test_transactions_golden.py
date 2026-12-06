"""Legacy transactions and RLP against eth-account 0.14.0 + rlp 5.0.0.

legacy_transactions_golden.json was produced with eth-account 0.14.0,
eth-keys 0.8.0, rlp 5.0.0 and hexbytes 2.0.0: 300 signed legacy
transactions (with and without EIP-155 chain ids, contract creations, 0-20000
data bytes, ``from`` present) and 1200 mutated raw transactions with the
outcome of ``Account.recover_transaction`` and ``rlp.decode``.
"""
import hashlib
import json
from pathlib import Path

import pytest

from digsig import ethereum, rlp, transactions

TX_GOLDEN = json.loads(
    (Path(__file__).parent / 'fixtures' / 'legacy_transactions_golden.json').read_text())


def _tx(stored):
    tx = dict(stored)
    tx['data'] = bytes.fromhex(tx['data'])
    if isinstance(tx['to'], dict):
        tx['to'] = bytes.fromhex(tx['to']['bytes'])
    return tx


@pytest.mark.parametrize('entry', TX_GOLDEN['transactions'], ids=lambda entry: entry['hash'][:10])
def test_signed_transactions_are_byte_identical(entry):
    signed = transactions.sign_transaction(_tx(entry['tx']), bytes.fromhex(entry['key']))
    assert signed.raw_transaction.hex() == entry['raw']
    assert signed.hash.hex() == entry['hash']
    assert signed['hash'] == signed.hash
    assert (signed.v, str(signed.r), str(signed.s)) == (entry['v'], entry['r'], entry['s'])
    assert transactions.transaction_hash(signed.raw_transaction) == signed.hash
    assert transactions.recover_transaction(signed.raw_transaction) == entry['sender']
    assert transactions.recover_transaction('0x' + entry['raw']) == entry['sender']
    decoded = transactions.decode_transaction(signed.raw_transaction)
    assert (decoded['v'], decoded['r'], decoded['s']) == (signed.v, signed.r, signed.s)


def _decoded_digest(value):
    def encode(item):
        return [encode(element) for element in item] if isinstance(item, list) else bytes(item).hex()
    return hashlib.sha256(json.dumps(encode(value)).encode()).hexdigest()


def _outcome(fn):
    try:
        return {'ok': fn()}
    except Exception as error:  # noqa: BLE001
        return {'error': type(error).__name__, 'message': str(error)}


def test_mutated_transactions_recover_and_decode_like_eth_account():
    for case in TX_GOLDEN['mutations']:
        raw = bytes.fromhex(case['raw'])
        assert _outcome(lambda: _decoded_digest(rlp.decode(raw))) == case['decode'], case
        if case['recover'] is None:
            continue
        recovered = _outcome(lambda: transactions.recover_transaction(raw))
        if 'ok' in case['recover']:
            assert recovered == case['recover'], case
        else:
            assert 'error' in recovered, case
            assert recovered['error'] == case['recover']['error'], case
            if recovered['error'] != 'BadSignature':
                assert recovered['message'] == case['recover']['message'], case


def test_invalid_transactions_are_rejected():
    tx = {'nonce': 0, 'gasPrice': 1, 'gas': 21000, 'to': b'', 'value': 0, 'data': b''}
    key = (1).to_bytes(32, 'big')
    with pytest.raises(TypeError):
        transactions.sign_transaction(dict(tx, type=2), key)
    with pytest.raises(TypeError):
        transactions.sign_transaction(dict(tx, gasLimit=1), key)
    with pytest.raises(TypeError):
        transactions.sign_transaction({'nonce': 0}, key)
    with pytest.raises(TypeError, match="from field must match"):
        transactions.sign_transaction(dict(tx, **{'from': ethereum.private_key_to_address(
            (2).to_bytes(32, 'big'))}), key)
    with pytest.raises(rlp.EncodingError):
        transactions.sign_transaction(dict(tx, nonce=-1), key)
    with pytest.raises(ValueError):
        transactions.sign_transaction(tx, b'\x01' * 31)
    with pytest.raises(TypeError, match='Typed'):
        transactions.recover_transaction(b'\x02\xc0')
    assert transactions.sign_transaction(tx, 1) == transactions.sign_transaction(tx, key)
    assert transactions.sign_transaction(tx, '0x' + key.hex()) == transactions.sign_transaction(tx, key)


@pytest.mark.parametrize('item, encoded', [
    (b'', '80'), (b'\x00', '00'), (b'\x7f', '7f'), (b'\x80', '8180'), (b'dog', '83646f67'),
    ([], 'c0'), ([b'cat', b'dog'], 'c88363617483646f67'), (b'a' * 56, 'b838' + '61' * 56),
    ([[], [[]], [[], [[]]]], 'c7c0c1c0c3c0c1c0'), (0, '80'), (15, '0f'), (1024, '820400'),
    (b'a' * 1024, 'b90400' + '61' * 1024), ([b'a' * 60], 'f83eb83c' + '61' * 60),
])
def test_rlp_vectors(item, encoded):
    assert rlp.encode(item).hex() == encoded
    if not isinstance(item, int):
        assert rlp.decode(bytes.fromhex(encoded)) == item


@pytest.mark.parametrize('data', ['', '8100', 'b80100', 'b90038' + '61' * 56, 'f80101', '8261',
                                  '80ff', 'c2', 'f8020000'])
def test_rlp_strict_decoding(data):
    with pytest.raises(rlp.DecodingError):
        rlp.decode(bytes.fromhex(data))


def test_rlp_rejects_unencodable_values():
    for value in (-1, True, 'text', 1.5, None):
        with pytest.raises(rlp.EncodingError):
            rlp.encode(value)
