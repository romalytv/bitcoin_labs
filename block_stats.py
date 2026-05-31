import sys
import struct
from collections import Counter
from io import BytesIO
import hashlib

def read_varint(buf: BytesIO) -> int:
    """
    функція читає перший байт кодованого числа і вирішує скільки байтів зайняти
    """
    first = buf.read(1)[0]
    if first < 0xfd:
        return first
    elif first == 0xfd:
        return struct.unpack("<H", buf.read(2))[0]
    elif first == 0xfe:
        return struct.unpack("<I", buf.read(4))[0]
    else:
        return struct.unpack("<Q", buf.read(8))[0]

def read_bytes(buf: BytesIO, n: int) -> bytes:
    data = buf.read(n)
    if len(data) != n:
        raise ValueError(f"Expected {n} bytes, got {len(data)}")
    return data

def classify_script(script: bytes) -> str:
    """
    Приймає сирі байти scriptPubKey і повертає рядок-мітку.
    Перевіряє байти напряму по шаблонах:
      OP_RETURN   — починається з  0x6a
      P2PK        — <33- чи 65-байтовий pubkey> OP_CHECKSIG
      P2PKH       — OP_DUP OP_HASH160 <20 байтів> OP_EQUALVERIFY OP_CHECKSIG
      P2SH        — OP_HASH160 <20 байтів> OP_EQUAL
      P2WPKH      — OP_0 <20 байтів>
      P2WSH       — OP_0 <32 байти>
      P2TR        — OP_1 <32 байти>
      Multisig    — <m> <pubkeys…> <n> OP_CHECKMULTISIG
      Nonstandard — все що не входить в шаблони
    """
    n = len(script)
    if n == 0:
        return "Nonstandard"

    if script[0] == 0x6a:
        return "OP_RETURN"

    # P2PK:
    if n == 35 and script[0] == 0x21 and script[34] == 0xac:
        return "P2PK"
    if n == 67 and script[0] == 0x41 and script[66] == 0xac:
        return "P2PK"

    # P2PKH:
    if (n == 25
            and script[0] == 0x76
            and script[1] == 0xa9
            and script[2] == 0x14
            and script[23] == 0x88
            and script[24] == 0xac):
        return "P2PKH"

    # P2SH:
    if (n == 23
            and script[0] == 0xa9
            and script[1] == 0x14
            and script[22] == 0x87):
        return "P2SH"

    # OP_0 = 0x00, OP_1 = 0x51, …, OP_16 = 0x60
    if n >= 4:
        version_op = script[0]
        push_len   = script[1]

        # OP_0 (0x00)
        if version_op == 0x00 and push_len + 2 == n:
            if push_len == 20:
                return "P2WPKH"
            if push_len == 32:
                return "P2WSH"
            return "Nonstandard"

        # OP_1 (0x51)
        if version_op == 0x51 and push_len == 32 and n == 34:
            return "P2TR"

        # всі інші версії 2-16 (0x52..0x60)
        if 0x51 <= version_op <= 0x60 and push_len + 2 == n:
            return "Nonstandard"

    # Multisig:
    if n > 3 and script[-1] == 0xae and 0x51 <= script[-2] <= 0x60:
        return _check_multisig(script)

    return "Nonstandard"

def _check_multisig(script: bytes) -> str:
    """перевіряє структуру 'Multisig' чи 'Nonstandard'."""
    n_sigs = script[-2] - 0x50  # кількість pubkeys
    m_op   = script[0]
    if not (0x51 <= m_op <= 0x60):
        return "Nonstandard"
    m_required = m_op - 0x50
    if m_required > n_sigs:
        return "Nonstandard"
    pos = 1
    end = len(script) - 2
    count = 0
    while pos < end:
        push = script[pos]
        if push == 0x21:   # компресований pubkey (33 байти)
            pos += 1 + 33
        elif push == 0x41:  # незкомпресований pubkey (65 байтів)
            pos += 1 + 65
        else:
            return "Nonstandard"
        count += 1

    if pos == end and count == n_sigs:
        return "Multisig"
    return "Nonstandard"

def parse_tx(buf: BytesIO):
    """
    Розбирає одну транзакцію з буфера та повертає список bytes - по одному scriptPubKey на кожен вихід
    """

    buf.read(4)

    # перевірка на segwit
    marker = buf.read(1)[0]
    is_segwit = False
    if marker == 0x00:
        flag = buf.read(1)[0]
        if flag != 0x01:
            raise ValueError(f"Unknown segwit flag: {flag}")
        is_segwit = True
        input_count = read_varint(buf)
    else:
        if marker < 0xfd:
            input_count = marker
        elif marker == 0xfd:
            input_count = struct.unpack("<H", buf.read(2))[0]
        elif marker == 0xfe:
            input_count = struct.unpack("<I", buf.read(4))[0]
        else:
            input_count = struct.unpack("<Q", buf.read(8))[0]

    # інпути
    for _ in range(input_count):
        buf.read(36)
        script_len = read_varint(buf)
        buf.read(script_len)
        buf.read(4)

    # аутпути
    output_count = read_varint(buf)
    scripts = []
    for _ in range(output_count):
        buf.read(8)
        script_len = read_varint(buf)
        spk = buf.read(script_len)
        scripts.append(spk)

    # segwit only для witness даних
    if is_segwit:
        for _ in range(input_count):
            item_count = read_varint(buf)
            for _ in range(item_count):
                item_len = read_varint(buf)
                buf.read(item_len)

    # locktime (4 байти)
    buf.read(4)

    return scripts

def parse_block(raw: bytes):
    """
    Парсить повносеріалізований блок
    """
    buf = BytesIO(raw)
    header_bytes = buf.read(80)
    # рахування хеш блоку
    block_hash = hashlib.sha256(hashlib.sha256(header_bytes).digest()).digest()
    block_hash_hex = block_hash[::-1].hex()

    tx_count = read_varint(buf)
    all_scripts = []
    for _ in range(tx_count):
        scripts = parse_tx(buf)
        all_scripts.extend(scripts)

    return block_hash_hex, tx_count, all_scripts

def print_report(height: str, block_hash: str, tx_count: int, scripts: list[bytes]):
    counts: Counter = Counter()
    for spk in scripts:
        label = classify_script(spk)
        counts[label] += 1

    total_outputs = len(scripts)

    print(f"\nBlock {height} ({block_hash})")
    print(f"Transactions: {tx_count}")
    print(f"Outputs: {total_outputs}\n")

    for label, cnt in counts.most_common():
        pct = cnt / total_outputs * 100
        print(f"{label:<14} {cnt:>6} {pct:>6.2f}%")
    print()
