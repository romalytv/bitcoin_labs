# Лабораторна робота 3 — Статистика типів вихідних скриптів у блоці

## Опис

Програма читає серіалізований Bitcoin-блок у hex-форматі, розбирає його транзакції
та класифікує кожен вихід (`scriptPubKey`) за типом скрипту вручну — без
використання високорівневих функцій бібліотек.

### Типи, що розпізнаються:

| Тип         | Правило розпізнавання                                             |
|-------------|------------------------------------------------------------------|
| P2PK        | `<pubkey(33 or 65 B)> OP_CHECKSIG`                               |
| P2PKH       | `OP_DUP OP_HASH160 <20 B> OP_EQUALVERIFY OP_CHECKSIG`            |
| P2SH        | `OP_HASH160 <20 B> OP_EQUAL`                                     |
| P2WPKH      | `OP_0 <20 B>`                                                    |
| P2WSH       | `OP_0 <32 B>`                                                    |
| P2TR        | `OP_1 <32 B>`                                                    |
| Multisig    | `<m> <pubkeys…> <n> OP_CHECKMULTISIG`                            |
| OP_RETURN   | розпочинається байтом `0x6a`                                     |
| Nonstandard | все інше                                                         |

## Залежності

Стандартна бібліотека Python 3.9+. Жодних сторонніх пакетів не потрібно.

## Використання

### 1. Отримайте серіалізований блок через RPC вашої ноди

```bash
HASH=$(bitcoin-cli getblockhash <ВИСОТА>)
bitcoin-cli getblock $HASH 0 > block.hex
```

Аргумент `0` повертає блок як hex-рядок серіалізованих байтів.

### 2. Запустіть програму

```bash
python main.py block.hex <ВИСОТА>
```

Приклад:
```bash
python main.py block.hex 826421
```

### 3. Приклад виводу

```
Block 826421 (00000000000000000002a7c4c1e48d76c5a37902165a270156b7a8d72728a054)
Transactions: 3814
Outputs:      8927

  P2TR            4012   44.94%
  P2WPKH          3105   34.78%
  P2SH             901   10.09%
  P2PKH            612    6.86%
  OP_RETURN        211    2.36%
  P2WSH             71    0.80%
  Multisig           9    0.10%
  P2PK               4    0.04%
  Nonstandard        2    0.02%
```

Приклад виводу для 900000:

![img.png](images/img.png)

## Перевірка результатів

Для перевірки класифікації окремого виходу можна порівняти з нодою:

```bash
bitcoin-cli getrawtransaction <txid> true
```



Поле `type` у кожному елементі масиву `vout.scriptPubKey` має збігатися
з класифікацією програми.

## Архітектура

```
block_stats.py
├── read_varint()       — читає CompactSize integer з буфера
├── classify_script()   — класифікує bytes → мітка типу (власна логіка)
├── _check_multisig()   — перевіряє структуру bare multisig
├── parse_tx()          — парсить одну транзакцію (legacy + segwit BIP144)
├── parse_block()       — парсить заголовок блоку + усі транзакції
├── print_report()      — форматує та виводить звіт
└── main()              — читає файл, запускає парсинг і друкує звіт
```