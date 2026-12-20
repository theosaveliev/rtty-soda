# rtty-soda

A PyNaCl frontend with custom encodings, compression, and key derivation.


#### Features

- Public key encryption (Curve25519-XSalsa20-Poly1305)
- Secret key encryption (XSalsa20-Poly1305)
- Key derivation (Argon2id-Blake2b)
- Text compression:
  - brotli (Brotli)
  - zstd (Zstandard)
  - zlib (Deflate)
  - bz2 (Bzip2)
  - lzma (LZMA)
  - raw (No compression)
- Custom encodings:
  - base10 (Decimal)
  - base26 (Latin)
  - base31 (Cyrillic)
  - base32 (RFC 4648)
  - base36 (Latin with digits)
  - base64 (RFC 4648)
  - base85 (RFC 1924)
  - binary (Raw bytes)


## Installation
#### Package manager

1. [Install uv](https://docs.astral.sh/uv/getting-started/installation/)
2. Install rtty-soda:
   ```
   % uv tool install "rtty-soda[cli]"
   ```
3. Remove rtty-soda:
   ```
   % uv tool uninstall rtty-soda
   ```

#### Docker

```
% docker run -it --rm -h rtty-soda -v .:/app/host nett/rtty-soda:0.8.0
```


## Getting help

All commands have `[-h | --help]` option.

```
% soda
Usage: soda [OPTIONS] COMMAND [ARGS]...

Options:
  --version   Show the version and exit.
  -h, --help  Show this message and exit.

Commands:
  compression            List compression libs.
  decrypt-password (dp)  Decrypt message (password).
  decrypt-public (d)     Decrypt message (public).
  decrypt-secret (ds)    Decrypt message (secret).
  encodings              List encodings.
  encrypt-password (ep)  Encrypt message (password).
  encrypt-public (e)     Encrypt message (public).
  encrypt-secret (es)    Encrypt message (secret).
  genkey                 Generate private/secret key.
  google-auth (ga)       Google Authenticator TOTP.
  kdf                    Key derivation function.
  kdf-profiles           List KDF profiles.
  pubkey                 Get public key.
```

Some commands have aliases, so `% soda encrypt-password ...` and `% soda ep ...`
are equivalent.


## Public key encryption
#### Key generation

```
% soda genkey | tee alice | soda pubkey - | tee alice_pub
XbM3+KofB9VtSJ1banhC7amvk6zczPh/DsA+wdM/+yI=

% soda genkey | tee bob | soda pubkey - | tee bob_pub
ME1uoYtVZiN4hzBpLBLmzsqGUQ2xDxfiAD7XIswbRFM=

% soda genkey -h
Usage: soda genkey [OPTIONS]

  Generate private/secret key.

Options:
  -s, --key-passphrase TEXT  Private/secret key passphrase.
  -e, --encoding ENCODING    See `soda encodings`.  [default: base64]
  -o, --output-file FILE     Write output to file.
  -g, --group-len INTEGER    [default: 0]
  --line-len INTEGER         [default: 80]
  -v, --verbose              Show verbose output.
  -h, --help                 Show this message and exit.
```

#### Encryption

Alice sends the message to Bob:

```
% cat message
A telegraph key is a specialized electrical switch used by a trained operator to
transmit text messages in Morse code in a telegraphy system.
The first telegraph key was invented by Alfred Vail, an associate of Samuel Morse.
(c) Wikipedia

% soda encrypt-public alice bob_pub message | tee encrypted | cut -c 1-80
giG5z07qEtEe+i1lWhqWRGevVEkp2EK+qlAykja3eJfioNxmHat714q55K6DHa+c5y9p1FTnmowDfzGm

% soda encrypt-public -h
Usage: soda encrypt-public [OPTIONS] PRIVATE_KEY_FILE PUBLIC_KEY_FILE
                           MESSAGE_FILE

  Encrypt message (public).

Options:
  -t, --text                     Treat message as text (binary if not
                                 specified).
  -s, --key-passphrase TEXT      Private/secret key passphrase.
  --key-encoding ENCODING        See `soda encodings`.  [default: base64]
  -e, --data-encoding ENCODING   See `soda encodings`.  [default: base64]
  -c, --compression COMPRESSION  See `soda compression`.  [default: brotli]
  -o, --output-file FILE         Write output to file.
  -g, --group-len INTEGER        [default: 0]
  --line-len INTEGER             [default: 80]
  -v, --verbose                  Show verbose output.
  -h, --help                     Show this message and exit.
```

#### Decryption

```
% soda decrypt-public bob alice_pub encrypted
A telegraph key is a specialized electrical switch used by a trained operator to
transmit text messages in Morse code in a telegraphy system.
The first telegraph key was invented by Alfred Vail, an associate of Samuel Morse.
(c) Wikipedia
```


## Secret key encryption

Alice and Bob share a key for symmetric encryption:

```
% soda genkey > shared
% soda encrypt-secret shared message -o encrypted
% soda decrypt-secret shared encrypted -o message
```

Another day, they share a password:

```
% printf '%s' qwerty | soda encrypt-password - message -p interactive -o encrypted
% printf '%s' qwerty | soda decrypt-password - encrypted -p interactive -o message
```


## Key derivation

The KDF function derives the key from the password using Argon2id, a memory-hard
algorithm that makes brute-force attacks expensive by requiring large amounts of
memory.

It accepts different profiles: 
- interactive (64 MiB, 2 passes)
- moderate (256 MiB, 3 passes)
- sensitive (1 GiB, 4 passes)

The top profile uses 1 GiB - half the memory of the RFC 9106 recommendation for
practical use. The profiles are defined by libsodium.

The KDF function is deterministic, so identical passwords produce identical keys.
No metadata is stored or asked of the user to keep the interface simple.
The trade-off is that password strength is critical.

```
% printf '%s' qwerty | soda kdf - -p interactive
nyrhtkkOR3q1UUR8dBloIwTDWsbgiE8r10MGg+xYnDc=

% soda kdf -h
Usage: soda kdf [OPTIONS] PASSWORD_FILE

  Key derivation function.

Options:
  -s, --key-passphrase TEXT  Private/secret key passphrase.
  -e, --encoding ENCODING    See `soda encodings`.  [default: base64]
  -p, --profile PROFILE      See `soda kdf-profiles`.  [default: sensitive]
  -o, --output-file FILE     Write output to file.
  -g, --group-len INTEGER    [default: 0]
  --line-len INTEGER         [default: 80]
  -v, --verbose              Show verbose output.
  -h, --help                 Show this message and exit.
```

![KDF diagram](https://github.com/theosaveliev/rtty-soda/raw/main/diagram/kdf.png)


## Text compression

That works as follows:
1. The plaintext is prepared:
   - In binary mode (default), the message is read as bytes
   - In text mode (`-t, --text`), the message is read as a string and encoded with SCSU, reducing the size of Unicode messages by 15–50%
2. The plaintext is compressed with the compression lib
3. The 16-byte MAC and 24-byte nonce are added
4. The result is encoded with Base64, which adds ~33% overhead

```
% soda es shared message -t -v -c brotli > /dev/null
Length: 216
Groups: 0
Overhead: -10%
% soda es shared message -t -v -c zstd > /dev/null
Length: 276
Groups: 0
Overhead: 15%
% soda es shared message -t -v -c zlib > /dev/null
Length: 280
Groups: 0
Overhead: 17%
% soda es shared message -t -v -c bz2 > /dev/null
Length: 336
Groups: 0
Overhead: 40%
% soda es shared message -t -v -c lzma > /dev/null
Length: 324
Groups: 0
Overhead: 35%
% soda es shared message -t -v -c raw > /dev/null
Length: 376
Groups: 0
Overhead: 57%
```


## Encoding

The rtty-soda supports various encodings:

```
% soda encrypt-public alice bob_pub message --data-encoding base36 --group-len 5 --text
AM8RW ZK2IY 4GM2A X7QXB DVM1B CKNJD P3O2V BMWSX D8FGN O12BO M3984 9O55V PLBUK
AMS03 5QEMD N41EY 3BTR0 0RUD6 MS2W3 2Y934 OVZZF QSLBK EOBRD H7HA6 ZO3C7 VZEBM
FU83G NOCXZ HWMD5 8IJEE QIQ5Z URLJP EXTL5 REK04 TIL1N TTUL7 CEOCN VQQZU 82HVR
BM59V RDN97 J51C3 073E6 QCSQN 4TMF2 DDGXS SD0RX YFHPR 85OB0 NWO1D 4
```


## Environment variables

Common options can be set in the environment variables:

```
% cat ~/.soda/example.env
SODA_TEXT=0
SODA_KEY_PASSPHRASE="He in a few minutes ravished this fair creature, or at least would have ravished her, if she had not, by a timely compliance, prevented him."
SODA_KEY_ENCODING=binary
SODA_DATA_ENCODING=binary
SODA_COMPRESSION=brotli
SODA_KDF_PROFILE=sensitive
SODA_GROUP_LEN=0
SODA_LINE_LEN=0
SODA_VERBOSE=0
```


## Private/secret key passphrase

The key can be protected with an additional passphrase, similar to SSH keys.
When `--key-passphrase <passphrase>` is used, the key is automatically
encrypted or decrypted using the same parameters as the following command:

```
% soda encrypt-password <passphrase> <key> --kdf-profile sensitive --data-encoding binary --compression raw
```


## Alternative usage

- Password source
  ```
  % printf '%s' "A line from a book or a poem" | soda kdf - -e base85 -p interactive
  m{>=`wYG?N@J=H1Ya|si#$%$D?>GH9q;`=|eO<+q
  ```

- WireGuard keyer
  ```
  % printf '%s' "A line from a book or a poem" | soda kdf - -p interactive -o privkey
  % cat privkey
  mFhHwrW2iHfwTiL0ayQVMsZjopXvN/05pHaRUH1dxZM=
  % soda pubkey privkey
  PFFEXKSEMaO0HdFvHRxTmGI3WsKgokFtZx73Jjrd+l4=
  % cat privkey | wg pubkey
  F2B674kXVcTznnRPWCVasx1miCT+yUtXQ3P5Ecee4zI=
  ```

- Secure storage
  ```
  % printf '%s' "A remarkable example of misplaced confidence" > sensitive_data
  % printf '%s' "Blessed with opinions, cursed with thought" > data_password
  % soda ep data_password sensitive_data -e binary -p interactive -o encrypted_data
  % printf '%s' "Too serious to be wise" > offset_password
  % soda kdf offset_password -e base10 -p interactive -g 10 | head -1
  6723310142 5782734903 6826049947 3144110731 3379814072 9977180646 5380310211
  % sudo dd if=./encrypted_data of=/dev/sdb1 bs=1 seek=6174465709
  75+0 records in
  75+0 records out
  75 bytes transferred in 0.000769 secs (97529 bytes/sec)
  ```

  ![dd diagram](https://github.com/theosaveliev/rtty-soda/raw/main/diagram/dd.png)

- Google Authenticator keyer
  ```
  % soda genkey -e base32 | tee totp_key
  BSMJGJZGRH2YMMFFRIGLBZNZPDWMGNZYJJIYYWZIYESV2THBXS5Q====
  % soda google-auth totp_key
  409 022 (expires in 1s)
  ```


## Tutorial for the Underground Moscow Museum

https://asciinema.org/a/1272454

```
% docker run -it --rm -h rtty-soda -v .:/app/host nett/rtty-soda:0.8.0

% source ~/.soda/museum.env
% soda genkey | tee 173-закрытый | soda pubkey - | tee 173-публичный
ЗОЩЧК НКФЧА ЙТАЮЙ ШКФИЖ КСГВК ГСЙЯК ЮЖЕЧФ БЙНЛО ЫЯСЮА НГСОП ИД
% soda genkey | tee 305-закрытый | soda pubkey - | tee 305-публичный
ДФПХУ АШНЙТ ЬЧЙФК ЩЦЛЮТ ЦЗЭОВ ПАЭЩК ЬАБЭЖ СМЗЫЕ АВЕКО ЕФЙЧЩ Я

% cat телеграмма
Телетайп — стартстопный приёмно-передающий телеграфный аппарат с клавиатурой
как у пищущей машинки, применявшийся также в качестве терминала устройств
вычислительной техники.
Наиболее совершенные телетайпы являются полностью электронными устройствами
и используют дисплей вместо принтера.
(c) Wikipedia

% soda e 173-закрытый 305-публичный телеграмма -v
ЛВМИЯ ЧДАЩЧ РДДОХ БРДЙУ ЖЖЕСК НХНФЛ РХЧЯТ ЖЦТЙР РЧХМК ЗЭСГЮ ОВДИК
ХИКЮБ РТЦЖМ ЕВЛМЙ ДМШЕИ БЛПАЬ ОЙЧЬВ ЖЩЙФЮ ТБЯЧЫ ЗШАЖР ЙРЕШМ ЩШСЮС
ГЩЙДЬ ЯЦДВЧ ЖЗТЙЮ СХОГФ БЭЩСФ ЕНАЯП ККАСЛ ЧШАХЗ ИПЮСЦ ЬСЮОФ БТЙЦЗ
ФЖЮЙУ ЮЭСЮЬ ОЗЛЭЛ ЩЬХЮЖ ЫНАСЬ ЗФЭЩЬ ППНЗЖ ЗЭФЛЕ ВТЖЦН ЛЭРЮБ ЧРЕЕИ
ЦБШУЦ ШЗСУШ РЬЯИИ ЙЧШОЖ ШЕЫПЮ ЗЖНКЕ ЛКЩЫС РЗБОЮ ЖЦАКЦ ЯРЕФР СГЙКМ
ЦЫГБЙ ШАВЯЛ ЭЗРНЭ ЕРЕФЭ БФЭФВ ТЛПВК ЖЛЗМЧ ЯЦЗЫЯ СЙОГИ ЕАЩЭУ КЮВХЭ
ТМШЕМ ФИЧЧА ЛНБВУ ЬЗКИЬ ЦЛШРК КЙВЙГ БЧЯЙП ЫУКЗШ ЬЮВИЧ МНПАЯ ЬЛДЬК
БЩТЙЗ ЭЩРХТ УЦЯЕЙ ГЗЧОЖ НЛВШК ЭРКЖБ ТОЧ
Length: 418
Groups: 84
Overhead: 38%
```


## Compatibility

During the initial development (versions prior to 1.0.0),
I can break backwards compatibility.
