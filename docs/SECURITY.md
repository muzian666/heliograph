# Security Design and Transfer Protocol Specification (安全设计与传输协议规范)

<p align="right">
  <strong>English</strong> · <a href="SECURITY.zh-CN.md">简体中文</a>
</p>

This document explains what Heliograph protects, how it protects it, what it can and cannot defend against, and gives the complete specification of versions 1 to 3 of the transfer protocol, for audits and independent implementations. Usage and deployment are covered in the [README](../README.md).

## 1. Security goals

A transfer is either **encrypted with a passphrase** or **not encrypted at all**. The page sends unencrypted unless a passphrase is asked for.
The goals below are those of an encrypted transfer. An unencrypted transfer keeps only the last three of them, and adds nothing else:
its content can be read, and its frames can be made, by anyone.

Transfer text or files between the source machine and the target machine such that:

| Goal | Meaning |
| --- | --- |
| Confidentiality | Encrypted transfers: without the passphrase, someone holding every QR code still cannot read the content, the file name, or the content length |
| Integrity | Encrypted transfers: if any frame is altered, truncated, or replaced, the transfer never completes. Unencrypted transfers: altered content fails the SHA-256 comparison, which a forger could have recomputed |
| No traces | The page stores nothing in the browser or on the server; a refresh destroys everything |
| No network | Data travels only over the "screen → camera" optical channel |
| Human confirmation | The receiver can confirm that "what was received is what the sender showed it was sending": the same content, under the same name, the same type and the same length |

What it does **not** protect against is covered in [section 8](#8-known-limitations-and-residual-risk).

## 2. Trust model

```
┌──────────────┐  QR codes on screen (encrypted  │  camera  ┌──────────────┐
│    Sender    │ ──── only with a passphrase) ──▶ │Bystander   │ ───────▶ │   Receiver   │
│ (networked   │                                │ can photo-   │          │ (air-gapped  │
│ device/phone)│                                │ graph every  │          │  computer)   │
└──────┬───────┘                                │    frame     │          └──────▲───────┘
       │                                        └──────────────┘                 │
       └────────────── passphrase, over an out-of-band channel (eyes / voice) ───┘
```

- **Trusted**: the hardware and operating system of both devices, the browser itself, and the out-of-band channel that carries the passphrase.
- **Untrusted**: everything along the transfer path. A bystander can photograph every QR code and learn their order and count,
  and can also present arbitrary forged codes to the receiver.
- **In an encrypted transfer the passphrase is the only secret in the system.** Once it leaks, every frame belonging to that transfer can be decrypted.
- **In an unencrypted transfer there is no secret.** The bystander reads everything, and whatever they show to the receiver's camera
  is received as what it claims to be.
- **Assumptions**: the attacker can record every frame and compute offline without limit, but cannot plant software on either device.
  If the sender or receiver is itself compromised, no transfer protocol can help.

## 3. Components

| Part | Responsibility |
| --- | --- |
| Web page `web/` | Everything: encoding, encryption, display, scanning, decryption, verification, staging, forwarding |
| Server `helio` | A static server that only serves the page's files. No API, no request bodies read, no logs |
| `deploy/helio.service` | Hardened systemd unit that runs the server with least privilege |

The server accepts only GET and HEAD, serves only files with whitelisted extensions, and listens on `127.0.0.1` only by default.
Data never passes through the server: the page's content security policy sets `connect-src 'none'`, so scripts cannot send anything
via `fetch`, XMLHttpRequest, WebSocket, EventSource, or Beacon.

Every response carries a set of security headers:

| Header | Purpose |
| --- | --- |
| `Content-Security-Policy` | `default-src 'none'`; scripts and styles only from this origin; no inline scripts, `eval`, WASM, or frames |
| `Permissions-Policy` | Only this origin may use the camera, fullscreen, and clipboard write; microphone, location, payment, and the rest are disabled |
| `Clear-Site-Data: "cache", "storage"` | Sent with the index page, clearing any cache and storage previously left on this origin |
| `Cache-Control: no-store` and friends | Responses are never cached |
| `X-Frame-Options: DENY`, `frame-ancestors 'none'` | The page cannot be embedded in another page |
| `Referrer-Policy: no-referrer`, `nosniff`, COOP/CORP | Routine hardening |

## 4. The flow of one transfer

**Sender**

1. Read the content (the UTF-8 bytes of the text, or the file) and compute the content's SHA-256.
2. Choose the protection. With a passphrase, generate a 16-byte random **transfer salt** and derive the transfer-specific key
   from the passphrase and the salt. Without one, there is no key; the frames say so in their header.
3. Compress the content when that makes it smaller and compression is on (section 5.9). Compression comes before the key is
   used and before anything is cut; the manifest records that it happened and both lengths.
4. Cut what is carried into **source symbols**; symbol 0 (the manifest) carries the file name, both lengths, the hash, and
   the first bytes of the content, and every other symbol as many bytes as the frame has room for.
5. Each symbol is authenticated-encrypted, or sent as plaintext when there is no passphrase; either way it fills the QR
   code's capacity exactly. The symbols are shown once each, in order, and then for as long as the user lets the screen run
   they are followed by **repair symbols**, each the XOR of a pseudo-random set of source symbols (section 5.8), with a source
   symbol shown again one place in eight.

**Receiver**

1. The camera reads QR text; the header is parsed, and frames are grouped into one transfer by transfer salt.
2. An encrypted frame needs the key, which is derived the first time a salt appears (rate-limited, and one derivation at a time); the frame is decrypted and
   authenticated. An unencrypted frame needs no passphrase and is read as it is.
3. Three authentication failures in a row with no success mark the passphrase as wrong and prompt for re-entry. The key is kept all the same:
   the frames that failed may have been forged, and the transfer's first real frame picks it up again and withdraws the report.
4. Source symbols are stored as they arrive. A repair symbol is handed to the transfer's decoder, which only ever sees
   symbols that have passed step 2; whatever it works out is checked like a frame before it is stored. A frame the camera
   missed is made up for in this way, without waiting for the sender to come round again.
5. Once the manifest and every other source symbol are there, the content is put together; its stored length is compared
   with the manifest, it is decompressed when the manifest says so (never further than the length it declares), and the
   length and SHA-256 are compared; only on a match is it delivered.
   With nothing else being received, the camera is released at that moment and stays off until the user starts a scan again.
6. What is delivered waits in "pending verification". A file is not downloaded until the user types the check code shown on the sender,
   which covers the name, the type, the length and the content. A text can be shown and copied as it arrives, with the comparison offered
   all the same; with the setting "Check code required for texts too" on, it waits like a file.

## 5. The transfer protocol (versions 1, 2 and 3)

Multi-byte integers are big-endian throughout. Version 3 is what this version sends; the frames of versions 1 and 2
are still received, and their layout is given in 5.5 and 5.7 beside the current one.

### 5.1 What is inside the QR code

The QR text is the Base45 encoding of the frame bytes, using only the 45 characters of the QR alphanumeric mode:
`0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:`.

**One intentional difference from RFC 9285**: each pair of bytes is combined big-endian into a number `v = b0 × 256 + b1`,
then written as the three digits `v % 45`, `⌊v / 45⌋ % 45`, `⌊v / 2025⌋`. A trailing lone byte is written as two digits.
Decoding is strict: any character outside the alphabet is rejected. Both ends run the same page; there are no other readers.

### 5.2 Frame layout

| Offset | Length | Field | Notes |
| --- | --- | --- | --- |
| 0 | 3 | `51 54 58` | Magic `"QTX"` |
| 3 | 1 | `03` | Protocol version. `03` is current; `02` and `01` are still read. See section 12 for what each version changed |
| 4 | 1 | `02` | KDF number, which says what protects the frame. `00`: nothing, the body is the plaintext. `02`: Argon2id (65536 KiB, t=3, p=1) with the passphrase first reduced to canonical form. `01`: the first version, the same Argon2id with the passphrase used verbatim as entered. See 5.3 |
| 5 | 16 | Transfer salt | Random per transfer |
| 21 | 4 | Frame nonce | See 5.4 |
| 25 | n | Ciphertext ‖ 16-byte authentication tag (AES-256-GCM), or the plaintext itself when the KDF number is `00` | |

A frame fills **exactly** the QR code's capacity, with no spare bytes. The 25 header bytes serve as the AEAD's additional
authenticated data (AAD).

Capacity works out as follows: let `c` be the number of data codewords for a given version and error correction level,
and `k` the bit width of the character count field (9 for version ≤ 9, 11 for ≤ 26, otherwise 13). The number of characters that fit is

```
bits  = c × 8 − 4 − k
chars = 2 × ⌊bits / 11⌋ + (bits mod 11 ≥ 6 ? 1 : 0)
frame bytes = ⌊chars × 2 / 3⌋ + (chars mod 3 = 2 ? 1 : 0)
payload length = frame bytes − 47 with a passphrase, − 31 without one
```

where the payload is what a symbol fills after its 6-byte header (5.5). For example, version 20, level M: `c = 669`,
`chars = 970`, 646 frame bytes, 599 payload bytes with a passphrase and 615 without one.
Version 10 / M gives 207 frame bytes and 160 payload bytes with a passphrase.
Version 15, level H, the default: `c = 223`, `chars = 321`, 214 frame bytes, 167 payload bytes with a passphrase and 183
without one. A data symbol spends 2 of those bytes on its chunk length; the manifest 57 on its fields, plus the name.

### 5.3 Keys and IV

With the KDF number `00` there is no passphrase and no key, and nothing in this section applies.

```
canonical form = NFKC(passphrase), upper-cased character by character, then keeping only
                 characters whose Unicode category is L (letters) or N (digits)
password  = UTF-8(canonical form)
key       = Argon2id(password, salt, m = 65536 KiB, t = 3, p = 1, length 32 bytes, version 0x13)
ivPrefix  = SHA-256("QRT frame iv v1" ‖ salt)[0..8)
```

"Upper-cased" means the default Unicode case mapping (JavaScript's `String.prototype.toUpperCase`), independent of any locale.
Case, spaces, and symbols never enter the key: `MPFX-EKB3-VBW5-5HJX`, `mpfx ekb3 vbw5 5hjx`, and `mpfxekb3vbw55hjx`
are one and the same passphrase and yield the same key. Full-width letters and digits typed with a Chinese input method
become equivalent to their half-width forms under NFKC. Input from which nothing survives the reduction (only symbols or spaces)
is not a passphrase; neither end accepts it.

The KDF number decides which form of the passphrase is used:

| Number | Passphrase used for derivation | Where from |
| --- | --- | --- |
| `00` | None. No key is derived and nothing is encrypted | Transfers sent without a passphrase, which is the page's default |
| `02` | Canonical form | Every encrypted frame the current version sends |
| `01` | `UTF-8( NFKC(passphrase) with leading/trailing whitespace removed )`, i.e. the input verbatim | The first-commit (`b67d09c`) version; still accepted |

The numbers `01` and `02` share the same Argon2id parameters; only the passphrase form differs. The receiver keeps both forms of the same
passphrase ready and picks by the number in the frame header; the number is inside the AAD, so an encrypted frame with an altered number
fails authentication.

`ivPrefix` is fixed by the salt, so every transfer starts from a fresh IV space.

### 5.4 Frame nonce

This section describes an encrypted frame. In an unencrypted frame the nonce field is simply the symbol number,
big-endian (the frame index, up to version 2): nothing is encrypted, so there is nothing to hide about the order.

The frame nonce is **not** the symbol number in the clear: that would let anyone photographing the codes read their order
and count directly. It is the symbol number pushed through a permutation fixed by a **key-derived mask**:

```
mask      = the first 4 bytes of an AES-256-GCM tag, where:
             key = key, IV = ( ivPrefix with every byte inverted ) ‖ 00 00 00 00
             additional authenticated data = "QRT frame nonce mask v1", empty plaintext
masked    = index XOR mask
nonce     = big-endian mix32(masked)
```

`mix32` is a fixed 32-bit bijection (every step is invertible, so distinct symbol numbers always yield distinct nonces):

```
x ^= x >>> 16
x  = (x × 0x21f0aaad) mod 2³²
x ^= x >>> 15
x  = (x × 0x735a2d97) mod 2³²
x ^= x >>> 15
```

Because the mask comes from the key, only the two ends can map a nonce back to its symbol number; the receiver does not
even need to — the real number sits inside the ciphertext. The inverted IV prefix guarantees the mask-deriving IV can never
coincide with any frame's IV.

The final pass through `mix32` exists because a bare XOR with the mask would bunch neighbouring frames' nonces together:
the nonces of frames 0 through 9 would all land in the same block of 16 values, effectively displaying the frame numbering
to the bystander.

### 5.5 Symbols (version 3)

Every frame's plaintext **fills** the capacity, padded with zero bytes. In an encrypted frame it travels inside the AEAD together
with the rest; in an unencrypted frame it is the body of the frame, as it is. What it holds is a **symbol**. A transfer is
K source symbols, numbered 0 to K − 1, followed by as many repair symbols as the sender cares to show (5.8).

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 4 | Symbol number n, big-endian. Below K: source symbol n. From K up: repair symbol n − K |
| 4 | 2 | K, the number of source symbols |
| 6 | … | Payload, the same length for every symbol of a transfer |
| … | … | Zero padding up to the plaintext length |

Source symbol 0 is the **manifest** and carries the first bytes of the content as well, so short content such as a wallet
address is a single QR code. Source symbol n ≥ 1 carries the next bytes. A repair symbol's payload is the XOR of the payloads
of the source symbols it covers, whole (5.8).

The content may travel compressed (5.9). The symbols then carry the compressed bytes, and the manifest says so and gives
both lengths.

**Manifest payload** (source symbol 0):

| Length | Field |
| --- | --- |
| 1 | Content type: `01` text, `02` file |
| 1 | Compression: `00` none, `01` DEFLATE |
| 1 | File name length n |
| n | File name, UTF-8 (empty for text) |
| 8 | Content length in bytes, 64-bit, as it is once decompressed |
| 4 | Stored length in bytes: what the symbols carry |
| 1 | Hash algorithm: `01` = SHA-256 |
| 1 | Hash length h |
| h | SHA-256 of the content, once decompressed |
| 2 | Lead length L |
| L | First L bytes of the stored content |

**Data payload** (source symbol n ≥ 1):

| Length | Field |
| --- | --- |
| 2 | Chunk length L |
| L | Next L bytes of the stored content |

The manifest carries what its fields leave; every other symbol as many bytes as the frame has room for, the last one
perhaps fewer. (Up to version 2 every chunk was cut to the manifest's leftover, which for the default code cost a quarter
of every data frame.) The receiver never needs to know either length: it concatenates the chunks in order and checks the
stored length and, once decompressed, the length and the hash from the manifest.

**Why the padding must be zeros.** This is a precondition of an encrypted frame. The sender keeps only the most recent few
ciphertexts in memory and encrypts a symbol again under the same nonce whenever it is shown again — a source symbol on its
second round, a repair symbol whenever the sender comes back to it. AES-GCM never permits the same key and nonce to encrypt
two different plaintexts — the difference of two such ciphertexts would expose where the content ends and the padding begins,
and authentication would fail with it. The plaintext therefore must be deterministic: the same symbol encrypts to
byte-for-byte the same output every time. The receiver accepts only all-zero padding, and any other padding is discarded
as malformed.

**Frames (versions 1 and 2).** A frame of an older version is laid out as follows, with a 5-byte header in place of the
symbol's 6, no compression and one length:

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 2 | Frame index (0 = manifest frame) |
| 2 | 2 | Total frame count |
| 4 | 1 | Frame type: `00` manifest, `01` data |
| 5 | … | Frame body |

The manifest body is content type (1), file name length and name, content length (8), hash algorithm and length, the hash,
the lead length (2) and the lead. The data body is a chunk length (2) and the chunk. Every chunk is as long as the manifest's
lead, the last one perhaps shorter. The padding rule above applied to it unchanged.

### 5.6 Encryption

Applies to frames with KDF number `01` or `02`. A frame with number `00` has none of this: its body is the plaintext.

```
IV   = ivPrefix ‖ nonce          (12 bytes)
AAD  = the frame's first 25 bytes
ciphertext = AES-256-GCM(key, IV, AAD, plaintext), with a 128-bit authentication tag appended
```

Keys exist as non-extractable `CryptoKey` objects: the sender's can only encrypt, the receiver's can only decrypt.

### 5.7 Receiver rules

Frames are grouped and checked the same way whichever kind they are:

- Wrong magic or length under 46 bytes: treated as an unrelated QR code and silently ignored.
- Unknown protocol version or KDF number: the user is told it comes "from a newer version" or is "unsupported"; no parsing is attempted.
- Frames sharing a salt belong to one transfer; at most 6 transfers are tracked at a time. When the table is full, room is made first for a
  transfer that is over, then for the oldest that has proved nothing yet (no authenticated frame, no content in the clear). Only when every
  place is held by a transfer that has begun is a new one turned away, with a notice.
- A transfer that has proved nothing is forgotten after two minutes without one of its frames; one that has begun, after fifteen. Nothing
  then holds its key, its decrypted chunks, or its repair decoder's work.
- A transfer is of one protocol version: a frame of another version shown under its salt is not read into it.
- The number of source symbols (the frame count, up to version 2) must be consistent throughout; the manifest may appear only as
  symbol 0; a data symbol's number may not be 0; the lead may not exceed the stored length; without compression the stored
  length is the content length; the padding must be all zeros.
- A manifest declaring more than 64 MiB of content or of stored bytes, or chunks accumulating beyond 64 MiB or beyond the manifest's
  stored length: abandoned. The lengths are checked before a byte is copied, so a transfer that lies about its length ends as a
  failed one, never as a stuck one.
- File names are sanitised before display and download: only valid UTF-8 is kept, control characters, bidirectional controls,
  and path separators are removed, leading dots and whitespace are stripped, and the name is capped at 120 characters.
- When everything has arrived, the stored length is compared with the manifest, the content is decompressed when the manifest
  says so and no further than the length it declares, the length is compared again, and the SHA-256 is recomputed and compared
  with the manifest; a mismatch at any of these destroys the content and reports an error.

Encrypted frames (`01`, `02`) are additionally subject to:

- Key derivation is capped at 8 per minute and runs one at a time, whichever transfers ask, so bystanders presenting forged codes can neither
  keep the machine busy with expensive computation nor pile up its 64 MiB blocks. The limit is looked at before anything of a transfer is touched.
- A transfer keeps a key for each passphrase form a frame of its has asked for, so a frame claiming the other form never costs it the key that works.
  Once a transfer has accepted an authenticated frame it is that kind of transfer for good, and frames of another form are not read at all.
- Three authentication failures in a row with no success: the passphrase is reported wrong, once. The key stays, and no second derivation
  is made for the same passphrase: the frames that failed may have been forged by someone who photographed the salt, and the first frame that
  really belongs to the transfer opens with the key that is there, withdraws the report, and the transfer goes on. A new passphrase
  is derived as before.
- A frame that passes authentication but breaks any of the structural rules above voids the whole transfer: it has proved it belongs
  to the transfer, so something is wrong with the transfer itself.

Unencrypted frames (`00`) need no passphrase and are read as they are. Such a frame proves nothing about itself: anyone can make one,
and the salt of a transfer is printed in every one of its frames for all to read. So no such frame is ever allowed to spoil a transfer:

- Once a transfer has accepted an authenticated frame, it is that kind of transfer for good. Frames of any other kind, unencrypted
  ones included, are ignored for it. One of its own frames relabelled as unencrypted is therefore never read as plaintext.
- An unencrypted frame that does not hold together — malformed, inconsistent with the transfer, over the size limit — is dropped
  on the spot, and the transfer is left exactly as it was. (A repair symbol in the clear that works out to nothing is the one
  exception: nothing it touched can be told apart, so the clear content of the transfer, which was owed nothing, is forgotten
  and the transfer starts over, with a notice.)
- Whatever unencrypted frames have stored is forgotten the moment an authenticated frame of the same transfer arrives, and before
  that frame is compared with any of it: shown ahead of the transfer's own frames, a forged frame count or a forged manifest
  cannot make them look inconsistent.
- A transfer that is over with nothing but clear content, arrived or failed, is not over for an authenticated frame of the same
  salt: the frame takes the transfer over, as it would have before anything of the clear had come.

What cannot be prevented is simpler: an unencrypted frame that does hold together is received as what it claims to be, from whoever
shows it. That is what sending without a passphrase means, and it is why the page marks what arrived that way and asks for the check code.

Repair symbols (version 3) are subject to all of the above like any other frame, and besides:

- The repair decoder is given nothing that has not passed authentication, or, in a transfer in the clear, been read as it is.
  Its rows are worked out by rules of its own (5.8) from the transfer salt, which is public; what it works out is a source
  payload of the transfer, or nothing.
- Whatever the decoder works out is checked like a frame — manifest, chunk length, zero padding — before anything is stored.
  Should it work out something that is not a symbol of the transfer, then in a transfer that authenticated frames began the
  frames that arrived stay and everything worked out is forgotten, the decoder starts again from the frames, and the page is
  told; in a transfer in the clear all of it goes, as above. The sender shows every source symbol again one place in eight
  (5.8), so a transfer whose repairs come to nothing still arrives, more slowly.
- The decoder's work is bounded by the block (5.8): it holds at most a block's worth of rows and carried symbols, what a
  block holds is let go as soon as the block is complete, and one repair symbol costs one row reduction and at most one
  equation, whatever else the transfer looks like.
- A repair symbol for a block that is already complete, or one numbered beyond what a sender of this version shows, is not
  needed and is dropped.

### 5.8 Repair symbols (version 3)

The channel is one-way: a sender cannot learn which frames were lost. Up to version 2 it looped over its frames, and a frame
the receiver missed was not seen again until the whole transfer had come round. From version 3 a transfer is **K source
symbols**, shown once each, followed by repair symbols: each the XOR of a pseudo-random set of source symbols. Whichever
frames were lost, about K (1 + 0.05 to 0.15) distinct symbols are enough to rebuild the transfer.

The coding is **Fountain-then-encrypt**: a repair symbol is worked out from the plaintext source symbols and then sealed
like any other symbol (5.6), under the nonce of its own symbol number. So nothing unauthenticated ever reaches a decoder,
a repair symbol is a frame like any other, and because its plaintext is fixed by the transfer it encrypts to the same bytes
whenever it is shown again.

**Blocks.** The K source symbols are cut into `⌈K / 1024⌉` blocks of at most 1024 symbols, as equal in size as they can be
(their sizes differ by at most one), each coded on its own. The receiver's work to solve a block grows with the square of
the block, so this bounds it however large the file. With `count = ⌈K / 1024⌉`, `share = ⌊K / count⌋` and `extras = K − share × count`,
block `b` holds `share + 1` symbols when `b < extras` and `share` otherwise, and begins at `b × share + min(b, extras)`.

**Order of showing.** The source symbols first, each once, in order. Then, without end: seven repair symbols and one source
symbol again, the next one in order, so that the sources come round once every eight rounds. Repair symbols are numbered from 0;
repair symbol `j` belongs to block `j mod count` (round robin, so every block gets the same share) and is shown in the `⌊j / 7⌋`-th
round at place `j mod 7`. The sender never numbers a repair symbol beyond 16,777,215.

**Degree.** A repair symbol of block `b`, a block of `B` symbols, covers a number of source symbols drawn from integer weights:
the weight of degree `d` is `⌊2²⁰ / d⌋` for `d = 1 … D`, where `D = max(1, min(⌊B / 2⌋, 1024))`. (A repair symbol is of most use
when of the sources it covers all but one are already known; the share a receiver has lost is anywhere from nothing to
everything, so each octave of degrees gets about the same weight.)

**Pseudo-random words.** For repair symbol `j` of a transfer with salt `S` and `K` source symbols, the words are the big-endian
32-bit halves of `SHA-256(S ‖ K:u16 ‖ j:u32 ‖ c:u8)`, eight to a hash, for `c = 0, 1, 2, …`.

**Drawing a row.** The first word `w` draws the degree: `pick = ⌊(w >> 8) × total / 2²⁴⌋`, where `total` is the sum of the
weights, and the degree is the smallest `d` whose cumulative weight is greater than `pick`. Then one word a draw until that
many distinct source symbols of the block are drawn: a word `v` is rejected when `v ≥ ⌊2³² / B⌋ × B`, otherwise it names source
symbol `first + (v mod B)` of the block; a repeat is skipped.

Every rule is integer arithmetic on numbers any two implementations compute alike. Pinned, for the salt above and `K = 25`
(one block of 25, degrees 1 to 12, total weight 3253949): repair symbol 0 covers source `[6]`; repair symbol 1 covers
`[10, 14, 16, 19, 13, 1, 11, 2]`.

**Decoding.** Peeling: a repair symbol of which all but one covered source is known solves the last one at once, and what it
solves goes on to reduce the other repair symbols. When nothing is left to solve and repair symbols still wait, one more
unknown source is *carried* through the rest as if it were known — it costs one equation later, which is cheaper than a frame
is now. Every carried symbol is then solved from the equations that name it by elimination over GF(2); a block is complete
when every source is known and every carried symbol has its equation. In simulation with random loss (2 to 90 percent,
372 to 23,850 symbols) a receiver needed between 1.03 and 1.15 symbols for every source symbol, and the decoder's work for a
1 MiB transfer stayed under one second on a desktop.

### 5.9 Compression (version 3)

With compression on, the sender compresses the content with raw DEFLATE (RFC 1951, the browser's `CompressionStream`) before
anything else: before the key is used, before the content is cut, and of course before anything is encrypted. It keeps the
result only when it is smaller by at least 32 bytes and one sixty-fourth; otherwise the transfer says it travelled plain. The
manifest's compression byte records which, and the stored length says how many bytes the symbols carry. The check code (section 7)
is made from the content as it was, so it is the same either way.

The receiver decompresses at assembly with `DecompressionStream`, counting the output and cutting the stream off the moment it
passes the content length the manifest declares (and the 64 MiB limit), so a few kilobytes cannot make the page hold gigabytes;
the decompressed length and the SHA-256 are then compared as for any transfer. A browser without the streams refuses a compressed
transfer at its first frame, saying why, rather than after reading it all for nothing. Compression comes before encryption and
never after: a ciphertext does not compress, and compressing it would be the one thing that told about its inside. What
compression does change is what a bystander can infer from the length of a transfer (section 8, item 4).

### 5.10 Interoperability test vectors

The following values let an independent implementation check itself against this project byte for byte.
The passphrase is a test string, not a credential for any system.

```
passphrase       "unit-test pass phrase"
transfer salt    000102030405060708090a0b0c0d0e0f

canonical form   UNITTESTPASSPHRASE                    (KDF number 02)
Argon2id key     14a6498a6a0a0067a67aa586a81a5f5292dd9e4df45159eaef2d3c286d12ee43
v1 verbatim      "unit-test pass phrase"               (KDF number 01)
Argon2id key     83e12a74ac11d4b92c3710f5001ec48999e5d6f8d5b8eb70a4c717f24d5a176c
IV prefix        284af1915dc7278f
nonce mask       f90c85ed
mix32(1)         86d2fa73
mix32(deadbeef)  2a2acaf2
```

Both Argon2id results were checked against `golang.org/x/crypto/argon2`; the mask was checked against OpenSSL's AES-256-GCM.

One whole frame, protocol version 1: text `interop test vector` (19 bytes), QR version 10, error correction M (207 frame bytes, 311 characters),
KDF number `02`, with the passphrase and salt above.

```
content SHA-256  893172dfdcad692fac4bece098717fc451d4da2e054b694bc8e64f0c67361336
frame SHA-256    70c6af50412984e9e8573433f17122777933165f50e79152f23e9c914502ccd2

frame (hex)
5154580102000102030405060708090a0b0c0d0e0f6a61e4b89a409bf707b0de
55e4ae4ac6e6568cd023f0e63086eb8fff5cde5debc29aff091c31a0db82693e
bd55f0b2a25ee8c8a09e5d0c6657cd9afded53c7015954bd533d666df48c0660
f5a8c0a5541bb56e93af330175516d0b7432cf608f6bc48414d5403b0cae4f59
e5421286d6b8ee9430f4465856c4a0d29114d943433828b1dbeebe264c13711b
e4c78fa0daf623e64017261498f44ae2e8d31c020ab6371841a9438df7795e0b
99ff9510daf3e673e1a57e7b545f9f
```

Because frames carry no random padding, this frame is fully deterministic. The tests rebuild it step by step from the rules
in this section, using OpenSSL alone, and feed it to the receiver.

The same frame as protocol version 2, which differs in byte 3 only: byte 3 is `02`. It is part of the authenticated data, so the tag and the
ciphertext after the first block differ; the plaintext is the same.

```
frame SHA-256    2fd21638473e798aba4a1f6dafadeb6e70d7d8ffeb23641372d0ea9618f47b93

frame (hex)
5154580202000102030405060708090a0b0c0d0e0f6a61e4b89a409bf707b0de
55e4ae4ac6e6568cd023f0e63086eb8fff5cde5debc29aff091c31a0db82693e
bd55f0b2a25ee8c8a09e5d0c6657cd9afded53c7015954bd533d666df48c0660
f5a8c0a5541bb56e93af330175516d0b7432cf608f6bc48414d5403b0cae4f59
e5421286d6b8ee9430f4465856c4a0d29114d943433828b1dbeebe264c13711b
e4c78fa0daf623e64017261498f44ae2e8d31c020ab6371841a9438df7795e29
16fe2d60de4378784d3555c4087eb0
```

The check codes of this content (section 7), rebuilt from the rule with OpenSSL's SHA-256 alone:

```
as a text (19 bytes, no name)        f702bd830a60c09dcc29fc6b6631e9d13724114e575af49433269ea55dfe9a23
as a file named manual.bin           bcd1a691f8a238f59ff79adfd6a27e7d89f181cf83f1bca2b64538cd754bd64c
```

The same text as an unencrypted frame: QR version 10, error correction M (207 frame bytes, 311 characters), KDF number `00`,
the same salt. There is nothing to compute: the header says that there is no key, the nonce is the frame index `0`, and the
manifest frame's plaintext follows as it is, padded with zeros. Protocol version 1 first, then version 2, which differs in byte 3 only
(and, nothing being encrypted, in nothing else).

```
content SHA-256  893172dfdcad692fac4bece098717fc451d4da2e054b694bc8e64f0c67361336
frame SHA-256    262e6f2cadd684c7e19cd67956905ea30b9c595cd9416856cb35dfe6577adeee   (version 1)
                 58936e5f51aa3e6f512c3938e3c071f64e86572892aebcf3ccb3d75bc6ab71f5   (version 2)

frame (hex)
5154580100000102030405060708090a0b0c0d0e0f0000000000000001000100
00000000000000130120893172dfdcad692fac4bece098717fc451d4da2e054b
694bc8e64f0c673613360013696e7465726f70207465737420766563746f7200
0000000000000000000000000000000000000000000000000000000000000000
0000000000000000000000000000000000000000000000000000000000000000
0000000000000000000000000000000000000000000000000000000000000000
000000000000000000000000000000
```

The text `interop test vector` is in there as plain UTF-8, which is the whole point of the frame: anyone can read it.

The same text as a **symbol of protocol version 3** (5.5): QR version 10, error correction M, 207 frame bytes, so a 160-byte
payload; one source symbol (`K = 1`); not compressed; the manifest carries the whole 19 bytes as its lead. With the passphrase
and salt above, KDF number `02`:

```
content SHA-256  893172dfdcad692fac4bece098717fc451d4da2e054b694bc8e64f0c67361336
frame SHA-256    642685af9480437430abd520f36f8541f392eec3112a441eb264d1db0459fbc3

frame (hex)
5154580302000102030405060708090a0b0c0d0e0f6a61e4b89a409bf607b0df
55e4ae4ac6e6569fd11079d7424a36021f4200c9db8f6ba1da938c9499dd13b1
85cae27ae819e6b57b4e1213680faac98f914a89015955a6036b776bf3975416
90cbb4ca261bb56e93af330175516d0b7432cf608f6bc48414d5403b0cae4f59
e5421286d6b8ee9430f4465856c4a0d29114d943433828b1dbeebe264c13711b
e4c78fa0daf623e64017261498f44ae2e8d31c020ab6371841a9438df7795ef7
1995b656e09e7fc76430a5e24c1032
```

The nonce is that of symbol 0, the same as for the frames of versions 1 and 2, so the clear part differs in byte 3 only.
And unencrypted, KDF number `00` (nonce `00000000`, then the symbol's plaintext as it is; the content hash, the lead length
`0013` and the text are visible, as is the whole point):

```
frame SHA-256    365d1b71b979e1638281beb314592a9e3d55d1af70ade7cc68bb7b9a27266a7a

frame (hex)
5154580300000102030405060708090a0b0c0d0e0f0000000000000000000101
00000000000000000013000000130120893172dfdcad692fac4bece098717fc4
51d4da2e054b694bc8e64f0c673613360013696e7465726f7020746573742076
6563746f72000000000000000000000000000000000000000000000000000000
0000000000000000000000000000000000000000000000000000000000000000
0000000000000000000000000000000000000000000000000000000000000000
000000000000000000000000000000
```

The tests rebuild all of these step by step from the rules in this section, with OpenSSL's AES-256-GCM and SHA-256 alone, and
feed them to the receiver; the sender of this page, asked for the same salt, makes the version 3 frames byte for byte.

## 6. Why these cryptographic choices

**No encryption unless a passphrase is asked for.** The page's default is the choice of the person it was built for: nothing to
type on the receiving side. It is not a cryptographic choice, and the page does not present it as one. An unencrypted frame is the
plaintext with a header that says so; nothing is obfuscated or "lightly" encrypted, and no key travels inside the code. Anyone who can
photograph the codes can read them, and anyone who can show a code to the receiver's camera can deliver content. The page's answers
to that are plain labels at both ends and the check code (section 7), and the passphrase stays one click away. What the receiver does
keep for an unencrypted transfer is the rule that a frame of another kind cannot disturb a transfer that has started (5.7).

**Argon2id, 64 MiB, 3 passes.** Everything inside the QR codes except the passphrase is public, so the only attack is guessing
the passphrase offline. Argon2id is the passphrase-derived function recommended by RFC 9106 and is unfriendly to GPUs and ASICs.
These parameters need 64 MiB of working memory, read and written in full 3 times, taking a fraction of a second on a desktop CPU:
a moment's wait for a legitimate user, a price paid on every single guess by an attacker. Derivation happens once per transfer,
not once per frame.

**A fresh random salt per transfer.** Send the same passphrase with the same content twice, and the ciphertexts are unrelated;
the mask and the IV prefix change with the salt too.

**Case-insensitive passphrases, symbols don't count.** A concession to usability that does not reduce strength: the passphrases
the page generates contain only 31 symbols with no case distinction to begin with, and their 79 bits of entropy are intact;
custom passphrases have their strength estimated on the reduced form, so extra symbols or mixed case never raise the estimate,
and never lend false confidence. The cost runs the other way — `Password!` and `password` count as the same passphrase,
so a guesser need not try those variants; but they were never additional entropy to begin with: common password lists, length
discounts, and strength estimation all operate on the reduced form.

**Weak passphrases are allowed, but only after confirmation.** A passphrase under 8 letters or digits, present in common password
lists, or estimated below 48 bits is flagged as a warning (no longer an error); after "Start transfer" the estimated strength and
its consequences are explained, and the person operating the machine decides. The protocol layer requires the caller to declare
"confirmed" explicitly, so nothing outside the interface can quietly send anything under a weak passphrase. The reason is usability:
in a controlled setting, a one-time short passphrase handed over out of band sometimes fits the actual workflow better than forcing
long passphrases. The risk is laid out in section 8, item 2; allowing it after confirmation did not make it smaller.

**AES-256-GCM, per-frame authentication.** Every frame carries its own authentication tag; a frame altered by a single bit is
rejected, and corrupted data is never spliced into a file. The header is AAD, so version, KDF number, and nonce cannot be altered
either. WebCrypto is the browser's own native implementation; no third-party cryptographic code is involved.

**Repair symbols are coded before they are sealed, never after.** A repair symbol is an XOR of plaintext source symbols, and
it is sealed like any other frame. The other order — sealing the source symbols and XORing the ciphertexts — would leave the
repair symbols without a tag of their own, so a forged one would reach the decoder and could only be caught after it had done
its damage. As it is, the decoder never sees anything that has not passed authentication, and a forged repair symbol costs
the receiver one failed decryption, like any forged frame. The price is that the sender works out each repair symbol from the
plaintext itself, which it has; and that a repair symbol's plaintext is fixed by the transfer, which the nonce rule needs anyway.

**Compression before encryption, and bounded on the way in.** Compression is not a cryptographic choice; it is kept out of the
security argument by being done on the plaintext and recorded in the authenticated manifest. What it could have threatened is
the receiver's memory, since a compressed stream can claim any size: the decompressed bytes are therefore counted as they come
and cut off at the length the manifest declares, and the content is then checked by length and hash like any other.

**The repair rules are integer arithmetic, and pinned.** A transfer between two implementations that drew repair rows
differently would never complete on repairs; every frame would authenticate and none would decode. The rules (5.8) use whole
numbers only, so no library's floating-point rounding can come between two implementations, and the tests pin specific rows
and the degree weights so that a port can be held to them. Should the two ends still disagree, the receiver keeps the frames
that arrived, throws the work away and says so, and the sources coming round again bring the transfer home.

**Constant frame length, in encrypted transfers.** Plaintext fills the whole frame capacity; there is no length field. The QR codes for a 19-byte text
and a 548-byte text (as much as the manifest of a version 20 / M frame carries) are identical in every observable part, and no frame reveals
itself as the last one.

**Symbol numbers are opaque.** See 5.4.

**Nonces are never reused.** Each symbol number maps to exactly one plaintext — a source symbol, or a repair symbol whose
content is fixed by the transfer salt and its number — and `mix32` is a bijection, so no two frames of a transfer share a
nonce; the mask derivation uses a reserved spot in the IV space. This is a precondition of GCM security, and the tests
include a dedicated case: showing a transfer's symbols again and again must leave every frame byte-for-byte unchanged, with
one ciphertext per nonce. When the sender changes the QR size or the error-correction level while the codes are shown, the
symbols are cut differently, so the same numbers would carry other plaintexts: the page therefore makes the new frames a new
transfer, with a new salt and a new key, rather than ever numbering twice under one key.

**The check code covers the manifest, not only the content.** In an encrypted transfer the manifest frame is authenticated like any
other, so no one without the passphrase can change the name or the type. Someone *with* the passphrase — a relay that has read the
codes, or anyone at all in an unencrypted transfer — can seal whatever manifest they like: the same content under another name, or
as a text instead of a file. The AEAD cannot tell, and the content hash is the same. The only thing that can is the person at the
receiver, so the number they compare is made from the name, the type, the length and the content together (section 7). A file cannot be
downloaded until they have compared it. A text can be shown before that, unless the setting "Check code required for texts too" is on,
and the comparison is offered in either case.

## 7. Human verification of the check code

The receiver never displays the check code of its own; the user must look at the **sender's** screen and type the code shown
there, its first and last 8 hex digits. The code comes first, the typing second, so "copying the receiver's number" is impossible.

```
hash        = SHA-256(content)
check code  = SHA-256("QRT check code v2" ‖ type ‖ length ‖ name length ‖ name ‖ hash)
```

The type is one byte (1 text, 2 file), the length eight bytes big-endian, the name length two bytes big-endian and the name exactly
as it travels in the manifest frame; a text has no name. It depends on nothing but what the transfer is: the same file sent with or
without a passphrase, at another QR size or through another hop under its own name, has the same check code.

What it guarantees: that the transfer on the receiver's screen is the one on the sender's — the same content, under the same name,
the same type and the same length. This step guards against scanning the wrong transfer, assembling frames from an old session, errors
in transit, and a relay that re-seals the frames with another manifest. For a transfer that was not encrypted it is the only thing
that ties the content to the sender. The page requires it for everything that arrives, text as much as files: until the code has been
typed and found to match, nothing is shown, copied or downloaded.

Eight characters at each end are 64 bits. To pass as a given transfer with other content, a forger must find a content whose check
code has the same two ends, which takes about 2⁶⁴ attempts. Before protocol version 2 the code was the content hash itself and four
characters at each end were asked for, 32 bits, minutes of work on one machine.

Transfers of protocol version 1 have no such code: their sending screen showed the content hash, and nothing more. For them the
receiver asks for the first and last 8 characters of that hash, and says under the entry fields that the sending screen is an older
one whose full SHA-256 has to be opened to read them. Such a transfer's check covers its content only.

What it does **not** guard against:

- A sender that is itself compromised. The QR codes and the check code on its screen change together, and the receiver cannot tell.
- A sending screen of protocol version 1: its code does not cover the name, the type or the length.
- For high-value content, expand the full code on both ends and compare group by group; 64 bits is a bound on the work of forging
  another content, not on the work of a state.

## 8. Known limitations and residual risk

1. **By default nothing is encrypted.** The page sends in the clear unless a passphrase is asked for. A bystander who photographs
   the screen reads everything: content, file name, length, and order. Anyone who can show a code to the receiver's camera can put
   their own content into its staging area; it is marked "not encrypted", but otherwise received like anything else. The SHA-256
   in the manifest is no defence, since the forger computes it too. The check code compared with the sender's screen is: a file waits
   for it, and so does a text with the setting "Check code required for texts too" on. As the page opens, a text can be shown and
   copied before it is compared — the operator's choice, and why the item stays marked "to verify" until then.
   For content that must stay secret, or must certainly have come from you, choose a passphrase.
2. **Passphrase strength decides everything, in an encrypted transfer.** Strength estimation is heuristic; it cannot recognise dictionary words or names.
   Use the page's one-time passphrases (about 79 bits). A leaked passphrase means the whole transfer's content leaks, and there is
   no forward secrecy: frames photographed earlier can be decrypted later.
   **The page allows weak passphrases after confirmation**, and whoever photographs the codes may guess without limit:
   no rate limit, no network needed, each guess constrained only by Argon2id's runtime. At the measured ~0.25 seconds per
   derivation on this machine:

   | Passphrase | Average guesses | Single-core time |
   | --- | --- | --- |
   | 4 digits | ≈ 5 thousand | ≈ 20 minutes |
   | 6 digits | ≈ 500 thousand | ≈ 35 hours |
   | 8 digits | ≈ 50 million | ≈ 145 days |

   Multiple cores shrink these by the core count, and a purpose-optimised native implementation is several times faster than
   in-page JavaScript. Short passphrases suit only content of low value, or codes that no bystander can photograph.
3. **No replay protection.** If a passphrase is reused, previously recorded frames can be replayed verbatim, and the receiver
   will accept them as that original content. One-time passphrases are the defence against replay.
4. **How long the codes are shown is public.** Anyone who photographs the screen from the first code to the last sees how many
   codes a transfer showed and for how long, which bounds the content size from above (at the default settings, about 165 bytes
   a code without compression; with compression on, the bound is on the compressed size, which for text is several times
   smaller than the content). Since version 3 the sender does not loop, so the exact number of source symbols is no longer
   there to be counted: it travels inside the seal, and the repair symbols that follow look no different from the sources.
   This is inherent to showing frames of fixed length for as long as the receiver needs them.
5. **Frame order is hidden, not encrypted** — in an encrypted transfer. The mask is 32 bits; someone holding every frame can brute-force it in about 2³²
   operations and recover the symbol numbers. Order itself carries no content, but if that is unacceptable, the protocol must change.
6. **Residue at the endpoints is beyond the page.** Downloaded files are written to disk; copied content stays in the clipboard,
   and some systems' clipboard history preserves it; the browser engine's internal copies, the operating system's swap space,
   and hibernation files are all out of reach. The page zeroes every buffer it holds when done, but that is best effort.
7. **The content security policy cannot govern navigation.** If the page's scripts themselves are compromised, data can be carried
   out by a redirect, and CSP cannot stop it. Every user-sourced string the page displays goes through `textContent` only,
   and tests enforce that.
8. **The server has no access control.** It is plain HTTP, facing the loopback interface only. Other programs on the same machine
   can open the page too.
9. **Browser extensions, screen recording, and malware** all see plaintext; this is outside the project's protection.
10. **The Argon2id module has not been audited by Cure53.** @noble/hashes' 2022 audit does not cover the argon2 module.
    This project checked it against RFC 9106 test vectors and Go's independent implementation, which is no substitute for an audit.
11. **No independent third-party security audit has been performed.**
12. **The built-in decoder runs on the page's own thread.** Where the browser has no native `BarcodeDetector`, the page decodes with
    jsQR, synchronously: the page cannot react while a frame is being read. A patterned picture — fine stripes, a checkerboard — takes
    the decoder far longer than any photograph of a code. The page bounds this rather than removing it: an image is measured from its
    header and refused before decoding if it is over 80 megapixels or 64 MB or not a PNG, JPEG, GIF, BMP or WebP; it is read at a
    modest width first and not read wider when that first read was slow and found nothing; at most 10 images are read from one choice;
    and after a slow camera frame the scanner pauses for as long as the frame took, so the page keeps its share of the time. One hostile
    image or camera scene can still hold the page for a moment of about a second. Moving the decoder into a Web Worker would remove
    that; the deployment's content security policy forbids workers (`worker-src 'none'`), and the page keeps that promise instead.
    The same promise keeps the QR *encoder* on that thread: the sending screen makes its codes ahead of the screen, a few at a
    time and one between two displays, so a slow machine shows each code a little longer rather than missing its turn, and the
    page stays usable while a transfer runs.
13. **Repair symbols depend on two implementations agreeing.** The rows a repair symbol is made from are drawn by arithmetic
    that every implementation must reproduce exactly (5.8); the rules use whole numbers only and the tests pin them. Two ends
    that disagree would exchange frames that all authenticate and none of which decode. The receiver detects this (what it works
    out is checked before it is stored), keeps the frames that arrived and says so, and the source symbols coming round again
    finish the transfer at about nine times the frame count. This has not been observed between the web page and itself; the
    iOS port has not been checked against it (section 11).
14. **A compressed transfer needs a receiver that can undo it.** Compression is on by default from version 3. A receiver whose
    browser lacks `DecompressionStream` (before Chrome 80, Safari 16.4 or Firefox 113) refuses a compressed transfer at its
    first frame and says why; the sender then turns compression off and sends again. Nothing is lost or shown, but a transfer
    is wasted. In a deployment with old browsers, turning compression off by habit avoids it.
15. **The repair decoder is new code, in the path of authenticated data.** It is given only frames that passed authentication,
    so an attacker without the passphrase cannot reach it at all; with the passphrase (a relay), or in a transfer in the clear,
    an attacker can feed it repair symbols of their own making, which it treats exactly as it treats the sender's: what comes
    out is checked as a frame and by the content hash, and what does not hold together is thrown away. Its work is bounded by
    the block size. It has the project's tests behind it and no independent audit.

## 9. The page's data lifecycle

- **In memory, and only in memory.** No cookies, localStorage, sessionStorage, IndexedDB, Cache Storage, or Service Worker,
  and the page never uses the File System Access API either. Tests read the source and check these one by one.
- **Masked by default.** Passphrases and received text are masked by default; switching to another window or tab re-masks them.
  A received text is not in the page at all while it waits for its check code, nor until it is asked for.
- **Auto-wipe.** 15 minutes of inactivity destroys everything by default (with a 1-minute warning); never fires mid-transfer
  or mid-scan, and the time is counted afresh from the moment one of them ends, so that a transfer which took longer than that to
  arrive is not wiped as it arrives.
- **The camera is on only while there is something to receive.** It is released as soon as everything being received has arrived, and
  stays off until the user starts a scan again. It stays on while another transfer is still on its way, and after a transfer that failed
  or could not be kept, because those codes have to be shown again.
- **Leave protection.** With content in the staging area, input in progress, or a transfer partly received, refreshing and closing
  the page ask first. A lone passphrase does not count as "work" and does not prompt.
- **Destruction means zeroing.** Deleting or clearing staging items overwrites their byte buffers with zeros; items still being
  read by a forwarding session are zeroed once no longer read. Leaving the page (`pagehide`) destroys everything likewise.
- **Nothing waits behind another page.** A transfer that has not arrived holds a key, decrypted content and the repair decoder's
  work in hand. Leaving the receive page forgets every such transfer at once — keys, decrypted chunks, what the decoder worked
  out and the passphrase — and says so; a wipe covers them too. On the receive page itself they are forgotten two minutes
  (before anything is proved) or fifteen minutes (after) without one of their frames.
- **Cards follow their items.** What lists a received item reads it from the staging area each time it acts. An item deleted or
  cleared elsewhere takes its card with it: no download, copy or display can hand out the zeroed buffer, and a comparison made for an
  item that is gone claims nothing.
- **Nothing starts from under the operator.** Preparing a transfer (a key derivation, a file read) locks the sending form, and the
  transfer is built from a copy of the content that nothing else can wipe. Leaving or wiping the page meanwhile throws the late
  result away; it is never shown, and never marked as work on the page it left.
- **Settings are not saved.** Every setting lasts only for the current page visit.

## 10. Deployment hardening

- The server listens on `127.0.0.1` only, answers only GET and HEAD, never reads request bodies, and writes no logs.
- The systemd unit runs the server as a dynamically allocated temporary user with an empty `CapabilityBoundingSet=`, enabling
  `NoNewPrivileges`, `ProtectSystem=strict` (read-only file system), `ProtectHome`, `PrivateTmp`, `PrivateDevices`,
  `MemoryDenyWriteExecute`, a system call filter, and address family restrictions. Tested on systemd 257: the service runs normally,
  the process's effective capability set is empty, the seccomp filter is active, and `systemd-analyze security helio` rates the
  overall exposure 1.2 (OK).
- Only the application's own files are embedded in the binary. The build checks "the binary's contents = the source directory";
  state files that dev tools write next to the sources never make it into the binary.

## 11. Verification

**Automated tests** (`make test`): 241 Node cases and 9 Go cases, including

- Protocol, both kinds of transfer: round trips, out-of-order frames, duplicates, unrelated QR codes mixed in; flipping any single byte
  of an encrypted frame means it is never accepted as that frame; forged manifests, chunks, lengths, and padding; a transfer that lies
  about its length ends as a failed one and never as a stuck one; showing a transfer's symbols again and again leaves every frame
  byte-for-byte unchanged; frames of versions 1 and 2, and symbols of version 3, rebuilt from the written specification alone — the
  encrypted ones with OpenSSL, the unencrypted with nothing at all — are accepted by the receiver, and the sender makes the
  version 3 ones byte for byte.
- Repair symbols (version 3): with nothing lost the sources alone finish the transfer and no repair is wanted; with a third of the
  sources lost, or nine in ten, the repair symbols finish it in about a tenth more frames; a lost manifest is worked out by a
  repair symbol; a repair symbol is refused like any frame when a single bit of it is changed, and nothing of it reaches the
  decoder; a forged repair symbol in the clear forgets the clear content and says so, and the real frames complete the transfer;
  authenticated repairs that come to nothing (two ends disagreeing) keep the frames that arrived and let the right repairs finish
  it; a symbol claiming another count voids the transfer or is dropped in the clear; a frame of another protocol version is not
  read into a transfer; leaving the page zeroes what the decoder worked out; a forged frame in the clear that does not hold
  together (a repair symbol past the end, a manifest over the limit) leaves the transfer exactly as it was, count and decoder
  included, even before its first real frame; the manifest read again while the transfer is being put together delivers once
  and never fails it. The coding on its own: blocks cover every symbol
  once and differ by at most one; the degree weights are whole numbers and pinned; rows are fixed by salt, count and number and
  pinned; with random loss from 2 to 90 percent a transfer is rebuilt on 1.0 to 1.2 times its symbols; carried symbols are solved
  exactly; a contradictory stream is refused; disposal zeroes the decoder's buffers and leaves the session's frames alone.
- Compression: what compresses comes back exactly and much smaller, what is already compressed barely changes; a stream cannot
  expand past the limit it is given, however much it claims (two megabytes of zeros stored in a few kilobytes, cut off at a
  thousand bytes of output); a stream that is not DEFLATE is refused; a browser without the streams says so; a compressed
  transfer is refused at its first frame by such a browser; one that declares less content than it holds, or more, is dropped
  with nothing delivered; the check code is the content's, compressed or not, and a relay keeps it.
- The receiver against stray and forged codes: six waiting transfers do not lock a seventh out, the oldest that has proved nothing makes
  room; three frames forged under a transfer's own salt are reported once and the real frames clear the report with one derivation in
  all; keys are derived one at a time; a frame of the other passphrase form never costs a transfer its working key, whether the budget
  refuses it or not; a transfer with no frame for two minutes (or fifteen, once begun) is forgotten; `lock()` zeroes the chunks and lets
  go of the keys of what has not arrived, and keeps what has.
- The check code: rebuilt from the written rule with OpenSSL's SHA-256 alone and pinned; the name, the type and the length each change
  it; the same file has the same code with or without a passphrase and at another QR size; at the page, a transfer re-sealed as a text
  fails the comparison with the real sending screen.
- Unencrypted frames: they are read without any passphrase and carry the 16 bytes the tag would have taken; a frame that does not
  hold together is dropped and spoils nothing; an authenticated frame fixes the kind of its transfer, so a forged unencrypted frame
  can neither be read into an encrypted one nor keep it from arriving — shown before an encrypted transfer's first frame, one that
  claims another frame count or a manifest is thrown out by that frame, which arrives as if it had never been there, and a forged
  clear transfer that has already arrived, or failed, does not keep the real frames out either; an encrypted
  frame shown under the salt of an unencrypted transfer does not hold it up; nothing authenticates such a frame, so the checksum
  is all there is.
- Passphrases: interoperability between any case and symbol variants on the two ends (full-width characters included);
  version-1 frames are still received, frames with an altered KDF number are rejected; an unconfirmed weak passphrase cannot be
  sent, a confirmed one arrives as usual; a transfer is sent unencrypted only when the caller says so.
- Interface: the sending page opens with no passphrase chosen, says what that means, and brings the passphrase back on request; the
  choice lasts for the page and follows the settings dialog; the sending screen and the received item both say when a transfer was
  not encrypted; a file is not downloaded before its check code is compared, with eight characters at each end asked for; a text
  is shown and copied as it arrives, marked "to verify" with the comparison offered, and waits like a file with the setting
  "Check code required for texts too" on, which holds back a text already on the page as well; the sending page opens on the
  defaults for an ordinary camera; the frame interval, QR size and
  error-correction level change while the codes are shown, the new frames reassembling the content under the same passphrase; after
  the sources the sending screen goes on to repair frames and counts them, and pause holds them too; what compresses goes out in
  fewer frames and arrives as it was; leaving
  the sending page while a transfer is prepared or a file read throws the late result away; leaving the receive page gives up what has
  not arrived and says so, a wipe and the idle timer cover it; the camera is let go once everything being received has arrived and
  stays off until it is started again, while another transfer still on the way, or one that could not be kept, leaves it on, and a scan
  that outlasted the idle time does not have what arrived wiped on arrival; a card goes with its item and never hands out zeroed bytes;
  a transfer from an older sender is compared against the plain content hash and says so; frames the camera missed are made up for by
  repair frames through the camera, and the page counts them.
- QR codes: the capacity table agrees with the encoder for all 160 version × error-correction combinations; real encode-then-decode
  round trips; decoding with noise.
- Images and the camera: the pixel size is read from the header of PNG, JPEG, GIF, BMP and WebP files and of nothing else; a picture is
  refused before it is decoded when it is too large, over the byte limit or no picture; ten files are looked at from one choice and the
  rest are counted; the built-in decoder reads a picture small first and gives up on one that took long to say nothing, while a code too
  fine for the small read is still found at full width; after a slow camera frame the scanner pauses.
- Passphrase normalisation and strength estimation, Argon2id's RFC test vectors, and checks that the page stores nothing,
  contacts no network, dynamically evaluates no code, and uses no weak randomness.
- Go: the static server's status codes and response headers; the embedded content is complete and byte-for-byte identical to the
  source directory.

**Real browser, build of 2026-12-29, protocol version 3** (headless Chrome 159, two instances, one showing and one reading; the
camera simulated by a canvas-fed stream installed before any of the page's own code ran, both browsers started on a fake capture
device, no physical camera reachable). The stand-in showed each code for 100 ms (50 ms in the dense run) and skipped every third
one, sources and repairs alike:

| Transfer | Source symbols | Codes the sender had shown when the item arrived | Time from the start of the scan |
| --- | --- | --- | --- |
| Encrypted, default code (77×77, H), 100 ms, a third lost | 92 | 180 (77 of them repair symbols) | 17.9 s |
| Encrypted, default code, 50 ms, camera reading 10 codes/s, a quarter lost | 92 | 283 (168 repairs) | 14.1 s |
| Unencrypted, largest code (177×177, L), 50 ms, a third lost, 183 KB of text uncompressed | 67 | 204 (122 repairs) | 10.2 s |
| Encrypted, default code, 100 ms, compression on: 183 KB of text that would have taken 1137 symbols | 132 | 245 (99 repairs) | 24.4 s |
| Unencrypted, default code, 100 ms, nothing lost | 84 | 86 (2 repairs) | 8.5 s |

The receiver read the camera at 26 to 28 frames a second through the frame callback and the native decoder, and its page showed
"repair frames taken in" and the rate; the sender changed its codes at 10.0 frames a second on the 100 ms interval and at
19.9 to 20.0 on the 50 ms interval, for the 77×77 and the 177×177 codes alike. Each item arrived with its check code, and
neither page threw anything or logged an error. What this run does not show: a physical camera, a phone, Firefox's built-in
decoder, or a file picked through the file chooser (text areas were used); and the iOS application has not been run against these frames.

**Real browser, build of 2026-12-26 with the camera released on arrival** (headless Chrome 159, two instances; the camera simulated by a
canvas-fed stream installed before any of the page's own code ran, and both browsers started on a fake capture device): a 4-frame
unencrypted text arrived 0.6 s after the scan began, and at that moment the camera's track had been stopped once and read `ended`, the
video element had no source, the preview was gone, the start control was back and no decoder was named; nothing asked for the camera again
in the three seconds after; one click started a new stream, through which a second text arrived and released the camera again; the page
threw nothing. Encrypted transfers and a physical camera were not exercised for this change; the first is covered by the automated tests.

**Real browser, build of 2026-12-26** (headless Chrome at phone window sizes, which the run of 2026-12-24 had not covered): in a window
390 px wide the code had shrunk to 198 px, and to 57 px under the browser's bars, because the foot took what it needed and the code was
allowed down to two device pixels a module, which on a threefold-density screen is a code about a centimetre wide. In a window as narrow
as a phone's the code now takes the width and the foot scrolls: 340 px in both 390 px windows, 291 px at 360×560 and 255 px at 375×548,
with the stop control in sight; on a phone held sideways 170 px instead of 57. No screen lays the code out under 160 CSS pixels. The
three desktop windows measured on 2026-12-24 were measured again and are as they were. Only the sending screen and an unencrypted
transfer were exercised.

**Real browser, build of 2026-12-24** (Chromium-based in-app browser, camera simulated by a canvas-fed stream): the sending page opened on
the new defaults; on the sending screen the interval, QR size and error-correction level were changed while the codes were shown, the
size and the level re-planning the frames (14, then 4, then 2) with the check code unchanged; the code was measured at 4, 3 and 2 device
pixels per module in 1280×800, 1366×768 and 1024×600 windows, never overlapping the title bar or the foot; a 14-frame unencrypted text
arrived on a second page in 5 seconds and its card offered nothing but the comparison, a wrong first half was refused, the sender's
code typed in lower case passed, and "Show" gave exactly what was sent; deleting the item took its card and the text displayed on it off
the page; a transfer left at 4 of 6 frames was given up with a notice and "Wipe" found nothing afterwards. The browser run caught two
layout faults that the stand-ins cannot see — the code overlapping the check code, and shrinking to one pixel per module on a short
window — both fixed and measured again. Encrypted transfers, image files and Firefox's decoder were not exercised in the browser on
this build; the first two are covered by the automated tests.

**Real browser, build of 2026-12-21** (Chromium-based): the sending page opened with "not encrypted" chosen, and one click brought
the passphrase back and another took it away; a single-frame text sent that way arrived in 1.9 seconds and a 7-frame one in 2.2
seconds with nothing typed on the receiver, character for character identical, its frames carrying KDF number `00` with the text
readable straight out of the code; the sending screen showed the notice instead of a passphrase and the received item was marked
as unencrypted; the same 7-frame text under a one-time code typed in lowercase with spaces arrived in 3.0 seconds; the settings
dialog offered the same choice and the sending page followed it; the released v0.2.0 page, shown an unencrypted code, reported an
unsupported derivation and received nothing. The page set no cookies and held no storage.
The camera was simulated with a canvas-fed video stream; no physical camera was used.

On the build of 2026-12-10, before unencrypted transfers existed, the same method verified passphrases typed with different case and
symbols on the two ends, a symbols-only input rejected as not a passphrase, the weak passphrase asking for confirmation first, and
the first commit's page sending to the current page and the reverse. File transfers arriving byte-identical in the downloaded content,
wrong check codes being rejected, and a 10-frame file showing only 10 distinct QR codes across 244 reads were verified on the build
from before the passphrase rules changed. Of these, the weak-passphrase confirmation and the first commit's frames being received
are still exercised by the automated tests on the current build; the rest has to do with code that has not changed since.

**Linux**: the amd64 and arm64 binaries ran as unprivileged users in Debian 13 containers; all 48 files the server provides of the page
were byte-identical to the sources; POST returned 405; path traversal returned 404. arm64 ran natively; amd64 ran under instruction
emulation in an arm64 container and has never run on a real x86_64 machine. The systemd unit ran correctly on the container's
systemd 257 (a build from before the passphrase rule change; the server code has not changed since).

**Not verified**: physical cameras and real phone browsers; Firefox (the jsQR path without a native decoder has automated tests
only); the systemd service on a real Ubuntu host; real clipboard writes; the iOS application against version 3 frames (it has
no version 3 of its own yet, see the README); and the sender's frame rate on a slow phone, where the codes are made ahead of the
screen on the page's own thread.

## 12. Protocol versioning and compatibility

The frame header carries a protocol version (`03` now, `02` and `01` still read) and a KDF number (`02` for newly produced encrypted frames, `00` for
unencrypted ones, `01` still accepted); the manifest carries a hash algorithm number (`01` = SHA-256 now) and, from version 3,
a compression number (`00` none, `01` DEFLATE). On unknown values, the receiver asks the user to upgrade rather than guessing at
their meaning.

- Changing the frame layout, the plaintext format, the nonce rules, or the padding rules (the padding content included) requires
  a new **protocol version**.
- Changing what protects the frames — the key derivation function, its parameters, or the form of the passphrase before derivation,
  or having no key at all — requires a new **KDF number**; old numbers keep being accepted, so after a receiver upgrades, senders
  that have not upgraded can still send in.
- Changing how repair symbols are drawn from a salt (5.8) changes nothing in the bytes' meaning but everything in whether two
  implementations can talk: it requires a new **protocol version**, so that an old receiver says the codes come from a newer
  version instead of failing to decode them.

The move from protocol version 1 to 2 changed none of the bytes' meaning: it marked a change in what the **check code** on the sending
screen is made from (section 7), which the receiver has to know to ask for the right one. A version 1 receiver shown version 2 frames
says that they come from a newer version; a version 2 receiver shown version 1 frames asks for the plain content hash, as the old
screen showed it.

The move from version 2 to 3 changed the plaintext (symbols in place of frames, 5.5), added repair symbols (5.8), their order of
showing, and compression (5.9); the frame header, the keys, the nonces and the check code are as they were. A receiver of this
version reads frames of all three; a receiver of version 1 or 2 shown version 3 frames says that they come from a newer version and
receives nothing, so the receiving end is upgraded first.

The KDF number moving from `01` to `02`, and the number `00` for frames with no key, are of the latter kind. For behaviour when
the two ends' versions differ, see the README's [version compatibility](../README.md#version-compatibility).

## 13. Third-party code

The three libraries sit directly in `web/vendor/`; the SHA-256 of every file is recorded in `MANIFEST.json`, checked by
`npm run verify:vendor` and by the tests: qrcode-generator 2.0.4 (MIT), jsQR 1.4.0 (Apache-2.0), @noble/hashes 2.5.0
(MIT, only the 6 files Argon2id needs). The cryptographic operations themselves use the browser's own WebCrypto, not
third-party code.

## 14. Reporting security issues

Please do not disclose details in a public issue. Contact the repository owner privately first, and discuss publicly only
after a fix has been confirmed.
