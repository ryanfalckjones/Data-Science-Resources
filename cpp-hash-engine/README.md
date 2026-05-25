# SHA-256 Hash Engine in C++

A self-contained, dependency-free implementation of the **SHA-256** one-way hash
algorithm in a single C++ source file.  It can hash strings from the command
line, files from disk, or arbitrary data piped through stdin.

---

## Quick start

```bash
make                        # build with g++ (or clang++)
./hash_engine "hello"       # hash a string
./hash_engine -f myfile.bin # hash a file
echo -n "data" | ./hash_engine  # hash from stdin
```

---

## How SHA-256 works — step by step

The sections below follow the flow of the code in `hash_engine.cpp`.

### 1. Constants

SHA-256 uses two sets of magic numbers derived from prime numbers:

| Constant | Source | Count |
|----------|--------|-------|
| **Initial hash values (`state_[0..7]`)** | First 32 bits of the fractional parts of the **square roots** of the first 8 primes (2, 3, 5, 7, 11, 13, 17, 19). | 8 |
| **Round constants (`K[0..63]`)** | First 32 bits of the fractional parts of the **cube roots** of the first 64 primes (2 .. 311). | 64 |

These constants are fixed by the specification (FIPS 180-4) and guarantee that
every SHA-256 implementation produces identical output for the same input.

### 2. Bitwise helper functions

Six small functions form the building blocks of the compression step.  Each
operates on 32-bit unsigned integers:

| Function | Formula | Role |
|----------|---------|------|
| `rotr(x, n)` | `(x >> n) \| (x << (32-n))` | Circular right-rotate by *n* bits. |
| `ch(x, y, z)` | `(x & y) ^ (~x & z)` | "Choose" — for each bit position, pick from *y* if *x* is 1, else from *z*. |
| `maj(x, y, z)` | `(x & y) ^ (x & z) ^ (y & z)` | "Majority" — output the bit value that appears in at least 2 of the 3 inputs. |
| `big_sigma0(x)` | `rotr(x,2) ^ rotr(x,13) ^ rotr(x,22)` | Mixing function applied to variable *a* each round. |
| `big_sigma1(x)` | `rotr(x,6) ^ rotr(x,11) ^ rotr(x,25)` | Mixing function applied to variable *e* each round. |
| `small_sigma0(x)` | `rotr(x,7) ^ rotr(x,18) ^ (x >> 3)` | Used when expanding the 16-word block into the 64-word message schedule. |
| `small_sigma1(x)` | `rotr(x,17) ^ rotr(x,19) ^ (x >> 10)` | Same — extends the message schedule from 16 to 64 words. |

### 3. Feeding data — `update()`

```
SHA256 ctx;
ctx.update(data, length);   // call as many times as needed
```

`update()` accepts bytes of any length.  Internally it fills a 64-byte
(512-bit) buffer.  Each time the buffer is full, it is immediately passed to
the `compress()` function and the running bit-count is incremented.

This streaming design means even multi-gigabyte files can be hashed without
loading them entirely into memory.

### 4. Padding — inside `hexdigest()`

Before the final block can be compressed, the message must be padded so its
total length is a multiple of 512 bits.  The padding rule is:

1. **Append a `1` bit** — in practice the byte `0x80`.
2. **Append zero bytes** until the block is 56 bytes long (leaving room for
   the 8-byte length field).  If there is not enough room, an extra 64-byte
   block of zeros is compressed first.
3. **Append the original message length** as a 64-bit big-endian integer in
   the last 8 bytes of the block.

This ensures that different-length messages never collide due to trailing
zeros, and that every message maps to a unique padded form.

### 5. The compression function — `compress()`

This is the cryptographic core.  It transforms one 512-bit block plus the
current 256-bit hash state into a new 256-bit hash state.

#### Step 5a — Build the message schedule `W[0..63]`

- `W[0..15]`: the 16 big-endian 32-bit words read directly from the 64-byte
  input block.
- `W[16..63]`: each word is computed as
  `small_sigma1(W[t-2]) + W[t-7] + small_sigma0(W[t-15]) + W[t-16]`.

This expands 512 bits of input into 2048 bits of schedule, spreading each
input bit's influence across many rounds.

#### Step 5b — Initialize working variables

Eight working variables `a` through `h` are loaded from the current hash state
(`state_[0..7]`).

#### Step 5c — 64 rounds of mixing

Each round computes:

```
T1 = h + big_sigma1(e) + ch(e, f, g) + K[t] + W[t]
T2 = big_sigma0(a) + maj(a, b, c)
```

Then the eight variables rotate downward:

```
h = g
g = f
f = e
e = d + T1
d = c
c = b
b = a
a = T1 + T2
```

Every round combines a round constant `K[t]`, a schedule word `W[t]`, and
nonlinear mixing.  After 64 rounds, every bit of the input block has
influenced every bit of the output.

#### Step 5d — Update the hash state

After all 64 rounds, the working variables are added back to the previous
state:

```
state_[0] += a;  state_[1] += b;  ...  state_[7] += h;
```

This "feed-forward" addition means `compress()` cannot be inverted even if
someone finds the working variables — the original state was added in and
then discarded.

### 6. Producing the digest — `hexdigest()`

Once padding and the final `compress()` are done, the eight 32-bit state words
are concatenated in big-endian order and converted to a 64-character lowercase
hexadecimal string — the familiar SHA-256 hash output.

```
2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824
```

### 7. Why the hash is "one-way"

Three properties make SHA-256 practically irreversible:

1. **Information loss** — any-length input is squeezed into exactly 256 bits.
   Infinitely many inputs map to each output.
2. **Nonlinear mixing** — `ch`, `maj`, rotations, and modular addition create
   complex bit dependencies that cannot be "unwound" algebraically.
3. **Feed-forward addition** — the `state += working_variable` step at the end
   of each block destroys the information needed to reverse the compression.

No known attack can recover an input from a SHA-256 digest faster than brute
force (2^256 attempts for a full preimage).

---

## CLI reference

| Usage | Description |
|-------|-------------|
| `hash_engine "text"` | Hash a literal string. |
| `hash_engine -f FILE` | Hash a file (binary-safe). |
| `echo data \| hash_engine` | Hash data from stdin. |
| `hash_engine -h` | Print help. |

Multiple arguments can be mixed:

```bash
./hash_engine "foo" "bar" -f secrets.txt
```

---

## Building

Requires a C++17 compiler.  No external libraries.

```bash
make              # default: g++ -std=c++17 -O2
make CXX=clang++  # use Clang instead
make clean        # remove the binary
```

---

## Test vectors

| Input | SHA-256 |
|-------|---------|
| `""` (empty) | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `"abc"` | `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad` |
| `"hello"` | `2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824` |

These match the NIST reference values from FIPS 180-4.

---

## License

This code is provided as a learning resource and is free to use, modify, and
distribute.
