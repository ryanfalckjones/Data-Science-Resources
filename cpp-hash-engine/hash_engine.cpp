#include <cstdint>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

// --------------------------------------------------------------------------
// SHA-256 round constants: first 32 bits of the fractional parts of the cube
// roots of the first 64 prime numbers (2 .. 311).
// --------------------------------------------------------------------------
static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

// --------------------------------------------------------------------------
// Bitwise helpers used by the SHA-256 compression function.
// --------------------------------------------------------------------------
static inline uint32_t rotr(uint32_t x, unsigned int n) {
    return (x >> n) | (x << (32 - n));
}

static inline uint32_t ch(uint32_t x, uint32_t y, uint32_t z) {
    return (x & y) ^ (~x & z);
}

static inline uint32_t maj(uint32_t x, uint32_t y, uint32_t z) {
    return (x & y) ^ (x & z) ^ (y & z);
}

static inline uint32_t big_sigma0(uint32_t x) {
    return rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22);
}

static inline uint32_t big_sigma1(uint32_t x) {
    return rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25);
}

static inline uint32_t small_sigma0(uint32_t x) {
    return rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3);
}

static inline uint32_t small_sigma1(uint32_t x) {
    return rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10);
}

// --------------------------------------------------------------------------
// SHA256 hasher — processes data incrementally and produces a 256-bit digest.
// --------------------------------------------------------------------------
class SHA256 {
public:
    SHA256() { reset(); }

    // Feed arbitrary-length data into the hasher.
    void update(const uint8_t *data, size_t length) {
        for (size_t i = 0; i < length; ++i) {
            block_[block_len_++] = data[i];
            if (block_len_ == 64) {
                compress(block_);
                total_bits_ += 512;
                block_len_ = 0;
            }
        }
    }

    void update(const std::string &s) {
        update(reinterpret_cast<const uint8_t *>(s.data()), s.size());
    }

    // Finalize the hash and return the 64-character hex digest string.
    std::string hexdigest() {
        // --- Padding ---
        total_bits_ += block_len_ * 8;
        block_[block_len_++] = 0x80;              // append bit '1'

        if (block_len_ > 56) {                     // no room for 64-bit length
            while (block_len_ < 64)
                block_[block_len_++] = 0x00;
            compress(block_);
            block_len_ = 0;
        }
        while (block_len_ < 56)
            block_[block_len_++] = 0x00;

        // Append original message length as a 64-bit big-endian integer.
        for (int i = 7; i >= 0; --i)
            block_[block_len_++] = static_cast<uint8_t>(total_bits_ >> (i * 8));

        compress(block_);

        // --- Produce hex output ---
        std::ostringstream out;
        out << std::hex << std::setfill('0');
        for (int i = 0; i < 8; ++i)
            out << std::setw(8) << state_[i];
        return out.str();
    }

    // Convenience: hash a complete string in one call.
    static std::string hash(const std::string &input) {
        SHA256 ctx;
        ctx.update(input);
        return ctx.hexdigest();
    }

private:
    uint32_t state_[8]{};
    uint8_t  block_[64]{};
    size_t   block_len_ = 0;
    uint64_t total_bits_ = 0;

    // Initial hash values: first 32 bits of the fractional parts of the
    // square roots of the first 8 primes (2 .. 19).
    void reset() {
        state_[0] = 0x6a09e667;
        state_[1] = 0xbb67ae85;
        state_[2] = 0x3c6ef372;
        state_[3] = 0xa54ff53a;
        state_[4] = 0x510e527f;
        state_[5] = 0x9b05688c;
        state_[6] = 0x1f83d9ab;
        state_[7] = 0x5be0cd19;
        block_len_ = 0;
        total_bits_ = 0;
    }

    // Process one 512-bit (64-byte) block through the compression function.
    void compress(const uint8_t block[64]) {
        uint32_t W[64];

        // Step 1 — Prepare the message schedule (W[0..63]).
        for (int t = 0; t < 16; ++t) {
            W[t] = (static_cast<uint32_t>(block[t * 4    ]) << 24)
                 | (static_cast<uint32_t>(block[t * 4 + 1]) << 16)
                 | (static_cast<uint32_t>(block[t * 4 + 2]) <<  8)
                 | (static_cast<uint32_t>(block[t * 4 + 3]));
        }
        for (int t = 16; t < 64; ++t)
            W[t] = small_sigma1(W[t-2]) + W[t-7]
                 + small_sigma0(W[t-15]) + W[t-16];

        // Step 2 — Initialize working variables from current hash state.
        uint32_t a = state_[0], b = state_[1], c = state_[2], d = state_[3];
        uint32_t e = state_[4], f = state_[5], g = state_[6], h = state_[7];

        // Step 3 — 64 rounds of compression.
        for (int t = 0; t < 64; ++t) {
            uint32_t T1 = h + big_sigma1(e) + ch(e, f, g) + K[t] + W[t];
            uint32_t T2 = big_sigma0(a) + maj(a, b, c);
            h = g;
            g = f;
            f = e;
            e = d + T1;
            d = c;
            c = b;
            b = a;
            a = T1 + T2;
        }

        // Step 4 — Add compressed chunk to the running hash.
        state_[0] += a;  state_[1] += b;  state_[2] += c;  state_[3] += d;
        state_[4] += e;  state_[5] += f;  state_[6] += g;  state_[7] += h;
    }
};

// --------------------------------------------------------------------------
// CLI — hash strings, files, or stdin.
//
//   hash_engine "hello"
//   hash_engine -f path/to/file
//   echo "hello" | hash_engine          (reads stdin when no args)
// --------------------------------------------------------------------------
static std::string hash_stream(std::istream &in) {
    SHA256 ctx;
    char buf[8192];
    while (in.read(buf, sizeof(buf)) || in.gcount() > 0)
        ctx.update(reinterpret_cast<const uint8_t *>(buf),
                   static_cast<size_t>(in.gcount()));
    return ctx.hexdigest();
}

int main(int argc, char *argv[]) {
    if (argc == 1) {
        // No arguments — read from stdin.
        std::cout << hash_stream(std::cin) << "  -" << std::endl;
        return 0;
    }

    for (int i = 1; i < argc; ++i) {
        std::string arg(argv[i]);

        if (arg == "-f" || arg == "--file") {
            if (i + 1 >= argc) {
                std::cerr << "error: " << arg << " requires a filename"
                          << std::endl;
                return 1;
            }
            ++i;
            std::ifstream file(argv[i], std::ios::binary);
            if (!file) {
                std::cerr << "error: cannot open " << argv[i] << std::endl;
                return 1;
            }
            std::cout << hash_stream(file) << "  " << argv[i] << std::endl;

        } else if (arg == "-h" || arg == "--help") {
            std::cout << "Usage: hash_engine [OPTIONS] [STRING ...]\n\n"
                         "  hash_engine \"text\"        Hash a string\n"
                         "  hash_engine -f FILE       Hash a file\n"
                         "  echo data | hash_engine   Hash from stdin\n"
                         "  hash_engine -h            Show this help\n";
            return 0;

        } else {
            std::cout << SHA256::hash(arg) << "  \"" << arg << "\"" << std::endl;
        }
    }
    return 0;
}
