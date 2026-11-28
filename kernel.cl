// SPDX-License-Identifier: MPL-2.0
__constant uint sha_k[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
    0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
    0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
    0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
    0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
    0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
    0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
    0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

#define ROR(x, n) rotate((uint)(x), (uint)(32 - (n)))

inline void compress(__private uint *state, __private uint *w) {
    uint a = state[0], b = state[1], c = state[2], d = state[3];
    uint e = state[4], f = state[5], g = state[6], h = state[7];
    #pragma unroll
    for (uint i = 0; i < 64; i++) {
        if (i >= 16) {
            uint x = w[(i + 1) & 15], y = w[(i + 14) & 15];
            uint s0 = ROR(x, 7) ^ ROR(x, 18) ^ (x >> 3);
            uint s1 = ROR(y, 17) ^ ROR(y, 19) ^ (y >> 10);
            w[i & 15] += s0 + w[(i + 9) & 15] + s1;
        }
        uint s1 = ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25);
        uint ch = bitselect(g, f, e);
        uint t1 = h + s1 + ch + sha_k[i] + w[i & 15];
        uint s0 = ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22);
        uint maj = bitselect(a, b, a ^ c);
        uint t2 = s0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

inline void set_byte(__private uint *w, uint offset, uchar value) {
    uint shift = 24 - (offset & 3) * 8;
    uint index = (offset & 63) >> 2;
    w[index] = (w[index] & ~(255U << shift)) | ((uint)value << shift);
}

inline void hash_event(__constant const uint *message, uint blocks,
                       __constant const uint *initial, uint nonce_offset,
                       __private const uchar *nonce, uint hash_offset,
                       __private const uchar *content_hash, __private uint *state) {
    #pragma unroll
    for (uint i = 0; i < 8; i++) state[i] = initial[i];
    for (uint block = 0; block < blocks; block++) {
        uint w[16];
        #pragma unroll
        for (uint i = 0; i < 16; i++) w[i] = message[block * 16 + i];
        #pragma unroll
        for (uint i = 0; i < 8; i++) {
            uint pos = nonce_offset + i;
            if ((pos >> 6) == block) set_byte(w, pos, nonce[i]);
        }
        if (hash_offset != 0xffffffffU) {
            #pragma unroll
            for (uint i = 0; i < 43; i++) {
                uint pos = hash_offset + i;
                if ((pos >> 6) == block) set_byte(w, pos, content_hash[i]);
            }
        }
        compress(state, w);
    }
}

__constant char b64_url[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
__constant char b64_std[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

__kernel void search(ulong start, uint count, __global uint *result) {
    size_t index = get_global_id(0);
    if (index >= count) return;
    ulong candidate = start + index;
    uchar nonce[8], content_hash[43];
    #pragma unroll
    for (uint i = 0; i < 8; i++) nonce[i] = b64_url[(candidate >> (42 - i * 6)) & 63];
    uint digest[8];
    hash_event(first_message, FIRST_BLOCKS, first_initial, FIRST_NONCE_OFFSET,
               nonce, 0xffffffffU, content_hash, digest);
    #pragma unroll
    for (uint i = 0; i < 43; i++) {
        uint bit = i * 6, word = bit >> 5, shift = bit & 31;
        uint value = digest[word] << shift;
        if (shift > 26 && word < 7) value |= digest[word + 1] >> (32 - shift);
        content_hash[i] = b64_std[value >> 26];
    }
    hash_event(second_message, SECOND_BLOCKS, second_initial, SECOND_NONCE_OFFSET,
               nonce, SECOND_HASH_OFFSET, content_hash, digest);
    if ((digest[0] & PREFIX_MASK_0) == PREFIX_VALUE_0 &&
        (digest[1] & PREFIX_MASK_1) == PREFIX_VALUE_1 &&
        (digest[2] & PREFIX_MASK_2) == PREFIX_VALUE_2)
        atomic_min(result, (uint)index);
}
