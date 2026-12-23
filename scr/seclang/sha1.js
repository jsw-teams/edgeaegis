/** Minimal SHA-1 for the SecLang sha1 transformation (not for security decisions). */
export function sha1(input) {
    // Uint8Array lengths keep this byte count exactly representable as a Number.
    let bitLength = input.length * 8;
    const paddedLength = Math.ceil((input.length + 9) / 64) * 64;
    const padded = new Uint8Array(paddedLength);
    padded.set(input);
    padded[input.length] = 0x80;
    for (let index = 0; index < 8; index++) {
        padded[paddedLength - 1 - index] = bitLength % 256;
        bitLength = Math.floor(bitLength / 256);
    }
    const state = new Uint32Array([0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0]);
    const words = new Uint32Array(80);
    const rotateLeft = (value, count) => (value << count) | (value >>> (32 - count));
    for (let offset = 0; offset < padded.length; offset += 64) {
        for (let index = 0; index < 16; index++) {
            const at = offset + index * 4;
            words[index] = ((padded[at] << 24) | (padded[at + 1] << 16) | (padded[at + 2] << 8) | padded[at + 3]) >>> 0;
        }
        for (let index = 16; index < 80; index++)
            words[index] = rotateLeft(words[index - 3] ^ words[index - 8] ^ words[index - 14] ^ words[index - 16], 1) >>> 0;
        let a = state[0], b = state[1], c = state[2], d = state[3], e = state[4];
        for (let index = 0; index < 80; index++) {
            let f;
            let k;
            if (index < 20) {
                f = (b & c) | (~b & d);
                k = 0x5a827999;
            }
            else if (index < 40) {
                f = b ^ c ^ d;
                k = 0x6ed9eba1;
            }
            else if (index < 60) {
                f = (b & c) | (b & d) | (c & d);
                k = 0x8f1bbcdc;
            }
            else {
                f = b ^ c ^ d;
                k = 0xca62c1d6;
            }
            const temp = (rotateLeft(a, 5) + f + e + k + words[index]) >>> 0;
            e = d;
            d = c;
            c = rotateLeft(b, 30) >>> 0;
            b = a;
            a = temp;
        }
        state[0] = (state[0] + a) >>> 0;
        state[1] = (state[1] + b) >>> 0;
        state[2] = (state[2] + c) >>> 0;
        state[3] = (state[3] + d) >>> 0;
        state[4] = (state[4] + e) >>> 0;
    }
    const digest = new Uint8Array(20);
    state.forEach((word, index) => {
        digest[index * 4] = word >>> 24;
        digest[index * 4 + 1] = word >>> 16;
        digest[index * 4 + 2] = word >>> 8;
        digest[index * 4 + 3] = word;
    });
    return digest;
}
