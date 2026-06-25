#include "common.h"
#include <bcrypt.h>

#pragma comment(lib, "bcrypt.lib")

#ifndef NT_SUCCESS
#define NT_SUCCESS(s) ((s) >= 0)
#endif

namespace dumper {

static bool aesEcbEncryptBlock(BCRYPT_KEY_HANDLE h, const uint8_t in[16], uint8_t out[16]) {
    ULONG produced = 0;
    NTSTATUS s = BCryptEncrypt(h, (PUCHAR)in, 16, nullptr, nullptr, 0, out, 16, &produced, 0);
    return NT_SUCCESS(s) && produced == 16;
}

bool aes128Cfb8Decrypt(const uint8_t key[16], const uint8_t iv[16], uint8_t* data, size_t len) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_KEY_HANDLE k = nullptr;
    NTSTATUS s;

    s = BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, nullptr, 0);
    if (!NT_SUCCESS(s)) return false;
    s = BCryptSetProperty(alg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_ECB, sizeof(BCRYPT_CHAIN_MODE_ECB), 0);
    if (!NT_SUCCESS(s)) { BCryptCloseAlgorithmProvider(alg, 0); return false; }

    s = BCryptGenerateSymmetricKey(alg, &k, nullptr, 0, (PUCHAR)key, 16, 0);
    if (!NT_SUCCESS(s)) { BCryptCloseAlgorithmProvider(alg, 0); return false; }

    uint8_t shift[16];
    memcpy(shift, iv, 16);

    bool ok = true;
    for (size_t i = 0; i < len; ++i) {
        uint8_t enc[16];
        if (!aesEcbEncryptBlock(k, shift, enc)) { ok = false; break; }

        uint8_t c = data[i];
        data[i] = c ^ enc[0];

        memmove(shift, shift + 1, 15);
        shift[15] = c;
    }

    BCryptDestroyKey(k);
    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

}
