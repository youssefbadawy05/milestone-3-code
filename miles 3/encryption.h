#ifndef ENCRYPTION_H
#define ENCRYPTION_H

#include <openssl/aes.h>
#include <stdio.h>
#include <string.h>

#define AES_KEYLEN 256
#define AES_BLOCK_SIZE 16

static inline void aes_encrypt(const unsigned char *in, unsigned char *out, const unsigned char *key) {
    AES_KEY enc_key;
    unsigned char input_block[AES_BLOCK_SIZE];
    memset(input_block, 0, AES_BLOCK_SIZE);
    strncpy((char *)input_block, (const char *)in, AES_BLOCK_SIZE);
    AES_set_encrypt_key(key, AES_KEYLEN, &enc_key);
    AES_encrypt(input_block, out, &enc_key);
}

static inline void aes_decrypt(const unsigned char *in, unsigned char *out, const unsigned char *key) {
    AES_KEY dec_key;
    AES_set_decrypt_key(key, AES_KEYLEN, &dec_key);
    AES_decrypt(in, out, &dec_key);
}

#endif