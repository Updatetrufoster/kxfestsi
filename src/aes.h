#ifndef AES_H
#define AES_H
#include <stdint.h>
/* AES-128 single-block encrypt (used to build a CTR keystream). */
void aes128_encrypt_block(const uint8_t key[16], const uint8_t in[16],
                          uint8_t out[16]);
#endif
