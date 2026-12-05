/* certpeek: check a certificate chain for a name, fetch a banner, keep generator state (uses Mbed TLS). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "mbedtls/x509_crt.h"
#include "mbedtls/net_sockets.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/xtea.h"
#include "mbedtls/md4.h"
#include "mbedtls/pk.h"

static int check_chain(const char *chain, const char *roots, const char *name)
{
    mbedtls_x509_crt c, r;
    uint32_t flags = 0;
    char text[1024];
    mbedtls_x509_crt_init(&c);
    mbedtls_x509_crt_init(&r);
    int rc = mbedtls_x509_crt_parse_file(&c, chain);
    if (!rc) rc = mbedtls_x509_crt_parse_file(&r, roots);
    if (!rc) {
        mbedtls_x509_crt_info(text, sizeof text, "", &c);
        puts(text);
        rc = mbedtls_x509_crt_verify(&c, &r, NULL, name, &flags, NULL, NULL);
    }
    mbedtls_x509_crt_free(&c);
    mbedtls_x509_crt_free(&r);
    printf("%08x\n", (unsigned)flags);
    return rc;
}

static int banner(const char *host, const char *port, unsigned char *out, size_t cap)
{
    mbedtls_net_context n;
    mbedtls_net_init(&n);
    int got = mbedtls_net_connect(&n, host, port, MBEDTLS_NET_PROTO_TCP);
    if (!got) got = mbedtls_net_recv_timeout(&n, out, cap, 5000);
    mbedtls_net_free(&n);
    return got;
}

static int wait_one(const char *port)
{
    mbedtls_net_context l, c;
    mbedtls_net_init(&l);
    mbedtls_net_init(&c);
    int rc = mbedtls_net_bind(&l, NULL, port, MBEDTLS_NET_PROTO_TCP);
    if (!rc) rc = mbedtls_net_accept(&l, &c, NULL, 0, NULL);
    if (!rc) rc = mbedtls_net_send(&c, (const unsigned char *)"ready\n", 6);
    mbedtls_net_free(&c);
    mbedtls_net_free(&l);
    return rc;
}

static void token(const char *seed, unsigned char *p, size_t n)
{
    mbedtls_entropy_context e;
    mbedtls_ctr_drbg_context d;
    mbedtls_entropy_init(&e);
    mbedtls_ctr_drbg_init(&d);
    if (!mbedtls_ctr_drbg_seed(&d, mbedtls_entropy_func, &e, NULL, 0)) {
        if (mbedtls_ctr_drbg_update_seed_file(&d, seed)) mbedtls_ctr_drbg_write_seed_file(&d, seed);
        mbedtls_ctr_drbg_random(&d, p, n);
    }
    mbedtls_ctr_drbg_free(&d);
    mbedtls_entropy_free(&e);
}

static void old_blocks(const unsigned char key[16], unsigned char *p, size_t n)
{
    mbedtls_xtea_context x;
    unsigned char sum[16];
    mbedtls_xtea_init(&x);
    mbedtls_xtea_setup(&x, key);
    for (; n >= 8; n -= 8, p += 8) mbedtls_xtea_crypt_ecb(&x, MBEDTLS_XTEA_DECRYPT, p, p);
    mbedtls_xtea_free(&x);
    mbedtls_md4_ret(key, 16, sum);
    for (int i = 0; i < 16; i++) printf("%02x", sum[i]);
    putchar('\n');
}

int main(int argc, char **argv)
{
    unsigned char buf[512], key[16];
    if (argc < 4) return 2;
    if (argv[1][0] == 'c') return argc > 4 ? check_chain(argv[2], argv[3], argv[4]) != 0 : 2;
    if (argv[1][0] == 'w') return wait_one(argv[2]) != 0;
    int n = banner(argv[2], argv[3], buf, sizeof buf - 1);
    if (n > 0) {
        token("state.bin", key, sizeof key);
        old_blocks(key, buf, (size_t)n);
    }
    return n <= 0;
}
