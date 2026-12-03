/* zipkeep: list, add, extract and check members of a zip file (uses miniz). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "miniz.h"

static int list_members(const char *zip)
{
    mz_zip_archive a;
    mz_zip_archive_file_stat st;
    mz_uint i, n;
    memset(&a, 0, sizeof a);
    if (!mz_zip_reader_init_file(&a, zip, 0)) return 1;
    n = mz_zip_reader_get_num_files(&a);
    for (i = 0; i < n; i++)
        if (mz_zip_reader_file_stat(&a, i, &st)) printf("%10u %08x %s\n", (unsigned)st.m_uncomp_size, (unsigned)st.m_crc32, st.m_filename);
    return !mz_zip_reader_end(&a);
}

static int take_member(const char *zip, const char *name, const char *to)
{
    mz_zip_archive a;
    int at, rc = 1;
    memset(&a, 0, sizeof a);
    if (!mz_zip_reader_init_file(&a, zip, 0)) return 1;
    at = mz_zip_reader_locate_file(&a, name, NULL, 0);
    if (at >= 0) rc = !mz_zip_reader_extract_to_file(&a, (mz_uint)at, to, 0);
    mz_zip_reader_end(&a);
    return rc;
}

static int add_member(const char *zip, const char *name, const char *from)
{
    mz_zip_archive a;
    memset(&a, 0, sizeof a);
    if (mz_zip_reader_init_file(&a, zip, 0)) {
        if (!mz_zip_writer_init_from_reader(&a, zip)) return 1;
    } else if (!mz_zip_writer_init_file(&a, zip, 0)) return 1;
    int ok = mz_zip_writer_add_file(&a, name, from, NULL, 0, MZ_BEST_COMPRESSION);
    ok = mz_zip_writer_finalize_archive(&a) && ok;
    return !(mz_zip_writer_end(&a) && ok);
}

static int squeeze_memory(const char *text)
{
    mz_ulong n = (mz_ulong)strlen(text), cn = mz_compressBound(n), dn = n;
    unsigned char *c = malloc(cn), *d = malloc(n + 1);
    int bad = mz_compress(c, &cn, (const unsigned char *)text, n) != MZ_OK || mz_uncompress(d, &dn, c, cn) != MZ_OK || dn != n;
    printf("%lu %lu\n", (unsigned long)n, (unsigned long)cn);
    free(c); free(d);
    return bad;
}

int main(int argc, char **argv)
{
    mz_zip_error e;
    if (argc < 3) return 2;
    switch (argv[1][0]) {
    case 'l': return list_members(argv[2]);
    case 'x': return argc > 4 ? take_member(argv[2], argv[3], argv[4]) : 2;
    case 'a': return argc > 4 ? add_member(argv[2], argv[3], argv[4]) : 2;
    case 't': return !mz_zip_validate_file_archive(argv[2], 0, &e);
    case 'm': return squeeze_memory(argv[2]);
    }
    return 2;
}
