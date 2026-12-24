/*
 * morphd: synthetic target for the METAMORPH example dossier.
 *
 * NOT a real product. This is a deliberately vulnerable frame parser used to
 * demonstrate the loop end-to-end: root cause, primitive, exploit, novelty sweep.
 *
 * The bug: frame_parse() trusts the 16-bit declared length and copies it into a
 * 256-byte stack buffer without checking it.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_FRAME 256

struct frame {
    uint16_t len;
    unsigned char data[MAX_FRAME];
};

/* Present in the binary so the ret2win step has a target. Never called normally. */
__attribute__((used)) void win(void)
{
    puts("[+] control flow hijacked: win() reached");
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
int frame_parse(const unsigned char *in, size_t n, struct frame *out)
{
    if (n < 2)
        return -1;

    out->len = (uint16_t)((in[0] << 8) | in[1]);

    /* Only checks that the payload is present, not that it fits. */
    if (n - 2 < out->len)
        return -1;

    memcpy(out->data, in + 2, out->len); /* <-- CWE-121: no out->len <= MAX_FRAME */

    return 0;
}

int main(void)
{
    static unsigned char buf[(1 << 16) + 2];
    size_t len;
    struct frame f = {0};

    len = fread(buf, 1, sizeof(buf), stdin);

    if (frame_parse(buf, len, &f) != 0) {
        fprintf(stderr, "parse error\n");
        return 2;
    }

    printf("frame ok: len=%u first=%02x%02x\n", f.len, f.data[0], f.data[1]);
    return 0;
}
