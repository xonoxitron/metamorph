/*
 * morphd-fixed: patched synthetic target for the METAMORPH example dossier.
 *
 * NOT a real product. This is the fixed variant of the deliberately vulnerable
 * frame parser used to demonstrate the loop end-to-end and verify regression.
 *
 * The fix: frame_parse() enforces out->len <= MAX_FRAME before copying into the
 * 256-byte stack buffer.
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

    /* Ensure the input buffer contains the declared payload. */
    if (n - 2 < out->len)
        return -1;

    /* FIX: reject frames that cannot fit the destination buffer. */
    if (out->len > MAX_FRAME)
        return -2;

    memcpy(out->data, in + 2, out->len); /* fixed build */

    return 0;
}

int main(void)
{
    static unsigned char buf[(1 << 16) + 2];
    size_t len;
    struct frame f = {0};
    int rc;

    len = fread(buf, 1, sizeof(buf), stdin);

    rc = frame_parse(buf, len, &f);
    if (rc == -2) {
        fprintf(stderr, "parse error: frame length exceeds max (%u)\n", (unsigned)MAX_FRAME);
        return 2;
    }
    if (rc != 0) {
        fprintf(stderr, "parse error\n");
        return 2;
    }

    printf("frame ok: len=%u first=%02x%02x\n", f.len, f.data[0], f.data[1]);
    return 0;
}
