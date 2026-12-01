/* Original implementations from C/interface semantics, not SDK code. */
#include "RBTLSPortable.h"

void *rt_memcpy(void *out, const void *in, size_t n)
{
    unsigned char *d = out;
    const unsigned char *s = in;
    size_t i;
    for (i = 0; i < n; ++i) d[i] = s[i];
    return out;
}
void *rt_memmove(void *out, const void *in, size_t n)
{
    unsigned char *d = out;
    const unsigned char *s = in;
    rt_addr a = (rt_addr)d, b = (rt_addr)s;
    if (a > b && a - b < n) {
        while (n) { --n; d[n] = s[n]; }
    } else rt_memcpy(out, in, n);
    return out;
}
void *rt_memset(void *out, int value, size_t n)
{
    unsigned char *d = out;
    size_t i;
    for (i = 0; i < n; ++i) d[i] = (unsigned char)value;
    return out;
}
void *rt_memchr(const void *in, int value, size_t n)
{
    const unsigned char *p = in;
    size_t i;
    for (i = 0; i < n; ++i)
        if (p[i] == (unsigned char)value) return (void *)(p + i);
    return 0;
}
int rt_memcmp(const void *a, const void *b, size_t n)
{
    const unsigned char *x = a, *y = b;
    size_t i;
    for (i = 0; i < n; ++i) if (x[i] != y[i]) return (int)x[i] - (int)y[i];
    return 0;
}
size_t rt_strlen(const char *s)
{
    const char *p = s;
    while (*p) ++p;
    return (size_t)(p - s);
}
char *rt_strcpy(char *d, const char *s)
{
    rt_memcpy(d, s, rt_strlen(s) + 1);
    return d;
}
char *rt_strncpy(char *d, const char *s, size_t n)
{
    size_t i;
    for (i = 0; i < n && s[i]; ++i) d[i] = s[i];
    for (; i < n; ++i) d[i] = 0;
    return d;
}
int rt_strcmp(const char *x, const char *y)
{
    while (*x && *x == *y) { ++x; ++y; }
    return (int)(unsigned char)*x - (int)(unsigned char)*y;
}
char *rt_strchr(const char *s, int c)
{
    do { if ((unsigned char)*s == (unsigned char)c) return (char *)s; } while (*s++);
    return 0;
}
static void swap(unsigned char *a, unsigned char *b, size_t width)
{
    while (width) {
        unsigned char u = *a;
        *a++ = *b;
        *b++ = u;
        --width;
    }
}
static void sift(unsigned char *a, size_t len, size_t width, size_t at,
                 int (*less)(const void *, const void *))
{
    while (at < len / 2) {
        size_t child = 2 * at + 1;
        if (child + 1 < len && less(a + child * width, a + (child + 1) * width) < 0)
            ++child;
        if (less(a + at * width, a + child * width) >= 0) break;
        swap(a + at * width, a + child * width, width);
        at = child;
    }
}
void rt_sort(void *base, size_t count, size_t width, int (*compare)(const void *, const void *))
{
    size_t at;
    unsigned char *a = base;
    if (count < 2 || !width || count > (size_t)-1 / width) return;
    for (at = count / 2; at; ) sift(a, count, width, --at, compare);
    while (--count) { swap(a, a + count * width, width); sift(a, count, width, 0, compare); }
}
void *rt_alloc(struct rt_heap *heap, size_t bytes)
{
    /* Classic Memory Manager Size is a signed 32-bit count. */
    if (bytes > (size_t)0x7fffffffu) return 0;
    return heap->acquire(heap->context, bytes ? bytes : 1);
}
void *rt_calloc(struct rt_heap *heap, size_t count, size_t size)
{
    void *block;
    size_t bytes;
    if (size && count > (size_t)0x7fffffffu / size) return 0;
    bytes = count * size;
    block = rt_alloc(heap, bytes);
    if (block) rt_memset(block, 0, bytes ? bytes : 1);
    return block;
}
void rt_free(struct rt_heap *heap, void *p)
{
    if (p) heap->release(heap->context, p);
}
int rt_host_port(char *out, size_t capacity, const char *host, size_t n, unsigned port)
{
    char reverse[5];
    size_t used = 0, i;
    if (!out || !capacity) return 0;
    if (!host || !n || n > 253 || !port || port > 65535u) goto fail;
    for (i = 0; i < n; ++i)
        if (!host[i] || host[i] == ':' || (unsigned char)host[i] <= 32 || (unsigned char)host[i] >= 127)
            goto fail;
    do {
        reverse[used++] = (char)('0' + port % 10u);
        port /= 10u;
    } while (port);
    if (n + 2 + used > capacity) goto fail;
    rt_memmove(out, host, n);
    out[n++] = ':';
    while (used) out[n++] = reverse[--used];
    out[n] = 0;
    return 1;
fail:
    out[0] = 0;
    return 0;
}
rt_pair rt_shr(rt_pair v, unsigned n)
{
    rt_pair result = {0, 0};
    if (!n) return v;
    if (n < 32) {
        result.lo = (v.lo >> n) | (v.hi << (32 - n));
        result.hi = v.hi >> n;
    } else if (n < 64) result.lo = v.hi >> (n - 32);
    return result;
}
static rt_pair left1(rt_pair v)
{
    rt_pair t;
    t.hi = (v.hi << 1) | (v.lo >> 31);
    t.lo = v.lo << 1;
    return t;
}
int rt_divmod(rt_pair dividend, rt_pair divisor, rt_pair *quot, rt_pair *rem)
{
    rt_pair r = {0, 0}, q = {0, 0};
    unsigned i;
    if (!(divisor.hi | divisor.lo)) return 0;
    for (i = 0; i < 64; ++i) {
        rt_word carry = r.hi >> 31;
        r = left1(r);
        r.lo |= dividend.hi >> 31;
        dividend = left1(dividend);
        q = left1(q);
        if (carry || r.hi > divisor.hi || (r.hi == divisor.hi && r.lo >= divisor.lo)) {
            r.hi -= divisor.hi + (rt_word)(r.lo < divisor.lo);
            r.lo -= divisor.lo;
            q.lo |= 1u;
        }
    }
    if (quot) *quot = q;
    if (rem) *rem = r;
    return 1;
}
