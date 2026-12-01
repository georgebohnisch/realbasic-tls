/*
 * Independently authored private no-MSL experiment. These are precisely
 * the standard C interfaces required by the captured Classic fragment.
 * Runtime stdlib symbols are not included via MSL object code.
 */
#include "RBTLSPortable.h"
#include <stdarg.h>
#include <limits.h>

#if defined(RBTLS_RUNTIME_TEST_NAMES)
#define RT_CAT_(a,b) a##b
#define RT_CAT(a,b) RT_CAT_(a,b)
#define RT_STD(n) RT_CAT(nomsl_,n)
extern void *rbtls_test_new_ptr(size_t);
extern void rbtls_test_dispose_ptr(void *);
#define RT_ALLOC(n) rbtls_test_new_ptr(n)
#define RT_FREE(p) rbtls_test_dispose_ptr(p)
#elif defined(__MWERKS__) && defined(__POWERPC__)
#include <Memory.h>
#define RT_STD(n) n
#define RT_ALLOC(n) NewPtr((Size)(n))
#define RT_FREE(p) DisposePtr((Ptr)(p))
#else
#error Build only in the isolated Classic target or with RBTLS_RUNTIME_TEST_NAMES
#endif

/* Ordinary bytes, not movable Handles. Reject signed Size overflow before
 * calling Memory Manager. Both classes keep their existing failure paths.
 * For validation, keep every allocation/free in its original app-thread
 * ownership context; do not dispatch new allocation work to an OT notifier.
 */
void *RT_STD(malloc)(size_t bytes)
{
    if (bytes > (size_t)0x7fffffffu) return 0;
    return RT_ALLOC(bytes ? bytes : 1);
}
void RT_STD(free)(void *p) { if (p) RT_FREE(p); }
void *RT_STD(calloc)(size_t n, size_t z)
{
    void *p;
    size_t bytes;
    if (z && n > (size_t)0x7fffffffu / z) return 0;
    bytes = n * z;
    p = RT_STD(malloc)(bytes);
    if (p) rt_memset(p, 0, bytes ? bytes : 1);
    return p;
}

void *RT_STD(memcpy)(void *d,const void *s,size_t n){return rt_memcpy(d,s,n);}
void *RT_STD(memmove)(void *d,const void *s,size_t n){return rt_memmove(d,s,n);}
void *RT_STD(memset)(void *d,int c,size_t n){return rt_memset(d,c,n);}
void *RT_STD(memchr)(const void *d,int c,size_t n){return rt_memchr(d,c,n);}
int RT_STD(memcmp)(const void *d,const void *s,size_t n){return rt_memcmp(d,s,n);}
size_t RT_STD(strlen)(const char *s){return rt_strlen(s);}
char *RT_STD(strcpy)(char *d,const char *s){return rt_strcpy(d,s);}
char *RT_STD(strncpy)(char *d,const char *s,size_t n){return rt_strncpy(d,s,n);}
int RT_STD(strcmp)(const char *d,const char *s){return rt_strcmp(d,s);}
char *RT_STD(strchr)(const char *s,int c){return rt_strchr(s,c);}
void RT_STD(qsort)(void *b,size_t n,size_t z,int (*cmp)(const void *,const void *))
{rt_sort(b,n,z,cmp);}

/*
 * sprintf compatibility for static candidate format strings: strings,
 * integer decimal/hex, string precision, zero/space padding, percent.
 * No floating point, wide character, %n, or vararg runtime is linked.
 * Like sprintf, capacity is the caller's obligation. The retained async
 * TCP helper caps its source to 250 bytes, appends ':' and decimal port,
 * into a verified 280-byte host_port buffer. Diagnostic call sites are
 * unchanged and need review if any additional ones survive the link.
 * Unsupported syntax returns an error rather than silently emitting a
 * partially formatted destination.
 */
static int read_count(const char **fmt)
{
    const char *f = *fmt;
    int n = 0;
    while (*f >= '0' && *f <= '9') {
        int next = *f++ - '0';
        if (n > (INT_MAX - next) / 10) return -1;
        n = 10 * n + next;
    }
    *fmt = f;
    return n;
}
static int append(char **out,int *written,char c)
{
    if (*written == INT_MAX) return 0;
    *(*out)++ = c;
    ++*written;
    return 1;
}
static int repeat(char **out,int *written,char c,int count)
{
    while (count-- > 0) if (!append(out,written,c)) return 0;
    return 1;
}
static int format_narrow(char *dest,const char *fmt,va_list ap)
{
    int written = 0;
    char *out = dest;
    for (; *fmt; ++fmt) {
        int zero, width, prec, longs, minus, count, pad;
        char code;
        unsigned long n;
        unsigned radix;
        char digits[3*sizeof(unsigned long) + 1];
        if (*fmt != '%') {
            if (!append(&out,&written,*fmt)) goto fail;
            continue;
        }
        ++fmt;
        if (*fmt == '%') {
            if (!append(&out,&written,'%')) goto fail;
            continue;
        }
        zero = (*fmt == '0');
        if (zero) ++fmt;
        width = read_count(&fmt);
        if (width < 0) goto fail;
        prec = -1;
        if (*fmt == '.') {
            ++fmt;
            prec = read_count(&fmt);
            if (prec < 0) goto fail;
        }
        longs = (*fmt == 'l');
        if (longs) ++fmt;
        code = *fmt;
        if (code == 's') {
            const char *str;
            if (longs || zero) goto fail;
            str = va_arg(ap,const char *);
            if (!str) goto fail; /* No portable %s semantics for NULL. */
            count = 0;
            while ((prec < 0 || count < prec) && str[count]) {
                if (count == INT_MAX) goto fail;
                ++count;
            }
            if (!repeat(&out,&written,' ',width-count)) goto fail;
            while (count-- > 0) if (!append(&out,&written,*str++)) goto fail;
            continue;
        }
        if (prec >= 0) goto fail;
        minus = 0;
        if (code == 'd' || code == 'i') {
            long signed_n = longs ? va_arg(ap,long) : (long)va_arg(ap,int);
            minus = signed_n < 0;
            n = minus ? 0UL-(unsigned long)signed_n : (unsigned long)signed_n;
        } else if (code == 'u' || code == 'x' || code == 'X') {
            n = longs ? va_arg(ap,unsigned long) : (unsigned long)va_arg(ap,unsigned);
        } else goto fail;
        radix = (code == 'x' || code == 'X') ? 16u : 10u;
        count = 0;
        do {
            unsigned digit = (unsigned)(n % radix);
            digits[count++] = (char)(digit < 10 ? '0'+digit : (code=='X'?'A':'a')+digit-10);
            n /= radix;
        } while (n);
        pad = width-count-minus;
        if (!zero && !repeat(&out,&written,' ',pad)) goto fail;
        if (minus && !append(&out,&written,'-')) goto fail;
        if (zero && !repeat(&out,&written,'0',pad)) goto fail;
        while (count) if (!append(&out,&written,digits[--count])) goto fail;
    }
    *out = 0;
    return written;
fail:
    *dest = 0;
    return -1;
}
int RT_STD(sprintf)(char *dest,const char *fmt,...)
{
    va_list ap;
    int written;
    va_start(ap,fmt);
    written = format_narrow(dest,fmt,ap);
    va_end(ap);
    return written;
}
