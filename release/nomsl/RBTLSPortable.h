/* Original isolated dependency-shape proof; not a drop-in Classic ABI. */
#ifndef RT_PORTABLE_H
#define RT_PORTABLE_H
#include <stddef.h>
#if defined(__MWERKS__) && defined(__POWERPC__)
/* Namespaced Classic pointer and word types; no dependency on stdint.h. */
typedef unsigned long rt_word;
typedef unsigned long rt_addr;
typedef char rt_require_word32[sizeof(rt_word)==4 ? 1 : -1];
typedef char rt_require_pointer32[sizeof(rt_addr)==sizeof(void *) ? 1 : -1];
#else
#include <stdint.h>
typedef uint32_t rt_word;
typedef uintptr_t rt_addr;
#endif
void *rt_memcpy(void *, const void *, size_t);
void *rt_memmove(void *, const void *, size_t);
void *rt_memset(void *, int, size_t);
void *rt_memchr(const void *, int, size_t);
int rt_memcmp(const void *, const void *, size_t);
size_t rt_strlen(const char *);
char *rt_strcpy(char *, const char *);
char *rt_strncpy(char *, const char *, size_t);
int rt_strcmp(const char *, const char *);
char *rt_strchr(const char *, int);
void rt_sort(void *, size_t, size_t, int (*)(const void *, const void *));
struct rt_heap {
    void *(*acquire)(void *, size_t);
    void (*release)(void *, void *);
    void *context;
};
void *rt_alloc(struct rt_heap *, size_t);
void *rt_calloc(struct rt_heap *, size_t, size_t);
void rt_free(struct rt_heap *, void *);
int rt_host_port(char *, size_t, const char *, size_t, unsigned);
typedef struct { rt_word hi, lo; } rt_pair;
rt_pair rt_shr(rt_pair, unsigned);
int rt_divmod(rt_pair, rt_pair, rt_pair *, rt_pair *);
#endif
