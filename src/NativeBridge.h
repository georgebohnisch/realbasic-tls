#ifndef CLASSIC_HTTPS_NATIVE_BRIDGE_H
#define CLASSIC_HTTPS_NATIVE_BRIDGE_H
#ifdef __cplusplus
extern "C" {
#endif
int NB_Begin(const char *host, const char *path);
int NB_BeginRequest(const char *method, const char *host, const char *path,
                    const char *headers, const char *content_type,
                    const void *body, unsigned long length);
int NB_Error(void);
const char *NB_Headers(unsigned long *length);
int NB_Poll(void);
int NB_Cancel(void);
int NB_HTTPStatus(void);
const char *NB_Status(void);
const char *NB_Body(unsigned long *length);
int NB_OTProbe(void);
#ifdef __cplusplus
}
#endif
#endif
