/* Research-only NAPI initialization fault injection. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
static int primary=-1;
/* glibc and musl use different types for the ioctl request. */
#ifdef __GLIBC__
typedef unsigned long ioctl_request_t;
#else
typedef int ioctl_request_t;
#endif

int ioctl(int fd, ioctl_request_t request, ...)
{
    static int (*real_ioctl)(int, ioctl_request_t, ...);
    if(!real_ioctl) real_ioctl=dlsym(RTLD_NEXT,"ioctl");
    va_list ap;va_start(ap,request);unsigned long arg=va_arg(ap,unsigned long);va_end(ap);
    const char *fault=getenv("TAYGA_TEST_NAPI_FAIL");
    if(fault && request==(ioctl_request_t)TUNSETIFF && (((struct ifreq *)arg)->ifr_flags&IFF_NAPI) &&
       (!strcmp(fault,"unsupported-main") || (!strcmp(fault,"unsupported-worker") && primary>=0))) {
        errno=EOPNOTSUPP;return -1;
    }
    int ret=real_ioctl(fd,request,arg);
    if(ret==0 && request==(ioctl_request_t)TUNSETIFF && primary<0) primary=fd;
    if(ret==0 && request==(ioctl_request_t)TUNGETIFF && fault &&
       (!strcmp(fault,"unverified-main") || (!strcmp(fault,"unverified-worker") && fd!=primary)))
        ((struct ifreq *)arg)->ifr_flags &= ~IFF_NAPI;
    return ret;
}
