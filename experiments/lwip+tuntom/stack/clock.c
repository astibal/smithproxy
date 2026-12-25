#include "lwip/sys.h"
#include <time.h>

// Keep the NO_SYS millisecond clock inside the same module as lwIP.
u32_t sys_now(void) {

    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (u32_t)now.tv_sec * 1000u + (u32_t)(now.tv_nsec / 1000000);
}
