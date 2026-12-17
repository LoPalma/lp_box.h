# lp_box.h
A dependency-free, single-header process isolation and resource-control layer for Linux, macOS, and Windows. Best-effort containment for semi-trusted code (not a VM or multi-tenant security boundary).

## Introduction
I decided to build `lp_box.h` purely as a "cybersecurity experiment". I am not particularly fond of the subject, and tried accounting for all major exploits I could think of. AI was used to save me from the hustle of actually
read through WinAPI's madness, which I still had to endure myself to understand the model, and to implement strategies. The irony is palpable given the use case but I refused to let it make significant design decisions.
This is NOT something you should rely on if you plan on running hostile code. It's meant as a wrapper for buggy (but honest) code, such as LLM generated applications, or scripts.
It takes a bit to set up but once it is, it's not trivially escaped.

### Pros:
- embeddable
- cross platform
- low latency
- native bindings
- fail-closed when a request capability is unsupported

### Cons:
- It's one API, but not one guarantee: each OS has, or doesn't have, specific interfaces and security models.
- This is not inherently magically _secure_. It's _best effort_.

## Notes
- Linux is the strongest, followed by MacOS, and lastly Windows (which was tested the least, but I am working on it)
- This is still an experimental V1. It _does_ work, but it's not meant for any high-stakes security such as:
  - public code-execution services
  - multi-tenant SaaS
  - running code you would not run directly on your machine
  - security-sensitive isolation between mutually hostile tenants


## Usage
This program here acts as a simple example of `lp_box.h`'s API. As you can see it's not a "5-line wrap this process" convenience API: it is quite low level.
````c
#define LPB_IMPLEMENTATION
#include "lp_box.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--inside") == 0) {
        puts("hello from the isolated child");
        return 0;
    }

    char self[4096];
    if (lpb_executable_path(self, sizeof(self)) != LPB_OK) {
        perror("lpb_executable_path");
        return 1;
    }

    lpb_config_t cfg;
    lpb_config_init(&cfg);

    cfg.exec_path = self;

    const char *child_argv[] = { self, "--inside", NULL };
    cfg.argv = child_argv;
    cfg.envp = NULL;

    cfg.flags &= ~(LPB_OPT_CAPTURE_STDIN |
                   LPB_OPT_CAPTURE_STDERR);

    cfg.limits.timeout_ms = 2000;
    cfg.limits.cpu_ms = 1000;

    lpb_t box;
    lpb_err_t err = lpb_spawn(&box, &cfg);
    if (err != LPB_OK) {
        fprintf(stderr, "spawn failed: %s (os_error=%d)\n",
                lpb_strerror(err), box.os_error);
        return 1;
    }

    char buf[4096];
    lpb_ssize_t n;
    while ((n = lpb_read(&box, LPB_STDOUT, buf, sizeof(buf))) > 0)
        fwrite(buf, 1, (size_t)n, stdout);

    if (n < 0 && errno != EPIPE)
        fprintf(stderr, "read failed: %s\n", strerror(errno));

    err = lpb_wait(&box);
    int code = box.exit_code;
    lpb_destroy(&box);

    if (err != LPB_OK) {
        fprintf(stderr, "wait failed: %s\n", lpb_strerror(err));
        return 1;
    }

    return code;
}
````
## Installing
`wget` will suffice:
```bash
wget -O lp_box.h https://raw.githubusercontent.com/LoPalma/lp_box.h/refs/heads/main/lp_box.h
```
