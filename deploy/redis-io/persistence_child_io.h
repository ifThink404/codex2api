/* Optional Redis 7.4.11 build hook. Both call sites run in a disk-writing
 * child before it opens the new file. The foreground process never calls it. */
#ifndef CODEX_PERSISTENCE_CHILD_IO_H
#define CODEX_PERSISTENCE_CHILD_IO_H
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>

static void assignPersistenceChildIO(const char *setting) {
    const char *path = getenv(setting);
    if (!path || !path[0]) return;
    int fd = open(path, O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd >= 0) {
        ssize_t wrote;
        do { wrote = write(fd, "0", 1); } while (wrote < 0 && errno == EINTR);
        int write_errno = errno;
        close(fd);
        if (wrote == 1) return;
        errno = write_errno;
    }
    /* Preserve backups if delegation fails. The deployment must monitor this
     * warning and actual child-group io.stat before advertising a working cap. */
    serverLog(LL_WARNING, "Persistence child I/O placement failed for %s: %s",
              setting, strerror(errno));
}
#endif
