// Marks of the windows the bridge agents are streaming under Hyprland. x11-bridge
// and wayland-bridge each carry this file, byte for byte: see "Streamed window
// marks" in either README.
//
// The mark of a window is the file
//   $XDG_RUNTIME_DIR/omsubsys-streamed/<instance>_<address in lower-case hex>
// and it is live while anyone holds a read lock on it that belongs to an open
// file description (F_OFD_SETLK), which the kernel drops with the process,
// however that ends. Looking (F_OFD_GETLK) takes no lock.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

// The directory, or -1 unless it is this user's own, closed to everyone else.
static int marks(const uint8_t *runtime, size_t len) {
    char path[4096];
    if (len == 0 || runtime[0] != '/' || len > sizeof(path) - 32 || memchr(runtime, 0, len)) return -1;
    snprintf(path, sizeof(path), "%.*s/omsubsys-streamed", (int)len, (const char *)runtime);
    mkdir(path, 0700);
    int dir = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir < 0) return -1;
    struct stat st;
    if (fstat(dir, &st) < 0 || st.st_uid != geteuid() || (st.st_mode & 077) != 0) {
        close(dir);
        return -1;
    }
    return dir;
}

static int mark(const uint8_t *runtime, size_t runtime_len, const uint8_t *instance, size_t instance_len,
                uint64_t address, const char *suffix, int flags) {
    char name[256];
    if (instance_len == 0 || instance_len > 200 || memchr(instance, '/', instance_len) ||
        memchr(instance, 0, instance_len) || address == 0)
        return -1;
    snprintf(name, sizeof(name), "%.*s_%llx%s", (int)instance_len, (const char *)instance,
             (unsigned long long)address, suffix);
    int dir = marks(runtime, runtime_len);
    if (dir < 0) return -1;
    int fd = openat(dir, name, flags | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);
    close(dir);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid()) {
        close(fd);
        return -1;
    }
    return fd;
}

// Mark a window as streamed until the descriptor returned is closed, or -1.
int32_t bridge_mark_hold(const uint8_t *runtime, size_t runtime_len, const uint8_t *instance,
                         size_t instance_len, uint64_t address) {
    int fd = mark(runtime, runtime_len, instance, instance_len, address, "", O_RDWR | O_CREAT);
    if (fd < 0) return -1;
    struct flock lock = {.l_type = F_RDLCK, .l_whence = SEEK_SET};
    if (fcntl(fd, F_OFD_SETLK, &lock) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

// 1 if some agent is streaming the window.
int32_t bridge_mark_live(const uint8_t *runtime, size_t runtime_len, const uint8_t *instance,
                         size_t instance_len, uint64_t address) {
    int fd = mark(runtime, runtime_len, instance, instance_len, address, "", O_RDONLY);
    if (fd < 0) return 0;
    struct flock lock = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
    int live = fcntl(fd, F_OFD_GETLK, &lock) == 0 && lock.l_type != F_UNLCK;
    close(fd);
    return live;
}

// Say which windows were opened from the marked one, for bridge_mark_opened:
// their addresses, 8 bytes each, in place of any before.
void bridge_mark_note(int32_t fd, const uint8_t *addresses, size_t len) {
    if (fd < 0 || len > 512 || ftruncate(fd, 0) < 0) return;
    if (pwrite(fd, addresses, len, 0) != (ssize_t)len && ftruncate(fd, 0) < 0) return;
}

// 1 if the agent streaming the window says it opened `other`.
int32_t bridge_mark_opened(const uint8_t *runtime, size_t runtime_len, const uint8_t *instance,
                           size_t instance_len, uint64_t address, uint64_t other) {
    if (!bridge_mark_live(runtime, runtime_len, instance, instance_len, address)) return 0;
    int fd = mark(runtime, runtime_len, instance, instance_len, address, "", O_RDONLY);
    if (fd < 0) return 0;
    uint64_t noted[64];
    ssize_t n = pread(fd, noted, sizeof(noted), 0);
    close(fd);
    for (ssize_t i = 0; i < n / 8; i++)
        if (noted[i] == other) return 1;
    return 0;
}

// The file beside a window's mark where one consumer's agent of it records its
// input, so that the consumer's other agents can tell that from a person's. The
// consumer's name, which another consumer does not share, is part of it. 0 for a
// name that cannot be.
static int input_suffix(char *suffix, size_t room, const uint8_t *consumer, size_t len) {
    if (len == 0 || len > 64) return 0;
    for (size_t i = 0; i < len; i++) {
        uint8_t c = consumer[i];
        if (!(c == '-' || c == '_' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')))
            return 0;
    }
    snprintf(suffix, room, ".input-%.*s", (int)len, (const char *)consumer);
    return 1;
}

// Replace the record whole: written aside and renamed, so that it is never read
// half written.
void bridge_input_write(const uint8_t *runtime, size_t runtime_len, const uint8_t *instance,
                        size_t instance_len, uint64_t address, const uint8_t *consumer, size_t consumer_len,
                        const uint8_t *times, size_t len) {
    char suffix[80], aside[112], name[400], from[400];
    if (!input_suffix(suffix, sizeof(suffix), consumer, consumer_len)) return;
    if (instance_len == 0 || instance_len > 150 || memchr(instance, '/', instance_len) ||
        memchr(instance, 0, instance_len) || address == 0)
        return;
    snprintf(name, sizeof(name), "%.*s_%llx%s", (int)instance_len, (const char *)instance,
             (unsigned long long)address, suffix);
    snprintf(aside, sizeof(aside), "%ld", (long)getpid());
    snprintf(from, sizeof(from), "%s.%s", name, aside);
    int dir = marks(runtime, runtime_len);
    if (dir < 0) return;
    int fd = openat(dir, from, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd >= 0) {
        int whole = write(fd, times, len) == (ssize_t)len;
        close(fd);
        if (!whole || renameat(dir, from, dir, name) < 0) unlinkat(dir, from, 0);
    }
    close(dir);
}

// The bytes read, up to len, of what the consumer's agent of a window recorded.
int32_t bridge_input_read(const uint8_t *runtime, size_t runtime_len, const uint8_t *instance,
                          size_t instance_len, uint64_t address, const uint8_t *consumer, size_t consumer_len,
                          uint8_t *times, size_t len) {
    char suffix[80];
    if (!input_suffix(suffix, sizeof(suffix), consumer, consumer_len)) return 0;
    int fd = mark(runtime, runtime_len, instance, instance_len, address, suffix, O_RDONLY);
    if (fd < 0) return 0;
    ssize_t n = read(fd, times, len);
    close(fd);
    return n < 0 ? 0 : (int32_t)n;
}
