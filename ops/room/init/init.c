/*
 * The room's /init (ops/room, step 5 «Запечатана кімната»): the whole program of the initrd, one static binary. No
 * shell, no busybox, no other program in the initrd. What it does, in order; on any failure one line on the console
 * and a reboot, never a prompt:
 *
 *   1. /dev, /proc, /sys; the magic SysRq off (the serial console can send it);
 *   2. the three modules the root needs (dm-bufio, dm-verity, overlay; signed by Canonical, module.sig_enforce=1),
 *      then no module ever again (kernel.modules_disabled) and no kexec (kernel.kexec_load_disabled: a root process
 *      could otherwise boot another signed kernel with the PCRs of this one);
 *   3. the SystemdOptions EFI variable must not be there: with Secure Boot off systemd takes it as options, for itself
 *      and for its generators (systemd.run=, systemd.debug_shell, ...), and only a root process of an earlier boot
 *      or the platform could have set it;
 *   4. bbroom.verity=<root hash>,<salt>,<data blocks> from the cmdline, which is the UKI's own and measured into
 *      PCR 4 with it (the patched stub never takes another one);
 *   5. the partitions named bbroom-root and bbroom-hash, each exactly once;
 *   6. a dm-verity device over them: sha256, 4096-byte blocks, no superblock (every parameter is on the cmdline),
 *      restart_on_corruption (a changed block read later reboots the machine);
 *   7. its squashfs as the root, read only; /run and /tmp in memory; /var an overlay whose upper layer is in /run;
 *      /etc and /usr stay read only for good;
 *   8. into the root, and systemd, with a clean environment and SYSTEMD_EFI_OPTIONS empty.
 *
 * Built by ops/room/inside.sh: gcc -static. With -DBBROOM_TEST only the parsing is built, for test/room-image.test.js.
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define VERITY_ARG "bbroom.verity="
#define HEX64 64

struct verity {
  char roothash[HEX64 + 1];
  char salt[HEX64 + 1];
  unsigned long long blocks;
};

static int is_hex64(const char *s, size_t n) {
  if (n != HEX64) return 0;
  for (size_t i = 0; i < n; i++) if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f'))) return 0;
  return 1;
}

/* The one bbroom.verity= of a cmdline: 0 and *v filled, or -1 (none, two, or not <64 hex>,<64 hex>,<blocks>). */
static int parse_verity(const char *cmdline, struct verity *v) {
  int found = 0;
  const char *p = cmdline;
  while (*p) {
    while (*p == ' ' || *p == '\t' || *p == '\n') p++;
    if (!*p) break;
    const char *start = p;
    while (*p && *p != ' ' && *p != '\t' && *p != '\n') p++;
    size_t len = (size_t)(p - start);
    if (len < sizeof(VERITY_ARG) - 1 || strncmp(start, VERITY_ARG, sizeof(VERITY_ARG) - 1) != 0) continue;
    if (found++) return -1;
    const char *val = start + sizeof(VERITY_ARG) - 1;
    size_t vlen = len - (sizeof(VERITY_ARG) - 1);
    const char *c1 = memchr(val, ',', vlen);
    if (!c1) return -1;
    const char *c2 = memchr(c1 + 1, ',', vlen - (size_t)(c1 + 1 - val));
    if (!c2) return -1;
    if (!is_hex64(val, (size_t)(c1 - val)) || !is_hex64(c1 + 1, (size_t)(c2 - c1 - 1))) return -1;
    const char *num = c2 + 1; size_t nlen = vlen - (size_t)(num - val);
    if (nlen < 1 || nlen > 12) return -1;
    unsigned long long n = 0;
    for (size_t i = 0; i < nlen; i++) { if (!isdigit((unsigned char)num[i])) return -1; n = n * 10 + (unsigned long long)(num[i] - '0'); }
    if (n < 1 || n > (1ULL << 32)) return -1;
    memcpy(v->roothash, val, HEX64); v->roothash[HEX64] = 0;
    memcpy(v->salt, c1 + 1, HEX64); v->salt[HEX64] = 0;
    v->blocks = n;
  }
  return found == 1 ? 0 : -1;
}

/* From the text of a uevent file: 1 when its PARTNAME is `name` (and *maj, *min filled), 0 otherwise. */
static int uevent_is(const char *text, const char *name, unsigned *maj, unsigned *min) {
  int named = 0, hm = 0, hn = 0;
  const char *l = text;
  while (*l) {
    const char *e = strchr(l, '\n'); size_t n = e ? (size_t)(e - l) : strlen(l);
    if (n > 9 && strncmp(l, "PARTNAME=", 9) == 0 && n - 9 == strlen(name) && strncmp(l + 9, name, n - 9) == 0) named = 1;
    else if (n > 6 && strncmp(l, "MAJOR=", 6) == 0) { *maj = (unsigned)strtoul(l + 6, NULL, 10); hm = 1; }
    else if (n > 6 && strncmp(l, "MINOR=", 6) == 0) { *min = (unsigned)strtoul(l + 6, NULL, 10); hn = 1; }
    if (!e) break;
    l = e + 1;
  }
  return named && hm && hn;
}

#ifdef BBROOM_TEST
/* bbroom-init-test verity <cmdline> | uevent <name> <text>: what the parsers make of their input. */
int main(int argc, char **argv) {
  if (argc == 3 && strcmp(argv[1], "verity") == 0) {
    struct verity v;
    if (parse_verity(argv[2], &v) < 0) { puts("refused"); return 1; }
    printf("%s %s %llu\n", v.roothash, v.salt, v.blocks);
    return 0;
  }
  if (argc == 4 && strcmp(argv[1], "uevent") == 0) {
    unsigned maj = 0, min = 0;
    if (!uevent_is(argv[3], argv[2], &maj, &min)) { puts("no"); return 1; }
    printf("%u:%u\n", maj, min);
    return 0;
  }
  return 2;
}
#else

#include <linux/dm-ioctl.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>

static void say(const char *fmt, ...) {
  char b[600];
  int n = snprintf(b, sizeof b, "bbroom-init: ");
  va_list a; va_start(a, fmt); vsnprintf(b + n, sizeof b - (size_t)n - 2, fmt, a); va_end(a);
  size_t l = strlen(b); b[l++] = '\n'; b[l] = 0;
  int fd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
  if (fd >= 0) { if (write(fd, b, l) < 0) { /* nowhere else to say it */ } close(fd); }
}

static void die(const char *fmt, ...) __attribute__((noreturn, format(printf, 1, 2)));
static void die(const char *fmt, ...) {
  int err = errno;
  char b[500];
  va_list a; va_start(a, fmt); vsnprintf(b, sizeof b, fmt, a); va_end(a);
  say("FAIL: %s (errno %d); rebooting in 10 s", b, err);
  sleep(10);
  sync();
  reboot(RB_AUTOBOOT);
  for (;;) pause();
}

static int write_file(const char *path, const char *s) {
  int fd = open(path, O_WRONLY | O_CLOEXEC);
  if (fd < 0) return -1;
  ssize_t w = write(fd, s, strlen(s));
  close(fd);
  return w == (ssize_t)strlen(s) ? 0 : -1;
}

static void load_module(const char *name) {
  char p[128];
  snprintf(p, sizeof p, "/lib/modules/%s.ko", name);
  int fd = open(p, O_RDONLY | O_CLOEXEC);
  if (fd < 0) die("module %s is not in the initrd", name);
  if (syscall(SYS_finit_module, fd, "", 0) < 0 && errno != EEXIST) die("module %s does not load", name);
  close(fd);
}

/* The partition named `name`: 1 found once (*dev filled), 0 not yet; two of the same name are fatal. */
static int find_part(const char *name, dev_t *dev) {
  DIR *d = opendir("/sys/class/block");
  if (!d) return 0;
  int n = 0; unsigned maj = 0, min = 0;
  struct dirent *e;
  while ((e = readdir(d))) {
    if (e->d_name[0] == '.') continue;
    char p[300], text[2048];
    snprintf(p, sizeof p, "/sys/class/block/%s/uevent", e->d_name);
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) continue;
    ssize_t r = read(fd, text, sizeof text - 1);
    close(fd);
    if (r <= 0) continue;
    text[r] = 0;
    unsigned a = 0, b = 0;
    if (uevent_is(text, name, &a, &b)) { n++; maj = a; min = b; }
  }
  closedir(d);
  if (n > 1) die("%d partitions are named %s: the room boots only from one", n, name);
  if (n == 1) *dev = makedev(maj, min);
  return n;
}

static void dm_io(struct dm_ioctl *io, size_t size, const char *name) {
  memset(io, 0, size);
  io->version[0] = DM_VERSION_MAJOR; io->version[1] = 0; io->version[2] = 0;
  io->data_size = (uint32_t)size;
  io->data_start = sizeof(struct dm_ioctl);
  snprintf(io->name, sizeof io->name, "%s", name);
}

/* The verity device over the two partitions: its dev_t. */
static dev_t verity_open(dev_t data, dev_t hash, const struct verity *v) {
  const char *name = "bbroom-root";
  int fd = open("/dev/mapper/control", O_RDWR | O_CLOEXEC);
  if (fd < 0) die("no device-mapper control");
  static char buf[16384] __attribute__((aligned(8)));
  struct dm_ioctl *io = (struct dm_ioctl *)buf;
  dm_io(io, sizeof(struct dm_ioctl), name);
  if (ioctl(fd, DM_DEV_CREATE, io) < 0) die("dm create");
  uint64_t d = io->dev;
  unsigned dmaj = (unsigned)((d & 0xfff00) >> 8), dmin = (unsigned)((d & 0xff) | ((d >> 12) & 0xfff00));
  dm_io(io, sizeof buf, name);
  io->target_count = 1;
  io->flags = DM_READONLY_FLAG;
  struct dm_target_spec *t = (struct dm_target_spec *)(buf + sizeof(struct dm_ioctl));
  t->sector_start = 0;
  t->length = v->blocks * 8;
  snprintf(t->target_type, sizeof t->target_type, "verity");
  char *params = (char *)(t + 1);
  size_t room = sizeof buf - sizeof(struct dm_ioctl) - sizeof(struct dm_target_spec);
  int pl = snprintf(params, room, "1 %u:%u %u:%u 4096 4096 %llu 0 sha256 %s %s 1 restart_on_corruption",
                    major(data), minor(data), major(hash), minor(hash), v->blocks, v->roothash, v->salt);
  if (pl < 0 || (size_t)pl >= room) die("verity table too long");
  t->next = (uint32_t)((sizeof(struct dm_target_spec) + (size_t)pl + 1 + 7) & ~(size_t)7);
  io->data_size = (uint32_t)(sizeof(struct dm_ioctl) + t->next);
  if (ioctl(fd, DM_TABLE_LOAD, io) < 0) die("verity table refused (a wrong root hash or salt?)");
  dm_io(io, sizeof(struct dm_ioctl), name);
  if (ioctl(fd, DM_DEV_SUSPEND, io) < 0) die("verity device does not start");
  close(fd);
  return makedev(dmaj, dmin);
}

static void mnt(const char *src, const char *dst, const char *type, unsigned long flags, const char *opts) {
  if (mount(src, dst, type, flags, opts) < 0) die("mount %s on %s", type ? type : src, dst);
}

int main(void) {
  if (getpid() != 1) { fprintf(stderr, "bbroom-init: only as PID 1 of the room's initrd\n"); return 1; }
  umask(022);
  mkdir("/dev", 0755); mkdir("/proc", 0555); mkdir("/sys", 0555); mkdir("/newroot", 0755);
  mnt("devtmpfs", "/dev", "devtmpfs", MS_NOSUID | MS_NOEXEC, "mode=0755");
  mnt("proc", "/proc", "proc", MS_NOSUID | MS_NOEXEC | MS_NODEV, NULL);
  mnt("sysfs", "/sys", "sysfs", MS_NOSUID | MS_NOEXEC | MS_NODEV, NULL);
  if (write_file("/proc/sys/kernel/sysrq", "0") < 0) die("sysrq stays on");
  say("start");

  load_module("dm-bufio");
  load_module("dm-verity");
  load_module("overlay");
  if (write_file("/proc/sys/kernel/modules_disabled", "1") < 0) die("modules stay loadable");
  if (write_file("/proc/sys/kernel/kexec_load_disabled", "1") < 0) die("kexec stays on");

  /* 3. no SystemdOptions */
  if (access("/sys/firmware/efi", F_OK) == 0) {
    mnt("efivarfs", "/sys/firmware/efi/efivars", "efivarfs", MS_NOSUID | MS_NOEXEC | MS_NODEV | MS_RDONLY, NULL);
    int there = access("/sys/firmware/efi/efivars/SystemdOptions-8cf2644b-4b0b-428f-9387-6d876050dc67", F_OK) == 0;
    umount("/sys/firmware/efi/efivars");
    if (there) die("the EFI variable SystemdOptions is set: the room boots with the options of its own image only");
  }

  /* 4. the verity parameters */
  static char cmdline[8192];
  int cfd = open("/proc/cmdline", O_RDONLY | O_CLOEXEC);
  ssize_t cl = cfd >= 0 ? read(cfd, cmdline, sizeof cmdline - 1) : -1;
  if (cfd >= 0) close(cfd);
  if (cl <= 0) die("no cmdline");
  cmdline[cl] = 0;
  struct verity v;
  if (parse_verity(cmdline, &v) < 0) die("the cmdline holds no single bbroom.verity=<root hash>,<salt>,<blocks>");

  /* 5. the partitions (the disk may take a few seconds to come) */
  dev_t data = 0, hash = 0;
  for (int i = 0; i < 60; i++) {
    int a = find_part("bbroom-root", &data), b = find_part("bbroom-hash", &hash);
    if (a == 1 && b == 1) break;
    if (i == 59) die("the partitions bbroom-root and bbroom-hash are not there");
    sleep(1);
  }
  say("root %u:%u, hash %u:%u, root hash %.16s…, %llu blocks", major(data), minor(data), major(hash), minor(hash), v.roothash, v.blocks);

  /* 6., 7. */
  dev_t root = verity_open(data, hash, &v);
  if (mknod("/dev/bbroom-root", S_IFBLK | 0400, root) < 0 && errno != EEXIST) die("no node for the root");
  mnt("/dev/bbroom-root", "/newroot", "squashfs", MS_RDONLY, NULL);
  mnt("tmpfs", "/newroot/run", "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755,size=40%");
  if (mkdir("/newroot/run/bbroom", 0700) < 0 || mkdir("/newroot/run/bbroom/var", 0755) < 0 || mkdir("/newroot/run/bbroom/var-work", 0700) < 0) die("no room in /run");
  mnt("overlay", "/newroot/var", "overlay", MS_NOSUID | MS_NODEV, "lowerdir=/newroot/var,upperdir=/newroot/run/bbroom/var,workdir=/newroot/run/bbroom/var-work");
  mnt("tmpfs", "/newroot/tmp", "tmpfs", MS_NOSUID | MS_NODEV, "mode=1777,size=20%");
  if (access("/newroot/sbin/init", X_OK) < 0) die("no /sbin/init in the root");

  /* 8. */
  mnt("/dev", "/newroot/dev", NULL, MS_MOVE, NULL);
  mnt("/proc", "/newroot/proc", NULL, MS_MOVE, NULL);
  mnt("/sys", "/newroot/sys", NULL, MS_MOVE, NULL);
  say("root opened and checked by dm-verity; starting systemd");
  if (chdir("/newroot") < 0) die("chdir");
  mnt(".", "/", NULL, MS_MOVE, NULL);
  if (chroot(".") < 0 || chdir("/") < 0) die("chroot");
  char *argv[] = { "/sbin/init", NULL };
  char *envp[] = { "HOME=/", "TERM=linux", "PATH=/usr/sbin:/usr/bin", "SYSTEMD_EFI_OPTIONS=", NULL };
  execve("/sbin/init", argv, envp);
  die("systemd does not start");
}
#endif
