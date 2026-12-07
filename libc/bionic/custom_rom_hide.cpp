/*
 * Copyright (C) 2025-2026 AxionOS
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "custom_rom_hide.h"

#include <fcntl.h>
#include <private/android_filesystem_config.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

#include "private/ErrnoRestorer.h"

static inline int raw_openat(const char* path, int flags) {
  return static_cast<int>(syscall(__NR_openat, AT_FDCWD, path, flags, 0));
}

static inline ssize_t raw_read(int fd, void* buf, size_t count) {
  return syscall(__NR_read, fd, buf, count);
}

static inline int raw_close(int fd) {
  return static_cast<int>(syscall(__NR_close, fd));
}

static inline ssize_t raw_readlinkat(const char* path, char* buf, size_t size) {
  return syscall(__NR_readlinkat, AT_FDCWD, path, buf, size);
}

static inline char* raw_getcwd(char* buf, size_t size) {
  return reinterpret_cast<char*>(syscall(__NR_getcwd, buf, size));
}

static const char* const kAllowlistedPackages[] = {
    nullptr
};

static bool compute_allowlisted() {
  int fd = raw_openat("/proc/self/cmdline", O_RDONLY);
  if (fd < 0) return false;

  char cmdline[256];
  ssize_t n = raw_read(fd, cmdline, sizeof(cmdline) - 1);
  raw_close(fd);
  if (n <= 0) return false;
  cmdline[n] = '\0';

  char* colon = strchr(cmdline, ':');
  if (colon) *colon = '\0';

  for (const char* const* p = kAllowlistedPackages; *p; ++p) {
    if (strcmp(cmdline, *p) == 0) return true;
  }
  return false;
}

static bool is_allowlisted_process() {
  static _Atomic(pid_t) cached_pid = -1;
  static _Atomic(bool) cached_value = false;
  pid_t cur = getpid();
  if (atomic_load_explicit(&cached_pid, memory_order_relaxed) == cur) {
    return atomic_load_explicit(&cached_value, memory_order_relaxed);
  }
  bool result = compute_allowlisted();
  atomic_store_explicit(&cached_value, result, memory_order_relaxed);
  atomic_store_explicit(&cached_pid, cur, memory_order_relaxed);
  return result;
}

static bool is_app_process() {
  if ((getuid() % AID_USER_OFFSET) < AID_APP_START) return false;
  if (is_allowlisted_process()) return false;
  return true;
}

static const char* const kSpoofedEmptyProps[] = {
    "init.svc_debug_pid.adb_root",
    "init.svc.adb_root",
    "service.adb.root",
    nullptr
};

struct PropOverride {
  const char* name;
  const char* value;
};

static const PropOverride kSpoofedValueProps[] = {
    {"ro.debuggable", "0"},
    {"init.svc.adbd", "stopped"},
    {"init.svc_debug_pid.adbd", "stopped"},
    {"persist.sys.usb.config", "mtp"},
    {"sys.usb.config", "mtp"},
    {nullptr, nullptr}
};

bool custom_rom_hide_should_spoof_prop(const char* name, char* value) {
  if (!name || !is_app_process()) return false;

  for (const char* const* p = kSpoofedEmptyProps; *p; ++p) {
    if (strcmp(name, *p) == 0) {
      value[0] = '\0';
      return true;
    }
  }

  for (const PropOverride* o = kSpoofedValueProps; o->name; ++o) {
    if (strcmp(name, o->name) == 0) {
      strcpy(value, o->value);
      return true;
    }
  }

  return false;
}

bool custom_rom_hide_should_hide_prop(const char* name) {
  if (!name || !is_app_process()) return false;

  for (const char* const* p = kSpoofedEmptyProps; *p; ++p) {
    if (strcmp(name, *p) == 0) return true;
  }
  return false;
}

const char* custom_rom_hide_get_prop_override(const char* name) {
  if (!name || !is_app_process()) return nullptr;

  for (const PropOverride* o = kSpoofedValueProps; o->name; ++o) {
    if (strcmp(name, o->name) == 0) return o->value;
  }
  return nullptr;
}

static const char kHiddenSocketPath[] = "/dev/socket/adbd";
static const char kHiddenSocketDir[] = "/dev/socket";
static const char kHiddenSocketName[] = "adbd";

// Collapses duplicate slashes and "."/".." components so alternate spellings
// of the hidden path can't be used to bypass the check.
static bool normalize_absolute_path(const char* path, char* out, size_t out_size) {
  if (!path || path[0] != '/' || out_size < 2) return false;

  size_t out_len = 0;
  out[out_len++] = '/';

  const char* p = path;
  while (*p) {
    while (*p == '/') ++p;
    if (*p == '\0') break;

    const char* component = p;
    while (*p && *p != '/') ++p;
    size_t component_len = static_cast<size_t>(p - component);

    if (component_len == 1 && component[0] == '.') continue;
    if (component_len == 2 && component[0] == '.' && component[1] == '.') {
      while (out_len > 1 && out[out_len - 1] != '/') --out_len;
      if (out_len > 1) --out_len;
      continue;
    }

    if (out_len > 1) {
      if (out_len + 1 >= out_size) return false;
      out[out_len++] = '/';
    }
    if (out_len + component_len >= out_size) return false;
    memcpy(out + out_len, component, component_len);
    out_len += component_len;
  }

  out[out_len] = '\0';
  return true;
}

static bool is_hidden_socket_path(const char* path) {
  if (strcmp(path, kHiddenSocketPath) == 0) return true;
  if (!strstr(path, kHiddenSocketName)) return false;

  char normalized[512];
  if (!normalize_absolute_path(path, normalized, sizeof(normalized))) return false;
  return strcmp(normalized, kHiddenSocketPath) == 0;
}

static bool is_hidden_socket_dir(const char* path) {
  if (strcmp(path, kHiddenSocketDir) == 0) return true;
  if (!strstr(path, kHiddenSocketDir)) return false;

  char normalized[256];
  if (!normalize_absolute_path(path, normalized, sizeof(normalized))) return false;
  return strcmp(normalized, kHiddenSocketDir) == 0;
}

static bool resolve_dir_path(int dirfd, char* buf, size_t size) {
  if (size == 0) return false;
  if (dirfd == AT_FDCWD) {
    return raw_getcwd(buf, size) != nullptr;
  }

  char proc_link[64];
  int len = snprintf(proc_link, sizeof(proc_link), "/proc/self/fd/%d", dirfd);
  if (len <= 0 || static_cast<size_t>(len) >= sizeof(proc_link)) return false;

  ssize_t result = raw_readlinkat(proc_link, buf, size - 1);
  if (result <= 0 || static_cast<size_t>(result) >= size) return false;
  buf[result] = '\0';
  return true;
}

static bool build_path_at(int dirfd, const char* path, char* buf, size_t size) {
  if (path[0] == '/') {
    size_t len = strlen(path);
    if (len >= size) return false;
    memcpy(buf, path, len + 1);
    return true;
  }

  char dir[256];
  if (!resolve_dir_path(dirfd, dir, sizeof(dir))) return false;

  int len = snprintf(buf, size, "%s/%s", dir, path);
  return len > 0 && static_cast<size_t>(len) < size;
}

bool custom_rom_hide_should_block_at(int dirfd, const char* path) {
  if (!path) return false;
  // Fast path: almost every lookup is unrelated to the hidden socket, so
  // avoid the getuid() syscall unless the path could match.
  if (!strstr(path, kHiddenSocketName)) return false;
  if (!is_app_process()) return false;
  if (path[0] == '/') return is_hidden_socket_path(path);

  char full_path[512];
  if (!build_path_at(dirfd, path, full_path, sizeof(full_path))) return false;
  return is_hidden_socket_path(full_path);
}

bool custom_rom_hide_should_filter_dirent(int dirfd, const char* name) {
  ErrnoRestorer errno_restorer;

  if (!name || strcmp(name, kHiddenSocketName) != 0 || !is_app_process()) return false;

  char dir[256];
  if (!resolve_dir_path(dirfd, dir, sizeof(dir))) return false;
  return is_hidden_socket_dir(dir);
}

bool custom_rom_hide_should_block_socket(const struct sockaddr* addr, socklen_t addr_length) {
  if (!addr || addr->sa_family != AF_UNIX) return false;
  if (addr_length <= offsetof(struct sockaddr_un, sun_path)) return false;

  const auto* un_addr = reinterpret_cast<const struct sockaddr_un*>(addr);
  if (un_addr->sun_path[0] == '\0') return false;

  size_t path_len = addr_length - offsetof(struct sockaddr_un, sun_path);
  if (path_len > sizeof(un_addr->sun_path)) path_len = sizeof(un_addr->sun_path);

  size_t len = strnlen(un_addr->sun_path, path_len);
  if (len >= sizeof(un_addr->sun_path)) return false;

  char path[sizeof(un_addr->sun_path) + 1];
  memcpy(path, un_addr->sun_path, len);
  path[len] = '\0';

  // Fast path: avoid the getuid() syscall for unrelated sockets.
  if (!strstr(path, kHiddenSocketName)) return false;
  if (!is_app_process()) return false;

  if (path[0] == '/') return is_hidden_socket_path(path);

  char cwd[256];
  if (!raw_getcwd(cwd, sizeof(cwd))) return false;

  char full_path[512];
  int result = snprintf(full_path, sizeof(full_path), "%s/%s", cwd, path);
  if (result <= 0 || static_cast<size_t>(result) >= sizeof(full_path)) return false;
  return is_hidden_socket_path(full_path);
}
