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
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static inline int raw_openat(const char* path, int flags) {
  return static_cast<int>(syscall(__NR_openat, AT_FDCWD, path, flags, 0));
}

static inline ssize_t raw_read(int fd, void* buf, size_t count) {
  return syscall(__NR_read, fd, buf, count);
}

static inline int raw_close(int fd) {
  return static_cast<int>(syscall(__NR_close, fd));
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
