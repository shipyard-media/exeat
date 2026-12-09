#ifndef EXEAT_H
#define EXEAT_H

#pragma once

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

/**
 * Opaque policy handle. The Swift side never looks inside it.
 */
typedef struct exeat_policy exeat_policy;

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

/**
 * Parse and validate a policy YAML document.
 *
 * Returns an opaque handle on success. Returns NULL on failure and writes a
 * NUL-terminated message into `err` when that buffer is non-empty.
 *
 * # Safety
 * `yaml` must point at `yaml_len` bytes. `err` may be NULL. The returned
 * pointer is freed with [`exeat_policy_free`].
 */
struct exeat_policy *exeat_policy_parse(const char *yaml,
                                        size_t yaml_len,
                                        char *err,
                                        size_t err_len);

/**
 * Release a handle from [`exeat_policy_parse`]. NULL is a no-op.
 *
 * # Safety
 * `policy` must be NULL or a pointer returned by [`exeat_policy_parse`] that
 * has not already been freed.
 */
void exeat_policy_free(struct exeat_policy *policy);

/**
 * Write a JSON summary of a validated policy into `out`.
 *
 * Returns 0 on success. Returns the required buffer size (including the NUL)
 * when `out` is NULL or too small. Returns -1 on a bad pointer.
 *
 * # Safety
 * `policy` must be a live handle. `out` must have room for `out_len` bytes
 * when it is non-NULL.
 */
int exeat_policy_summary(const struct exeat_policy *policy, char *out, size_t out_len);

/**
 * Decide one network request. `request_json` is a JSON object with
 * `destination_host`, `destination_port`, `method`, `path`, `host_header`,
 * and `headers` (`[{name, value}]`). The response JSON is a decision and
 * never contains a real secret. This library has no secrets to insert.
 *
 * Return values match [`exeat_policy_summary`].
 *
 * # Safety
 * Pointers follow the same rules as [`exeat_policy_summary`]. `request_json`
 * points at `request_len` bytes and does not need to be NUL-terminated.
 */
int exeat_decide_network(const struct exeat_policy *policy,
                         const char *request_json,
                         size_t request_len,
                         char *out,
                         size_t out_len);

#ifdef __cplusplus
}  // extern "C"
#endif  // __cplusplus

#endif  /* EXEAT_H */
