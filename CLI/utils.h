/* Copyright 2013-present Barefoot Networks, Inc.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*
 * Antonin Bas (antonin@barefootnetworks.com)
 *
 */

#ifndef PI_CLI_UTILS_H_
#define PI_CLI_UTILS_H_

#include <PI/pi_base.h>

#include <stddef.h>
#include <stdint.h>

int count_tokens(const char *str);

// client needs to free memory when done using it
char *get_token_from_buffer(char *buffer, size_t index);

char *complete_p4_table(const char *text, int len, int state);
char *complete_p4_action(const char *text, int len, int state,
                         const char *table);

size_t parse_fixed_args(char *s, const char **dest, size_t expected);

void parse_kv_pair(char *s, char **k, char **v);

int param_to_bytes(const char *param, char *bytes, size_t bitwidth);

// Parse an unsigned 64-bit integer. Accepts decimal and 0x-prefixed hex.
// Rejects negative values, empty strings, trailing characters, and overflow.
// Returns 0 on success, 1 on error.
int parse_u64(const char *text, uint64_t *out);

// Parse an unsigned 32-bit integer (same rules as parse_u64, plus UINT32_MAX
// range check). Returns 0 on success, 1 on error.
int parse_u32(const char *text, uint32_t *out);

// meant to be used when the completion only involves one resource name;
// multiple resource types can be provided (e.g. direct & indirect) and the
// completion function will iterate over all resources for each provided type.
char *complete_one_name(const char *text, int state, size_t num_res_types,
                        const pi_res_type_id_t *res_types);

void print_hexstr(const char *bytes, size_t nbytes);

#endif  // PI_CLI_UTILS_H_
