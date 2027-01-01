<!--
SPDX-FileCopyrightText: 2019 Barefoot Networks, Inc.

SPDX-License-Identifier: Apache-2.0
-->

You can fork the repo and submit a pull request in Github. For more information
send us an email (p4-dev@lists.p4.org).

### Issue and pull request titles

GitHub adds labels when you open an issue or pull request or edit its title.
Use a tag such as `[P4Runtime]` or start the title with a prefix such as
`gNMI:`. Supported components are `core`, `p4info`, `p4runtime`, `grpc`,
`gnmi`, `bmv2`, `rpc` (PI's internal RPC), and `runtime-cli` (`cli`).
Use `[infra]` for builds, CI, and test infrastructure, and `[docs]` for
documentation. On issues, `[bug]`, `[feature]`, and `[task]` also set the
issue type if it is unset.

Editing the title does not remove existing labels. Before merging, check
that the labels describe the change. The first matching
[release category](.github/release.yml) determines where it appears in the
release notes. Maintainers can use `breaking-change` to highlight a change
or `ignore-for-release` to omit it.

### Apache CLA

All developers must sign the [Open Networking Foundation (ONF)
CLA](https://cla.opennetworking.org) before making contributions.

### Inclusive Naming

For symbol names and documentation, do not introduce new usage of harmful
language such as 'master / slave' (or 'slave' independent of 'master') and
'blacklist / whitelist'. For more information about what constitutes harmful
language and for a reference word replacement list, please refer to the
[Inclusive Naming Initiative](https://inclusivenaming.org/).

We are committed to removing all harmful language from the project. If you
detect existing usage of harmful language in code or documentation, please
report the issue to us or open a Pull Request to address it directly. Thanks!

### Building locally

We recommend that you build with a recent C/C++ compiler and with `-Werror`
since our CI tests use this flag.

### Style checker

All contributed C and C++ code must pass `clang-format` using the repository's
`.clang-format` file (excluding `third_party/`). CI uses `clang-format-18`, so
using a different version locally may produce formatting differences.

To check formatting locally:

```bash
git ls-files -z '*.c' '*.h' '*.cc' '*.cpp' '*.hpp' \
  ':!third_party/**' ':!**/third_party/**' \
  | xargs -0 clang-format-18 --dry-run --Werror
```

To format files in place:

```bash
git ls-files -z '*.c' '*.h' '*.cc' '*.cpp' '*.hpp' \
  ':!third_party/**' ':!**/third_party/**' \
  | xargs -0 clang-format-18 -i
```

### Making changes to the PI internal API

The PI internal API is the list of functions that target devices / platforms
must implement. All headers can be found under
[include/PI/target](include/PI/target). Any change to this API can have a big
impact as target-specific PI implementations may need to be updated to be able
to work with the latest version of the PI library. If you make such a change,
you need to increment `PI_ABI_VERSION` in
[include/PI/int/pi_int.h](include/PI/int/pi_int.h). This ensures that we can
detect version mismatch at runtime. In particular, you need to increment
`PI_ABI_VERSION` when:
 * you modify a function belonging to the internal API
 * you add a function to the internal API
