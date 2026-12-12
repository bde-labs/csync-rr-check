Check a saved CSYNC record line offline for invalid fields and type numbers.

![Checks](https://github.com/bde-labs/csync-rr-check/actions/workflows/checks.yml/badge.svg)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![Zero dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)
![MIT](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with uvx:

```sh
uvx --from git+https://github.com/bde-labs/csync-rr-check csync-rr-check samples/clean.txt
```

Or install with `pipx install git+https://github.com/bde-labs/csync-rr-check` and run `csync-rr-check samples/clean.txt`. From a checkout, run `python3 -B -m csync_rr_check samples/clean.txt`.

```sh
python3 -B -m csync_rr_check samples/failing.txt
# error unknown-flag
```

A clean line prints nothing and exits 0. Errors print one line and exit 1. Private and unassigned type numbers produce informational lines when there are no errors. Invalid usage or an unreadable file exits 2 with a message on stderr.

## Checks and scope

The tool checks one UTF-8 line, its serial, flags, and type tokens, including numeric ranges and the supported uppercase mnemonics. It accepts an optional leading `CSYNC` token. It does not query DNS, compare servers or SOA serials, or emit bitmap octets. Owner names, TTLs, classes, and generic wire-format RDATA are outside its scope.

## Contributing

Run `bash check` from the project directory before submitting changes.
