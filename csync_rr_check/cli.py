"""Check a saved CSYNC presentation line."""

import sys

_NAMES = """A NS MD MF CNAME SOA MB MG MR NULL WKS PTR HINFO MINFO MX TXT RP AFSDB X25 ISDN RT NSAP NSAP-PTR SIG KEY PX GPOS AAAA LOC NXT EID NIMLOC SRV ATMA NAPTR KX CERT A6 DNAME SINK OPT APL DS SSHFP IPSECKEY RRSIG NSEC DNSKEY DHCID NSEC3 NSEC3PARAM TLSA SMIMEA DELEGPARAM HIP NINFO RKEY TALINK CDS CDNSKEY OPENPGPKEY CSYNC ZONEMD SVCB HTTPS DSYNC HHIT BRID UNECE ISO""".split()
_TYPES = {name: number for number, name in enumerate(_NAMES, 1)}
_TYPES.update({name: number for number, name in enumerate(
    "SPF UINFO UID GID UNSPEC NID L32 L64 LP EUI48 EUI64".split(), 99)})
_TYPES.update({"NXNAME": 128})
_TYPES.update({name: number for number, name in enumerate(
    "TKEY TSIG IXFR AXFR MAILB MAILA * URI CAA AVC DOA AMTRELAY RESINFO WALLET CLA IPN AIDISCA AIINDEX".split(), 249)})
_TYPES.update({"TA": 32768, "DLV": 32769, "DELEG": 61440})
_UNASSIGNED = ((71, 98), (110, 127), (129, 248), (267, 32767),
               (32770, 61439), (61441, 65279))


def _digits(token, limit, maximum):
    return (1 <= len(token) <= limit and all('0' <= c <= '9' for c in token)
            and int(token) <= maximum)


def check_bytes(data):
    """Return the exit code and ordered stdout lines for saved bytes."""
    def error(code):
        return 1, ["error " + code]

    if len(data) > 4096:
        return error("too-long")
    if b'\0' in data:
        return error("bad-encoding")
    try:
        line = data.decode('utf-8')
    except UnicodeDecodeError:
        return error("bad-encoding")
    if line.startswith('\ufeff') or line.count('\n') > 1:
        return error("bad-shape")
    if '\n' in line:
        if not line.endswith('\n'):
            return error("bad-shape")
        line = line[:-1]
        if line.endswith('\r'):
            line = line[:-1]
    if '\r' in line:
        return error("bad-shape")
    tokens = line.split()
    if len(tokens) > 128:
        return error("too-long")
    if tokens and tokens[0] == 'CSYNC':
        tokens = tokens[1:]
    if len(tokens) < 2:
        return error("bad-shape")
    if len(tokens) == 2:
        return error("empty-types")
    if not _digits(tokens[0], 10, 4294967295):
        return error("bad-serial")
    if not _digits(tokens[1], 5, 65535):
        return error("bad-flags")
    if int(tokens[1]) & ~3:
        return error("unknown-flag")
    findings = []
    for token in tokens[2:]:
        if token in _TYPES:
            number = _TYPES[token]
        elif token.startswith('TYPE') and _digits(token[4:], 5, 65535):
            number = int(token[4:])
        else:
            return error("unknown-type")
        if number in (0, 65535):
            return error("reserved-type")
        if 65280 <= number <= 65534:
            findings.append('info private-type')
        elif any(start <= number <= end for start, end in _UNASSIGNED):
            findings.append('info unknown-type-number')
    return 0, findings


def main():
    if len(sys.argv) != 2 or sys.argv[1].startswith('-') or '\n' in sys.argv[1] or '\r' in sys.argv[1]:
        print('usage', file=sys.stderr)
        return 2
    try:
        with open(sys.argv[1], 'rb') as source:
            data = source.read(4097)
    except OSError:
        print('unreadable', file=sys.stderr)
        return 2
    code, lines = check_bytes(data)
    for line in lines:
        print(line)
    return code


if __name__ == '__main__':
    sys.exit(main())
