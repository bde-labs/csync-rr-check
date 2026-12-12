import os
import subprocess
import unittest

from csync_rr_check.cli import check_bytes


class CheckTests(unittest.TestCase):
    def check(self, data, expected='', code=0):
        if isinstance(data, str):
            data = data.encode()
        self.assertEqual(check_bytes(data), (code, expected.splitlines()))

    def err(self, data, name):
        self.check(data, 'error ' + name, 1)

    def command(self, args, data=None):
        if data is None:
            return subprocess.run(['python3', '-B', '-m', 'csync_rr_check'] + args, capture_output=True)
        read_fd, write_fd = os.pipe()
        try:
            os.write(write_fd, data)
            os.close(write_fd)
            return subprocess.run(['python3', '-B', '-m', 'csync_rr_check', '/dev/fd/' + str(read_fd)], pass_fds=(read_fd,), capture_output=True)
        finally:
            os.close(read_fd)

    def test_clean_rfc_example(self): self.check('CSYNC 66 3 A NS AAAA\n')
    def test_clean_without_prefix(self): self.check('1 0 A')
    def test_clean_no_final_newline(self): self.check('66 3 A')
    def test_clean_tabs_and_repeated_spaces(self): self.check('  66\t3  A \t NS\n')
    def test_clean_leading_zeros(self): self.check('0000000066 00003 A')
    def test_clean_max_serial(self): self.check('4294967295 0 A')
    def test_clean_flag_values_0_1_2_3(self):
        for n in range(4): self.check('66 %d A' % n)
    def test_clean_repeated_and_unsorted(self):
        for s in ('66 3 A A', '66 3 AAAA NS A'): self.check(s)
    def test_clean_type_form_for_known(self): self.check('66 3 TYPE1')
    def test_clean_type_form_leading_zeros(self): self.check('66 3 TYPE00001')
    def test_clean_star_and_meta(self): self.check('66 3 * OPT TKEY')
    def test_clean_hyphen_mnemonic(self): self.check('66 3 NSAP-PTR DELEG')
    def test_clean_crlf(self): self.check('66 3 A\r\n')
    def test_clean_all_103_mnemonics(self):
        names = 'A NS MD MF CNAME SOA MB MG MR NULL WKS PTR HINFO MINFO MX TXT RP AFSDB X25 ISDN RT NSAP NSAP-PTR SIG KEY PX GPOS AAAA LOC NXT EID NIMLOC SRV ATMA NAPTR KX CERT A6 DNAME SINK OPT APL DS SSHFP IPSECKEY RRSIG NSEC DNSKEY DHCID NSEC3 NSEC3PARAM TLSA SMIMEA DELEGPARAM HIP NINFO RKEY TALINK CDS CDNSKEY OPENPGPKEY CSYNC ZONEMD SVCB HTTPS DSYNC HHIT BRID UNECE ISO SPF UINFO UID GID UNSPEC NID L32 L64 LP EUI48 EUI64 NXNAME TKEY TSIG IXFR AXFR MAILB MAILA * URI CAA AVC DOA AMTRELAY RESINFO WALLET CLA IPN AIDISCA AIINDEX TA DLV DELEG'.split()
        self.assertEqual(len(names), 103)
        self.check('66 3 ' + ' '.join(names))
    def test_exact_4096_bytes(self): self.check(b'66 3 A' + b' ' * (4096 - 7) + b'\n')
    def test_too_long_4097(self): self.err(b'66 3 A' + b' ' * 4090 + b'\n', 'too-long')
    def test_too_long_beats_nul(self): self.err(b'\0' + b' ' * 4096, 'too-long')
    def test_too_long_token_count(self):
        self.check('66 3 ' + 'A ' * 126)
        self.err('66 3 ' + 'A ' * 127, 'too-long')
    def test_prefix_counts_toward_token_cap(self): self.err('CSYNC 66 3 ' + 'A ' * 126, 'too-long')
    def test_bad_encoding_nul(self):
        self.err(b'66 3 A\0', 'bad-encoding')
        p = self.command([], b'66 3 A\0')
        self.assertEqual((p.returncode, p.stdout, p.stderr), (1, b'error bad-encoding\n', b''))
    def test_bad_encoding_non_utf8(self):
        self.err(b'66 3 \xff', 'bad-encoding')
        p = self.command([], b'66 3 \xff')
        self.assertEqual((p.returncode, p.stdout, p.stderr), (1, b'error bad-encoding\n', b''))
    def test_bad_shape_empty(self): self.err('', 'bad-shape')
    def test_bad_shape_second_line(self):
        for s in ('66 3 A\n\n', '66 3 A\n66 3 A'): self.err(s, 'bad-shape')
    def test_bad_shape_only_prefix(self): self.err('CSYNC', 'bad-shape')
    def test_bad_shape_serial_only(self): self.err('66', 'bad-shape')
    def test_bad_shape_bom(self): self.err('\ufeff66 3 A', 'bad-shape')
    def test_bad_shape_embedded_cr(self): self.err('66\r 3 A\n', 'bad-shape')
    def test_bad_shape_double_trailing_cr(self): self.err('66 3 A\r\r\n', 'bad-shape')
    def test_empty_types(self): self.err('66 3', 'empty-types')
    def test_empty_types_before_bad_serial(self): self.err('zz 3', 'empty-types')
    def test_bad_serial_word(self): self.err('zz 3 A', 'bad-serial')
    def test_bad_serial_eleven_digits(self): self.err('00000000000 0 A', 'bad-serial')
    def test_bad_serial_overflow(self): self.err('4294967296 0 A', 'bad-serial')
    def test_bad_serial_plus_and_hex(self):
        for s in ('+66', '0x42', '６６'): self.err(s + ' 0 A', 'bad-serial')
    def test_lowercase_prefix_is_bad_serial(self): self.err('csync 66 3 A', 'bad-serial')
    def test_bad_flags_words(self):
        for s in ('immediate', 'soaminimum'): self.err('66 ' + s + ' A', 'bad-flags')
    def test_bad_flags_six_digits(self): self.err('66 000001 A', 'bad-flags')
    def test_bad_flags_65536(self): self.err('66 65536 A', 'bad-flags')
    def test_unknown_flag_bit2(self): self.err('66 4 A', 'unknown-flag')
    def test_unknown_flag_each_high_bit(self):
        for bit in range(2, 16): self.err('66 %d A' % (1 << bit), 'unknown-flag')
        self.err('66 65535 A', 'unknown-flag')
    def test_unknown_flag_before_type_error(self): self.err('66 4 NOTATYPE', 'unknown-flag')
    def test_unknown_type_lower_and_type_word(self):
        for s in ('a', 'type1', 'TYPE', 'NOTATYPE'): self.err('66 3 ' + s, 'unknown-type')
    def test_unknown_type_six_digits_and_oversize(self):
        for s in ('TYPE000001', 'TYPE65536'): self.err('66 3 ' + s, 'unknown-type')
    def test_semicolon_is_a_token(self): self.err('66 3 A;NS', 'unknown-type')
    def test_reserved_type_0_and_65535(self):
        for s in ('TYPE0', 'TYPE65535'): self.err('66 3 ' + s, 'reserved-type')
    def test_reserved_type_leading_zeros(self): self.err('66 3 TYPE00000', 'reserved-type')
    def test_reserved_suppresses_later_info(self): self.err('66 3 TYPE0 TYPE65280', 'reserved-type')
    def test_info_private_ends(self):
        for n in (65280, 65534): self.check('66 3 TYPE%d' % n, 'info private-type')
    def test_info_unassigned_edges(self):
        for n in (71, 98, 110, 127, 129, 248, 267, 32767, 32770, 61439, 61441, 65279):
            self.check('66 3 TYPE%d' % n, 'info unknown-type-number')
        self.check('66 3 ISO SPF EUI64 NXNAME TKEY AIINDEX TA DLV DELEG')
    def test_two_infos_keep_order(self): self.check('66 3 TYPE71 TYPE65280', 'info unknown-type-number\ninfo private-type')
    def test_info_then_error_prints_only_error(self):
        self.err('66 3 TYPE71 TYPE0', 'reserved-type')
        self.err('66 3 TYPE71 bogus', 'unknown-type')
    def test_usage_missing_extra_option_and_newline_argument(self):
        for args in ([], ['a', 'b'], ['--help'], ['a\nb']):
            p = self.command(args)
            self.assertEqual((p.returncode, p.stdout, p.stderr), (2, b'', b'usage\n'))
    def test_unreadable_missing_and_directory(self):
        for path in ('missing-file', '.'):
            p = self.command([path])
            self.assertEqual((p.returncode, p.stdout, p.stderr), (2, b'', b'unreadable\n'))
    def test_module_entry_points(self):
        for module in ('csync_rr_check', 'csync_rr_check.cli'):
            for path, code, output in (('samples/clean.txt', 0, b''), ('samples/failing.txt', 1, b'error unknown-flag\n')):
                p = subprocess.run(['python3', '-B', '-m', module, path], capture_output=True)
                self.assertEqual((p.returncode, p.stdout, p.stderr), (code, output, b''))
    def test_samples_on_disk(self):
        for path, data in (('samples/clean.txt', b'CSYNC 66 3 A NS AAAA\n'), ('samples/failing.txt', b'CSYNC 66 4 A\n')):
            with open(path, 'rb') as sample: self.assertEqual(sample.read(), data)
    def test_fuzz_valid_lines(self):
        for n in range(300): self.check('%d %d TYPE%d A' % (n * 12345, n % 4, 1 + n % 70))
    def test_tree_has_no_cache_or_symlink(self):
        for root, dirs, files in os.walk('.'):
            self.assertNotIn('__pycache__', dirs)
            for name in dirs + files: self.assertFalse(os.path.islink(os.path.join(root, name)))
    def test_bad_shape_lone_trailing_cr(self): self.err('66 3 A\r', 'bad-shape')
    def test_usage_cr_in_argument(self):
        p = self.command(['a\rb'])
        self.assertEqual((p.returncode, p.stdout, p.stderr), (2, b'', b'usage\n'))
    def test_empty_types_before_bad_flags(self): self.err('66 immediate', 'empty-types')
    def test_bad_serial_before_flags(self):
        for s in ('zz 4 A', 'zz immediate A'): self.err(s, 'bad-serial')
    def test_repeated_info_lines(self):
        self.check('66 3 TYPE71 TYPE71', 'info unknown-type-number\ninfo unknown-type-number')
        self.check('66 3 TYPE65280 TYPE65534', 'info private-type\ninfo private-type')


if __name__ == '__main__':
    unittest.main()
