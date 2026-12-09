"""The address math. Every other result depends on these being exactly right."""

import unittest

from vnethawk.model import cidr as C


def iv(c):
    return C.interval(c)


class TestIntervals(unittest.TestCase):
    def test_merge_joins_overlapping_and_touching(self):
        merged = C.merge([iv("10.0.1.0/24"), iv("10.0.0.0/24"), iv("10.0.0.128/25"), iv("10.0.3.0/24")])
        self.assertEqual(C.to_cidrs(merged), ["10.0.0.0/23", "10.0.3.0/24"])

    def test_subtract_leaves_the_gaps(self):
        free = C.subtract(iv("10.0.0.0/22"), [iv("10.0.1.0/24"), iv("10.0.3.0/25")])
        self.assertEqual(C.to_cidrs(free), ["10.0.0.0/24", "10.0.2.0/24", "10.0.3.128/25"])

    def test_subtract_ignores_space_outside_the_boundary(self):
        free = C.subtract(iv("10.0.0.0/24"), [iv("10.0.0.0/16")])
        self.assertEqual(free, [])
        free = C.subtract(iv("10.1.0.0/24"), [iv("10.0.0.0/24"), iv("10.2.0.0/24")])
        self.assertEqual(C.to_cidrs(free), ["10.1.0.0/24"])

    def test_size(self):
        self.assertEqual(C.size([iv("10.0.0.0/24"), iv("10.0.2.0/25")]), 384)


class TestAlignment(unittest.TestCase):
    def test_256_free_addresses_are_not_always_a_slash_24(self):
        free = [(C.interval("10.0.4.128/25")[0], C.interval("10.0.5.0/25")[1])]  # 10.0.4.128 - 10.0.5.127
        self.assertEqual(C.size(free), 256)
        blocks, count = C.aligned_blocks(free, 24)
        self.assertEqual((blocks, count), ([], 0))
        self.assertEqual(C.to_cidrs(free), ["10.0.4.128/25", "10.0.5.0/25"])

    def test_aligned_blocks_counts_without_listing_everything(self):
        blocks, count = C.aligned_blocks([iv("10.0.0.0/8")], 29, limit=2)
        self.assertEqual(count, 2 ** 21)
        self.assertEqual(blocks, ["10.0.0.0/29", "10.0.0.8/29"])

    def test_aligned_blocks_rounds_up_to_the_boundary(self):
        free = [(C.interval("10.0.0.0/24")[0] + 1, C.interval("10.0.3.0/24")[1])]
        blocks, count = C.aligned_blocks(free, 24)
        self.assertEqual(blocks, ["10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24"])
        self.assertEqual(count, 3)

    def test_largest_first(self):
        free = C.subtract(iv("10.0.0.0/16"), [iv("10.0.0.0/24")])
        self.assertEqual(C.largest_cidrs(free, limit=2), ["10.0.128.0/17", "10.0.64.0/18"])
        self.assertEqual(C.largest_prefixlen(free), 17)
        self.assertIsNone(C.largest_prefixlen([]))


class TestHelpers(unittest.TestCase):
    def test_private(self):
        self.assertTrue(C.is_private(C.net("172.31.0.0/16")))
        self.assertTrue(C.is_private(C.net("100.64.1.0/24")))
        self.assertFalse(C.is_private(C.net("172.32.0.0/16")))
        self.assertFalse(C.is_private(C.net("11.0.0.0/16")))

    def test_covering_only_keeps_summaries(self):
        kept = C.covering_only([C.net("10.80.0.0/16"), C.net("10.80.4.0/24"), C.net("10.81.0.0/16")])
        self.assertEqual([str(n) for n in kept], ["10.80.0.0/16", "10.81.0.0/16"])

    def test_ipv6_is_refused(self):
        with self.assertRaises(ValueError):
            C.net("fd00::/48")


if __name__ == "__main__":
    unittest.main()
