import unittest

from circuit_ids.labels import label_hcrl, label_road, rule_from_metadata
from circuit_ids.parsers import (parse_hcrl_csv, parse_hcrl_txt, parse_micros,
                                 parse_road_log)
from circuit_ids.records import CanFrame, DataQualityError, Label


class ParserTests(unittest.TestCase):
    def test_timestamps_are_exact(self):
        self.assertEqual(parse_micros(b"1478201209.058944"), 1478201209058944)
        self.assertEqual(parse_micros(b"5.5"), 5500000)
        for bad in (b"", b".5", b"-1.0", b"1.", b"1.0000001", b"1e3", b"nan", b"1_0.0"):
            with self.subTest(bad), self.assertRaises(ValueError):
                parse_micros(bad)

    def test_road(self):
        r = parse_road_log(b"(1030000009.191851) can0 6E0#595945450000FFFF\n")
        self.assertEqual((r.time_us, r.can_id, r.dlc, r.flag),
                         (1030000009191851, 0x6E0, None, None))
        self.assertEqual(r.payload, bytes.fromhex("595945450000FFFF"))
        self.assertEqual(parse_road_log(b"(1.0) can0 FFF#0000000000000000").can_id, 0xFFF)

    def test_road_rejects_bad_rows(self):
        for bad in (b"", b"(1.0) can1 6E0#0000000000000000", b"(1.0) can0 800#0000000000000000",
                    b"(1.0) can0 6E0#00", b"(1.0) can0 6E0#000000000000000G",
                    b"1.0 can0 6E0#0000000000000000", b"(1.0) can0 +E0#0000000000000000"):
            with self.subTest(bad), self.assertRaises(ValueError):
                parse_road_log(bad)

    def test_hcrl_flag_position_depends_on_dlc(self):
        r = parse_hcrl_csv(b"1478195721.905736,02b0,5,ff,7f,00,05,49,R\r\n")
        self.assertEqual((r.can_id, r.dlc, r.payload, r.flag),
                         (0x2B0, 5, bytes.fromhex("ff7f000549"), "R"))
        r = parse_hcrl_csv(b"1.0,0000,8,00,00,00,00,00,00,00,00,T\r\n")
        self.assertEqual((r.dlc, r.flag), (8, "T"))

    def test_hcrl_csv_rejects_bad_rows(self):
        for bad in (b"", b"1.0,02b0,5,ff,7f,00,05,R", b"1.0,02b0,2,ff,7f,X",
                    b"1.0,02b0,9,0,0,0,0,0,0,0,0,0,R", b"1.0,0800,0,R", b"1.0,02b0,1,f,R",
                    b"1.0,02b0,-1,R"):
            with self.subTest(bad), self.assertRaises(ValueError):
                parse_hcrl_csv(bad)

    def test_hcrl_txt_and_truncated_last_line(self):
        r = parse_hcrl_txt(b"Timestamp: 1479121434.850202        ID: 05f0    000    "
                           b"DLC: 2    05 28\n")
        self.assertEqual((r.can_id, r.dlc, r.payload), (0x5F0, 2, b"\x05\x28"))
        with self.assertRaises(ValueError):
            parse_hcrl_txt(b"Timestamp: 1479121941.287013     ")

    def test_detector_input_has_no_label_or_identity(self):
        self.assertEqual(CanFrame._fields, ("elapsed_us", "can_id", "dlc", "payload"))


class LabelTests(unittest.TestCase):
    def rule(self, interval=(1.0, 2.0), target="0xd0", data="XXXX04XXXXXXXXXX"):
        return rule_from_metadata({"injection_interval": interval, "injection_id": target,
                                   "injection_data_str": data})

    @staticmethod
    def row(frame):
        return parse_road_log(b"(1.0) can0 " + frame)

    def test_all_three_conditions_are_needed(self):
        rule, hit = self.rule(), self.row(b"0D0#AAAA04AAAAAAAAAA")
        self.assertEqual(label_road(rule, 1_500_000, hit), Label.INJECTED)
        self.assertEqual(label_road(rule, 2_500_000, hit), Label.NOT_INJECTED)
        self.assertEqual(label_road(rule, 1_500_000, self.row(b"0D1#AAAA04AAAAAAAAAA")),
                         Label.NOT_INJECTED)
        self.assertEqual(label_road(rule, 1_500_000, self.row(b"0D0#AAAA05AAAAAAAAAA")),
                         Label.NOT_INJECTED)

    def test_both_interval_edges_are_included(self):
        rule, hit = self.rule((9.191851, 30.050109)), self.row(b"0D0#AAAA04AAAAAAAAAA")
        for t, want in ((9191850, 0), (9191851, 1), (30050109, 1), (30050110, 0)):
            self.assertEqual(label_road(rule, t, hit), want, t)

    def test_fuzzing_outside_interval_is_ambiguous(self):
        rule = self.rule(target="XXX", data="F" * 16)
        hit = self.row(b"153#FFFFFFFFFFFFFFFF")
        self.assertEqual(label_road(rule, 1_500_000, hit), Label.INJECTED)
        self.assertEqual(label_road(rule, 2_005_000, hit), Label.AMBIGUOUS)
        self.assertEqual(label_road(rule, 2_005_000, self.row(b"153#FFFFFFFFFFFFFF00")),
                         Label.NOT_INJECTED)

    def test_accelerator_is_unlabelled_not_normal(self):
        rule = self.rule(None, None, None)
        self.assertEqual(label_road(rule, 0, self.row(b"153#0000000000000000")),
                         Label.UNLABELLED)

    def test_incomplete_metadata_stops(self):
        for args in ((None, "0xd0", "F" * 16), ((1.0, 2.0), "0xd0", None),
                     ((2.0, 1.0), "0xd0", "F" * 16), ((1.0, 2.0), "0xd0", "FF")):
            with self.subTest(args), self.assertRaises(DataQualityError):
                self.rule(*args)

    def test_hcrl(self):
        self.assertEqual(label_hcrl(parse_hcrl_csv(b"1.0,0316,0,T")), Label.INJECTED)
        self.assertEqual(label_hcrl(parse_hcrl_csv(b"1.0,0316,0,R")), Label.NOT_INJECTED)


if __name__ == "__main__":
    unittest.main()
