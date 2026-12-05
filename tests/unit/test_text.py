import unittest

from voiceaudit.normalize import normalize, sentence_bounds
from voiceaudit.pii import (
    classify_digits, find_pii, luhn_check_digit, luhn_valid, redact, verhoeff_check_digit, verhoeff_valid,
)


class TestNormalize(unittest.TestCase):
    def test_ascii_fast_path_is_identity_mapped(self):
        nt = normalize("Hello World")
        self.assertEqual(nt.text, "hello world")
        self.assertIsNone(nt.starts)
        self.assertEqual(nt.to_orig(0, 5), (0, 5))

    def test_zero_width_homoglyph_fullwidth(self):
        for raw in ("O​T​P", "ОТР", "ＯＴＰ", "oTp"):  # zero-width, Cyrillic, full-width, case
            with self.subTest(raw=raw):
                self.assertEqual(normalize(raw).text, "otp")

    def test_offsets_map_back_to_original(self):
        raw = "please share the О​TP now"
        nt = normalize(raw)
        i = nt.text.index("otp")
        a, b = nt.to_orig(i, i + 3)
        self.assertEqual(raw[a:b], "О​TP")

    def test_spoken_digits(self):
        self.assertEqual(normalize("card four one one one").text, "card 4111")
        self.assertEqual(normalize("double five three oh nine").text, "55309")
        self.assertEqual(normalize("one moment please").text, "one moment please")  # too short: untouched
        self.assertEqual(normalize("oh okay").text, "oh okay")

    def test_spoken_digit_span_maps_to_words(self):
        raw = "it is four one one one ok"
        nt = normalize(raw)
        i = nt.text.index("4111")
        a, b = nt.to_orig(i, i + 4)
        self.assertEqual(raw[a:b], "four one one one")

    def test_slow_path_equivalent_to_fast_path(self):
        for raw in ("Hello OTP", "abc ДЕF", "four five six seven", "x​y"):
            self.assertEqual(normalize(raw).text, normalize(raw, fast_path=False).text)

    def test_sentence_bounds(self):
        t = "first one. never share it. third"
        s, e = sentence_bounds(t, t.index("share"), t.index("share") + 5)
        self.assertEqual(t[s:e].strip(), "never share it.")


class TestPii(unittest.TestCase):
    def test_checksums(self):
        self.assertTrue(luhn_valid("4111111111111111"))
        self.assertFalse(luhn_valid("4111111111111112"))
        self.assertTrue(verhoeff_valid("2363"))  # textbook example: 236 -> check digit 3
        self.assertEqual(verhoeff_check_digit("236"), "3")
        self.assertEqual(luhn_check_digit("411111111111111"), "1")

    def test_classification(self):
        aad = "23456789012"
        aad += verhoeff_check_digit(aad)
        self.assertEqual(classify_digits(aad), "aadhaar")
        self.assertEqual(classify_digits("4111111111111111"), "card")
        self.assertEqual(classify_digits("9876543210"), "phone")
        self.assertIsNone(classify_digits("12345"))

    def test_finds_grouped_hyphenated_and_spoken(self):
        for text in ("4111 1111 1111 1111", "4111-1111-1111-1111",
                     normalize("four one one one one one one one one one one one one one one one").text):
            with self.subTest(text=text):
                self.assertEqual([s.kind for s in find_pii(text, ("card",))], ["card"])

    def test_identifier_glued_to_other_numbers_still_found(self):
        spans = find_pii("card 4111 1111 1111 1111 2 times", ("card",))
        self.assertEqual(len(spans), 1)

    def test_masked_and_amounts_not_flagged(self):
        self.assertEqual(find_pii("your card ending in 4242, emi 4,250 rupees", ("card", "aadhaar", "pan")), [])

    def test_pan_and_email(self):
        kinds = [s.kind for s in find_pii("pan abcpe1234f mail a.b@example.com", ("pan", "email"))]
        self.assertEqual(kinds, ["pan", "email"])

    def test_redact_original_text(self):
        raw = "My card is four one one one one one one one one one one one one one one one ok"
        out = redact(raw, normalize(raw), ("card",))
        self.assertEqual(out, "My card is [REDACTED:card] ok")


if __name__ == "__main__":
    unittest.main()
