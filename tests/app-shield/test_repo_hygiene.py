"""Checks on the skill folder itself: format, size, privacy, no key-like strings."""
import os
import re
import unittest

import common as c

AREAS = [c.SKILL, c.HERE, c.DEMO, os.path.join(c.REPO, "README.md")]

# Home-folder paths must never appear: they name a person and a machine. The
# fragments are assembled from parts so that this file does not match itself.
BANNED = ["/us" + "ers/", "/ho" + "me/"]
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
EMAIL_OK = re.compile(r"@(example\.(com|org|net|invalid)|[a-z0-9.-]+\.invalid)$", re.I)


def all_files():
    for area in AREAS:
        if os.path.isfile(area):
            yield area
            continue
        for dirpath, _, files in os.walk(area):
            for name in files:
                yield os.path.join(dirpath, name)


class HygieneTests(unittest.TestCase):
    def test_skill_md_format(self):
        path = os.path.join(c.SKILL, "SKILL.md")
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
        self.assertLessEqual(text.count("\n"), 200, "SKILL.md must stay under about 200 lines")
        m = re.match(r"---\n(.*?)\n---\n", text, re.S)
        self.assertIsNotNone(m, "frontmatter")
        front = m.group(1)
        name = re.search(r"^name:\s*(.+)$", front, re.M).group(1).strip()
        desc = re.search(r"^description:\s*(.+)$", front, re.M).group(1).strip()
        self.assertEqual(name, "app-shield")
        self.assertEqual(name, os.path.basename(c.SKILL))
        self.assertRegex(name, r"^[a-z0-9]+(-[a-z0-9]+)*$")
        self.assertTrue(0 < len(desc) <= 1024, len(desc))
        self.assertIn("license: MIT", front)

    def test_every_file_named_in_skill_md_exists(self):
        with open(os.path.join(c.SKILL, "SKILL.md"), "r", encoding="utf-8") as fh:
            text = fh.read()
        named = set(re.findall(r"`((?:references|scripts)/[A-Za-z0-9_.-]+)`", text))
        self.assertGreaterEqual(len(named), 12)
        for rel in named:
            self.assertTrue(os.path.isfile(os.path.join(c.SKILL, rel)), rel)
        on_disk = {"references/" + n for n in os.listdir(os.path.join(c.SKILL, "references"))}
        on_disk |= {"scripts/" + n for n in os.listdir(os.path.join(c.SKILL, "scripts"))}
        self.assertEqual(on_disk - named - {"references/sources.md"} - {r for r in on_disk if r in text}, set(),
                         "files that SKILL.md never mentions")

    def test_skill_is_plain_ascii_without_emoji(self):
        for dirpath, _, files in os.walk(c.SKILL):
            for name in files:
                with open(os.path.join(dirpath, name), "rb") as fh:
                    data = fh.read()
                bad = [b for b in data if b > 127]
                self.assertEqual(bad, [], os.path.join(dirpath, name))

    def test_no_home_paths_or_real_emails(self):
        checked = 0
        for path in all_files():
            with open(path, "rb") as fh:
                text = fh.read().decode("utf-8", "replace")
            low = text.lower()
            for word in BANNED:
                self.assertNotIn(word, low, "%s contains a home-folder path" % path)
            for mail in EMAIL.findall(text):
                self.assertRegex(mail, EMAIL_OK, "%s contains an email address" % path)
            checked += 1
        self.assertGreater(checked, 40)

    def test_negative_control_the_path_check_can_fail(self):
        sample = ("see /us" + "ers/someone/project").lower()
        self.assertTrue(any(w in sample for w in BANNED))
        self.assertIsNone(EMAIL_OK.search("someone@" + "gmail.com"))

    def test_no_bytecode_or_cache_folders(self):
        for path in all_files():
            self.assertFalse(path.endswith(".pyc") or "__pycache__" in path, path)

    def test_no_string_in_a_provider_key_format_on_disk(self):
        """The repository must not hold anything a secret scanner would block."""
        for area in (c.SKILL, c.HERE, c.DEMO):
            rc, data, _, _ = c.scan(area, "--include-tests", "--min-severity", "low")
            hits = [f for f in data["findings"] if f["rule"] == "SEC001"]
            self.assertEqual(hits, [], area)
        # positive control: the same check does fire on a generated key
        import shutil, tempfile
        tmp = tempfile.mkdtemp(prefix="shield-hyg-")
        try:
            c.write(tmp, "k.ts", 'export const k = "%s";\n' % c.fake_keys()["github_token"])
            _, data, _, _ = c.scan(tmp)
            self.assertEqual([f["rule"] for f in data["findings"]], ["SEC001"])
        finally:
            shutil.rmtree(tmp)


if __name__ == "__main__":
    unittest.main()
