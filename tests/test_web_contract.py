"""Contract tests for Slice C: SPEC.md and the static web demo.

These tests assert the honesty and accessibility contract from CONTRACT.md:
the research-toy banner, no external resources, designed loading/empty/
error states, keyboard-accessible controls, reduced-motion support, and the
plain-language limitations that SPEC.md and the demo must state.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SPEC = ROOT / "SPEC.md"
INDEX = ROOT / "web" / "index.html"
CSS = ROOT / "web" / "ghost.css"
JS = ROOT / "web" / "ghost.js"


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def normalised(text: str) -> str:
    """Lowercase with whitespace collapsed, for phrase matching across wraps."""
    return re.sub(r"\s+", " ", text.lower())


class FilesExistTest(unittest.TestCase):
    def test_slice_c_files_exist_and_are_nonempty(self) -> None:
        for path in (SPEC, INDEX, CSS, JS):
            with self.subTest(path=str(path)):
                self.assertTrue(path.is_file(), f"missing {path}")
                self.assertGreater(path.stat().st_size, 500)


class SpecHonestyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.spec = normalised(read(SPEC))

    def assert_phrase(self, phrase: str) -> None:
        self.assertIn(normalised(phrase), self.spec)

    def test_research_toy_banner(self) -> None:
        self.assert_phrase("Research toy — not secure messaging")

    def test_time_locking_is_not_trusted_deletion(self) -> None:
        self.assert_phrase("time-locking is not trusted deletion")

    def test_recipient_can_copy_before_deletion(self) -> None:
        self.assert_phrase("can copy the plaintext, the private key, or the envelope")
        self.assert_phrase("before deletion")

    def test_retaining_relay_plus_private_key_decrypts(self) -> None:
        self.assert_phrase("secretly retains an envelope")
        self.assert_phrase("obtains the recipient private key can decrypt")

    def test_expiry_relies_on_honest_deletion_and_api_checks(self) -> None:
        self.assert_phrase("expiry relies on honest deletion and API checks")
        self.assert_phrase("not on physics")

    def test_unaudited_demonstrative_parameters(self) -> None:
        self.assert_phrase("unaudited")
        self.assert_phrase("demonstrative parameters")

    def test_server_cannot_decrypt_reasoning(self) -> None:
        self.assert_phrase("never had the recipient private key")
        self.assert_phrase("deletes the envelope")

    def test_aead_style_research_composition_label(self) -> None:
        self.assert_phrase("AEAD-style research composition")
        self.assert_phrase("not a standard AEAD")

    def test_required_sections_present(self) -> None:
        for heading in (
            "abstract",
            "terminology",
            "protocol overview",
            "envelope format",
            "time-lock construction",
            "ephemeral key agreement",
            "mailbox and vault state machines",
            "expiry and read-once semantics",
            "security considerations",
            "threat model",
            "limitations",
            "future work",
            "references",
        ):
            with self.subTest(heading=heading):
                self.assertIn(heading, self.spec)

    def test_protocol_mechanics_named(self) -> None:
        for term in ("repeated squaring", "x25519", "one-time prekey",
                     "claim", "consume", "sweep"):
            with self.subTest(term=term):
                self.assertIn(term, self.spec)


class WebDemoContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.html = read(INDEX)
        cls.css = read(CSS)
        cls.js = read(JS)
        cls.html_norm = normalised(cls.html)
        cls.js_norm = normalised(cls.js)

    def test_no_external_resources(self) -> None:
        for name, text in (("index.html", self.html),
                           ("ghost.css", self.css),
                           ("ghost.js", self.js)):
            with self.subTest(file=name):
                self.assertNotRegex(text, r"https?://")
                self.assertNotRegex(text, r"""(?:src|href)\s*=\s*["']//""")
                self.assertNotRegex(text, r"@import")
                self.assertNotRegex(text, r"url\(\s*['\"]?https?")

    def test_only_local_assets_referenced(self) -> None:
        self.assertIn('href="ghost.css"', self.html)
        self.assertIn('src="ghost.js"', self.html)

    def test_research_toy_banner_in_page(self) -> None:
        self.assertIn("research toy — not secure messaging", self.html_norm)
        self.assertIn("must not protect real secrets", self.html_norm)

    def test_simulation_labelled_honestly(self) -> None:
        self.assertIn("simulation", self.html_norm)
        self.assertIn("not production secure", self.html_norm)
        self.assertIn("not identical to the python protocol", self.html_norm)
        self.assertIn("simulation", self.js_norm)
        self.assertIn("not production secure", self.js_norm)

    def test_honesty_phrases_in_demo(self) -> None:
        self.assertIn("time-locking is not trusted deletion", self.html_norm)
        self.assertIn("expiry relies on honest deletion", self.html_norm)
        self.assertIn("can copy plaintext", self.html_norm)

    def test_key_element_ids_present(self) -> None:
        for element_id in (
            "loading-state",
            "message-input",
            "delay-select",
            "ttl-select",
            "seal-button",
            "reset-button",
            "empty-state",
            "envelope-card",
            "open-button",
            "second-open-button",
            "solve-progress",
            "progress-fill",
            "revealed-message",
            "expiry-countdown",
            "error-state",
            "error-reset-button",
            "status-message",
        ):
            with self.subTest(id=element_id):
                self.assertIn(f'id="{element_id}"', self.html)

    def test_loading_empty_and_error_states_designed(self) -> None:
        self.assertIn("loading-state", self.html)
        self.assertIn("no ghost sealed yet", self.html_norm)
        self.assertIn('id="error-state"', self.html)
        self.assertIn('role="alert"', self.html)
        # Loading overlay is dismissed by script, content exists underneath.
        self.assertIn("loading-state", self.js)
        self.assertIn("is-done", self.js)

    def test_accessibility_hooks(self) -> None:
        # Labelled form controls.
        self.assertIn('<label class="field-label" for="message-input">', self.html)
        self.assertIn('for="delay-select"', self.html)
        self.assertIn('for="ttl-select"', self.html)
        # Live status region and progressbar semantics.
        self.assertIn('aria-live="polite"', self.html)
        self.assertIn('role="progressbar"', self.html)
        self.assertIn("aria-valuenow", self.html)
        self.assertIn("aria-valuenow", self.js)
        # Real buttons (keyboard accessible by construction) + skip link.
        self.assertRegex(self.html, r'<button type="submit" id="seal-button"')
        self.assertRegex(self.html, r'<button type="button" id="open-button"')
        self.assertIn("skip-link", self.html)
        # Focus is managed after seal/open/burn.
        self.assertIn(".focus()", self.js)

    def test_focus_visible_and_reduced_motion_in_css(self) -> None:
        self.assertIn(":focus-visible", self.css)
        self.assertIn("prefers-reduced-motion", self.css)
        self.assertIn("prefers-reduced-motion", self.js)

    def test_responsive_layout_hooks(self) -> None:
        self.assertIn('name="viewport"', self.html)
        self.assertRegex(self.css, r"@media \(max-width:")

    def test_demo_flow_hooks_in_js(self) -> None:
        # Seal, sequential work, open once, burn, second-open refusal, expiry.
        self.assertIn("sealSolution", self.js)
        self.assertRegex(self.js, r"x = \(x \* x\) % MODULUS")
        self.assertIn("secondOpen", self.js)
        self.assertIn("Second open refused", self.js)
        self.assertIn("expireEnvelope", self.js)
        self.assertIn("burnRevealed", self.js)
        self.assertIn("resetDemo", self.js)

    def test_no_blank_screen_fallback(self) -> None:
        # Noscript guidance inside the loading state; main content in HTML.
        self.assertIn("<noscript>", self.html)
        self.assertIn('id="main-content"', self.html)


if __name__ == "__main__":
    unittest.main()
