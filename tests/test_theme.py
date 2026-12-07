from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'vpnmanager'))
import theme


class ThemeLayout(unittest.TestCase):
    def test_branding_constants(self):
        self.assertEqual(theme.APP_NAME, 'PLH VPNs Management 2027')
        self.assertEqual(theme.SHORT_NAME, 'PLH VPN PANEL')

    def test_button_formatting_and_categories_preserve_width(self):
        for key, label, state in [
            ('01', 'CREATE USER', None),
            ('03', 'REMOVE USER', None),
            ('19', 'ONLINE APP', True),
            ('20', 'CHECKUSER', False),
            ('22', 'MORE >>>', None),
            ('36', 'WORKER HUB', None),
        ]:
            plain = theme.format_button(key, label, state, color=False)
            colored = theme.format_button(key, label, state, color=True)
            self.assertEqual(len(plain), 23)
            self.assertEqual(len(theme.strip_ansi(colored)), 23)
            self.assertEqual(theme.strip_ansi(colored), plain)
            self.assertIn('\x1b[', colored)
            if state is True:
                self.assertIn('\x1b[32m', colored)
            if state is False:
                self.assertIn('\x1b[31m', colored)

    def test_menu_bar_and_boxes_fit_47_columns(self):
        bar = theme.menu_bar('36', 'PLH ALL-IN-ONE WORKER & AUTO TOOLS', color=True)
        self.assertEqual(len(theme.strip_ansi(bar)), 47)
        self.assertIn('[36]', theme.strip_ansi(bar))
        banner = theme.banner_box(theme.APP_NAME, theme.SHORT_NAME, color=True)
        for line in theme.strip_ansi(banner).splitlines():
            self.assertEqual(len(line), 47)
        page = theme.page_box('CONNECTION MODE', color=True)
        for line in theme.strip_ansi(page).splitlines():
            self.assertEqual(len(line), 47)
        meter = theme.meter_bar(75, width=10, color=True)
        self.assertEqual(len(theme.strip_ansi(meter)), 12)


if __name__ == '__main__':
    unittest.main()
