"""Consistent ANSI styling, selectable themes, and 47-column layout for PLH VPN PANEL."""
import json
import os
from pathlib import Path
import re
import sys

APP_NAME = 'PLH VPNs Management 2027'
SHORT_NAME = 'PLH VPN PANEL'
ANSI_RE = re.compile(r'\x1b\[[0-9;]*m')
CONFIG_PATH = Path('/etc/vpnmanager/config.json')

THEMES = {
    'ocean': {
        'label': 'Ocean Cyan (Default)',
        'palette': {
            'banner_bg': '48;5;24;1;97',
            'page_bg': '48;5;236;1;96',
            'border': '38;5;39',
            'divider': '38;5;240',
            'section': '1;36',
            'prompt': '1;96',
            'muted': '38;5;245',
            'on': '32',
            'off': '31',
            'ok': '1;32',
            'warn': '1;33',
            'err': '1;31',
            'info': '1;96',
        },
        'buttons': {
            'account': ('38;5;39', '1;97', '38;5;159'),
            'monitor': ('38;5;45', '1;96', '38;5;117'),
            'service': ('38;5;214', '1;93', '38;5;229'),
            'toggle': ('38;5;141', '1;97', '38;5;189'),
            'danger': ('38;5;203', '1;91', '38;5;217'),
            'nav': ('38;5;177', '1;95', '38;5;225'),
            'worker': ('38;5;48', '1;92', '38;5;157'),
        },
    },
    'emerald': {
        'label': 'Cyber Emerald',
        'palette': {
            'banner_bg': '48;5;22;1;97',
            'page_bg': '48;5;235;1;92',
            'border': '38;5;42',
            'divider': '38;5;239',
            'section': '1;92',
            'prompt': '1;92',
            'muted': '38;5;245',
            'on': '32',
            'off': '31',
            'ok': '1;92',
            'warn': '1;33',
            'err': '1;91',
            'info': '1;96',
        },
        'buttons': {
            'account': ('38;5;42', '1;97', '38;5;157'),
            'monitor': ('38;5;49', '1;96', '38;5;122'),
            'service': ('38;5;178', '1;93', '38;5;223'),
            'toggle': ('38;5;79', '1;97', '38;5;195'),
            'danger': ('38;5;203', '1;91', '38;5;217'),
            'nav': ('38;5;114', '1;92', '38;5;193'),
            'worker': ('38;5;46', '1;97', '38;5;118'),
        },
    },
    'crimson': {
        'label': 'Crimson Gold',
        'palette': {
            'banner_bg': '48;5;88;1;97',
            'page_bg': '48;5;236;1;93',
            'border': '38;5;203',
            'divider': '38;5;240',
            'section': '1;93',
            'prompt': '1;93',
            'muted': '38;5;245',
            'on': '32',
            'off': '31',
            'ok': '1;32',
            'warn': '1;93',
            'err': '1;91',
            'info': '1;97',
        },
        'buttons': {
            'account': ('38;5;214', '1;97', '38;5;229'),
            'monitor': ('38;5;209', '1;93', '38;5;223'),
            'service': ('38;5;220', '1;97', '38;5;230'),
            'toggle': ('38;5;210', '1;97', '38;5;224'),
            'danger': ('38;5;196', '1;91', '38;5;217'),
            'nav': ('38;5;215', '1;93', '38;5;229'),
            'worker': ('38;5;48', '1;92', '38;5;157'),
        },
    },
    'mono': {
        'label': 'Minimal Monochrome',
        'palette': {
            'banner_bg': '40;1;97',
            'page_bg': '48;5;236;1;97',
            'border': '37',
            'divider': '90',
            'section': '1;97',
            'prompt': '1;97',
            'muted': '90',
            'on': '32',
            'off': '31',
            'ok': '1;97',
            'warn': '1;37',
            'err': '1;31',
            'info': '37',
        },
        'buttons': {
            'account': ('37', '1;97', '37'),
            'monitor': ('37', '1;97', '37'),
            'service': ('37', '1;97', '37'),
            'toggle': ('37', '1;97', '37'),
            'danger': ('91', '1;91', '37'),
            'nav': ('97', '1;97', '97'),
            'worker': ('1;97', '1;97', '1;97'),
        },
    },
}

_CURRENT_THEME = 'ocean'
PALETTE = dict(THEMES['ocean']['palette'])
BUTTON_STYLES = dict(THEMES['ocean']['buttons'])

CATEGORY_BY_KEY = {
    '01': 'account', '02': 'account', '05': 'account', '06': 'account', '07': 'account', '09': 'account',
    '04': 'monitor', '11': 'monitor', '13': 'monitor', '21': 'monitor',
    '10': 'service', '12': 'service', '14': 'service', '15': 'service', '16': 'service',
    '23': 'service', '24': 'service', '26': 'service', '30': 'service', '31': 'service', '32': 'service',
    '17': 'toggle', '18': 'toggle', '19': 'toggle', '20': 'toggle',
    '27': 'toggle', '28': 'toggle', '29': 'toggle', '34': 'toggle',
    '03': 'danger', '08': 'danger', '25': 'danger', '33': 'danger', '00': 'danger',
    '22': 'nav', '35': 'nav',
    '36': 'worker',
}


def set_theme(name):
    global _CURRENT_THEME
    if name not in THEMES:
        raise ValueError('Choose UI theme: ' + ', '.join(THEMES))
    _CURRENT_THEME = name
    PALETTE.clear()
    PALETTE.update(THEMES[name]['palette'])
    BUTTON_STYLES.clear()
    BUTTON_STYLES.update(THEMES[name]['buttons'])
    return name


def current_theme():
    return _CURRENT_THEME


def load_saved_theme():
    try:
        if CONFIG_PATH.exists():
            name = json.loads(CONFIG_PATH.read_text()).get('ui_theme', 'ocean')
            if name in THEMES:
                set_theme(name)
    except (OSError, ValueError):
        pass
    return _CURRENT_THEME


def supports_color():
    return sys.stdout.isatty() and 'NO_COLOR' not in os.environ


def paint(text, code, color=True):
    return f'\x1b[{code}m{text}\x1b[0m' if color else text


def strip_ansi(text):
    return ANSI_RE.sub('', text)


def badge(running, color=True):
    label = f'{"ON" if running else "OFF":>3}'
    return paint(label, PALETTE['on'] if running else PALETTE['off'], color)


def button_style(number):
    return BUTTON_STYLES[CATEGORY_BY_KEY.get(str(number).zfill(2), 'service')]


def format_button(number, label, running=None, color=False):
    width = 14 if running is not None else 18
    body = f'{label[:width]:<{width}}'
    state = (' ' + badge(running, color)) if running is not None else ''
    if not color:
        return f'[{number}] {body}{state}'
    bracket_code, num_code, label_code = button_style(number)
    left_br = paint('[', bracket_code, True)
    num = paint(number, num_code, True)
    right_br = paint(']', bracket_code, True)
    text = paint(body, label_code, True)
    return f'{left_br}{num}{right_br} {text}{state}'


def menu_bar(number, label, color=False, width=47):
    inner = f'{label:<{max(0, width - 5)}}'[:max(0, width - 5)]
    if not color:
        return f'[{number}] {inner}'
    bracket_code, num_code, label_code = button_style(number)
    return f'{paint("[", bracket_code, True)}{paint(number, num_code, True)}{paint("]", bracket_code, True)} {paint(inner, label_code, True)}'


def meter_bar(percent, width=10, color=True):
    clamped = max(0.0, min(100.0, float(percent)))
    filled = int(round(clamped / 100.0 * width))
    bar = '#' * filled + '-' * (width - filled)
    if not color:
        return f'[{bar}]'
    bar_code = PALETTE['err'] if clamped >= 85 else PALETTE['warn'] if clamped >= 65 else PALETTE['ok']
    return f'{paint("[", PALETTE["muted"], True)}{paint(bar, bar_code, True)}{paint("]", PALETTE["muted"], True)}'


def banner_box(title, subtitle=None, color=True, width=47):
    border = paint('=' * width, PALETTE['border'], color)
    top = paint(f'{title:^{width}}', PALETTE['banner_bg'], color)
    lines = [border, top]
    if subtitle:
        lines.append(paint(f'{subtitle:^{width}}', PALETTE['page_bg'], color))
    return '\n'.join(lines)


def page_box(title, color=True, width=47):
    border = paint('=' * width, PALETTE['border'], color)
    middle = paint(f'{title:^{width}}', PALETTE['page_bg'], color)
    return f'{border}\n{middle}\n{border}'
