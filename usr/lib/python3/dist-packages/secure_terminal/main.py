#!/usr/bin/python3 -Bsu
## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Application entry point and main window for secure-terminal."""

import functools
import html
import os
import re
import signal
import sys
import shlex
import time
import fcntl
import argparse
import json
import tempfile
from typing import TYPE_CHECKING, TypeGuard, cast

from PyQt6.QtCore import (
    QTimer, Qt, QUrl, QRect, QRectF, QPoint, QSize, QByteArray, QObject, QEvent,
    qInstallMessageHandler)
from PyQt6.QtGui import (
    QAction, QActionGroup, QKeySequence, QIcon, QColor, QPalette, QPixmap,
    QPainter, QPainterPath, QPen, QBrush, QFont, QFontDatabase, QFontMetrics,
    QDesktopServices, QCursor, QTextCharFormat, QTextCursor, QTextDocument,
    QClipboard, QScreen, QWindow,
)
from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QTabWidget, QTabBar, QToolBar, QSpinBox, QLabel,
    QWidget, QSizePolicy, QFileDialog, QInputDialog, QColorDialog,
    QMenu, QDialog, QGridLayout, QPushButton, QLineEdit,
    QVBoxLayout, QHBoxLayout, QPlainTextEdit, QButtonGroup, QFrame, QScrollArea,
    QComboBox, QCheckBox, QFormLayout, QMessageBox, QKeySequenceEdit,
    QTextEdit, QFontComboBox, QGroupBox, QToolButton, QSplitter,
    QToolTip, QStyle, QStylePainter, QStyleOptionTab, QStatusBar, QScrollBar, QMenuBar, QLayout,
)

from secure_terminal import settings, session, ipc, resource_isolation, crashdiag
from secure_terminal.sanitize import (
    OSC_FEATURES, OSC_FEATURE_BY_KEY, OSC_NOTICE_DEFAULT_OFF,
    osc_code_description, sanitize_title)
from secure_terminal.terminal import (
    SecureTerminal, THEMES, DISPLAY_MODES, EXPANDING_MODES, LINE_EDITING_MODES,
    sound_file_allowed, BELL_SOUND_DIRS, DEFAULT_FONT_FAMILY,
    BASE_POINT_SIZE, FONT_SIZE_MIN, FONT_SIZE_MAX,
    route_ctrl_wheel_zoom,
    _build_tui_keys, _build_line_edit_keys, _command_display,
)
from secure_terminal.review import ReviewBar
from secure_terminal.write_all import write_stdout


@functools.lru_cache(maxsize=1)
def _forwarded_keys():
    """Every Qt.Key the terminal sends to the running program, from the widget's
    OWN tables. A window shortcut on one of these would be swallowed by QAction
    processing before keyPressEvent could forward it, silently breaking the key for
    vim/htop/readline -- so the reserved set is DERIVED here rather than restated,
    and a key added to either table is reserved the same day."""
    return frozenset(_build_tui_keys()) | frozenset(_build_line_edit_keys())


@functools.lru_cache(maxsize=1)
def _modifiable_forwarded_keys():
    """The subset of forwarded keys the widget re-encodes WITH a modifier (the xterm
    ESC[1;<p><final> cursor / Home / End form), so a MODIFIED combo on one -- Ctrl+End,
    Shift+Home, even Ctrl+Shift+End -- still reaches the program and must stay reserved.
    Derived from the SAME table + final-byte test _tui_key uses, so the two cannot drift
    (the bare tilde-form keys and F1-F4 take no modifier encoding and are excluded)."""
    return frozenset(key for key, seq in _build_tui_keys().items()
                     if len(seq) == 3 and seq[:2] == b'\x1b[' and 0x41 <= seq[2] <= 0x5a)

TUI_TOOLTIP = (
    'TUI mode runs full-screen programs (ssh, vim, htop, tmux) by '
    'interpreting the terminal escape sequences the strict cli mode refuses. '
    'It stays confined to an isolated screen model, and every character is still '
    'ASCII/unicode-filtered, so no invisible or homoglyph text can hide. But a '
    'program CAN draw a misleading interface within its screen, so only run '
    'programs you trust. The strict cli mode remains safe by design.')

# The EXPANDING badge modes (Reveal <U+XXXX>, Detail <U+XXXX NAME>, State <U+XXXX>+attrs) expand a
# codepoint inline, so they need a flowing line layout. TUI mode's fixed pyte grid cannot grow a
# cell, so in TUI they FREEZE the frame and render the snapshot as badges (SecureTerminal.set_frozen)
# rather than auto-box. They stay SELECTABLE in TUI (they freeze, not grey). EXPANDING_MODES is the
# single source (secure_terminal.sanitize); imported via terminal.

# Passive banner shown once (dismissable, and switchable off via tui_autobox_notice)
# when entering TUI auto-switches Reveal/Detail to Box. Box still marks every
# non-ASCII byte by risk class, so the switch loses no security -- only the inline
# codepoint text, which the grid cannot render anyway.
_FROZEN_MESSAGE = (
    'FROZEN -- the live view is PAUSED on one frame so you can read it; the program keeps running '
    '(its output is still read). A TUI tab freezes automatically in an expanding badge mode '
    '(State/Reveal/Detail), since the fixed grid cannot show a <U+XXXX> badge inline. Unfreeze (or '
    'switch to Box/Show) to resume the live view; Save Screen State Dump for a savable capture. '
    'Turn this notice off under Settings > Global Settings > Notify on freeze.')

# Appended to the Reveal/Detail controls while they are unavailable (TUI grid
# active). Stripped again when CLI mode restores them, so the note never lingers.
_TUI_MODE_NOTE = ('\n\nUnavailable in TUI mode: the fixed grid cannot expand a '
                  'codepoint inline. Switch to CLI mode to use it.')

# Plain-language threat model for the OSC controls, shown in the security lamp so
# a lay user does not over-trust the feature. Safe example only (no destructive
# commands): the point is that a passive action can trigger a real side-effect.
_OSC_THREAT_MODEL = (
    'Threat model: secure-terminal does NOT make the programs you run safer -- if '
    'you choose to run something harmful it still runs, as in any terminal. What '
    'it guards is VIEWING untrusted output: a crafted file you open, a program\'s '
    'output, an SSH login banner or even a filename can carry these escapes, so a '
    'harmless-looking action (reading a log) would otherwise cause a real '
    'side-effect -- for example quietly changing your clipboard so a later paste '
    'inserts text you never copied. Keeping these off means untrusted output can '
    'only be read, never act.')

ZOOM_MIN = 25
ZOOM_MAX = 400

# UI (chrome) scale: enlarges the settings dialog and the other dialogs for
# readability/accessibility, independent of the terminal-content zoom. A percent of
# the base dialog font; the base point size is captured once (below) so re-scaling
# never compounds.
UI_SCALE_MIN = 75
UI_SCALE_MAX = 300
UI_SCALE_STEP = 25
_UI_BASE_POINT = None            # the un-scaled dialog font point size, captured once

# Cycled to auto-colour new tabs so a tab differs from its neighbour; distinct,
# theme-readable hues. A user-set tab colour overrides the auto one.
TAB_PALETTE = ('#e5484d', '#e5a50a', '#1f8a54', '#3b9eff',
               '#a06cff', '#e06c9f', '#2ab0a0', '#c07a3a')
ZOOM_STEP = 10

# Show and TUI are persistent modes the user deliberately chose, not live alarms, so
# their toolbar chip / status lamp / menu marker use this neutral grey instead of a
# saturated red/amber. Saturated colour is reserved for actual EVENTS (a high-risk OSC
# feature enabled, risky text crossed unreviewed) so those stand out instead of
# competing with an always-on mode colour; green still marks the safe states, and the
# risk of Show/TUI is carried by its tooltip and the absence of green.
MODE_NEUTRAL = '#6b7280'

# Responsive toolbar. Three display tiers (full / labeled / icons), each width
# measured once in the active font; _relayout_toolbar picks the richest tier that
# fits the current width so no control ever folds behind Qt's ">>" overflow
# chevron. The default window opens in the middle "labeled" tier -- icon-only
# action buttons with the chip captions still shown -- with margin below the
# full-layout width, so a first run never overflows; widening restores the full
# text-beside-icon labels, narrowing hides the captions (icons tier).
TOOLBAR_DEFAULT_WIDTH = 950
TOOLBAR_COMPACT_SLACK = 48       # hysteresis, px, so the switch does not oscillate

# menu label -> theme key in terminal.THEMES
THEME_LABELS = [
    ('Dark (white on black)', 'dark'),
    ('Light (black on white)', 'light'),
]

# menu / combo label -> display-mode key in terminal.DISPLAY_MODES
def _read_version(paths=None):
    """The version is baked from debian/changelog into a file at build time (see
    debian/rules) and read here. Fail open: a missing or unreadable file yields
    'unknown' so a source checkout or a partial install still starts."""
    if paths is None:
        base = os.path.abspath(__file__)
        for _ in range(6):        # .../usr/lib/python3/dist-packages/secure_terminal/main.py -> repo root
            base = os.path.dirname(base)
        paths = ['/usr/share/secure-terminal/version',
                 os.path.join(base, 'usr', 'share', 'secure-terminal', 'version')]
    for path in paths:
        try:
            with open(path, encoding='utf-8') as handle:
                version = handle.read().strip()
        except OSError:
            continue
        if version:
            return version
    return 'unknown'


# Shown in the About dialog.
APP_VERSION = _read_version()


def _app_icon():
    """The secure-terminal application icon. Prefer the installed hicolor theme
    icon; fall back to the shipped SVG by path so the About dialog and window
    icon still show it from a source checkout, before `update-icon-caches` has
    run, or on a bare-bones desktop with no icon theme. Returns a null QIcon if
    nothing is found -- callers treat that as "no logo", never an error."""
    themed = QIcon.fromTheme('secure-terminal')
    if not themed.isNull():
        return themed
    base = os.path.abspath(__file__)
    for _ in range(6):            # .../dist-packages/secure_terminal/main.py -> repo root
        base = os.path.dirname(base)
    rel = os.path.join('usr', 'share', 'icons', 'hicolor', 'scalable',
                       'apps', 'secure-terminal.svg')
    for path in ('/usr/share/icons/hicolor/scalable/apps/secure-terminal.svg',
                 os.path.join(base, rel)):
        if os.path.exists(path):
            # A QIcon built straight from an SVG path reports NO availableSizes(), so Qt's
            # X11 _NET_WM_ICON export emits nothing and the window/taskbar icon silently
            # falls back to the WM's default placeholder (the installed hicolor-theme path
            # above does carry sizes, so this only bites a source checkout / uncached /
            # bare-desktop run). Render the SVG to concrete pixmaps so the icon carries
            # real sizes and the window icon actually shows.
            src = QIcon(path)
            icon = QIcon()
            for size in (16, 22, 24, 32, 48, 64, 128, 256):
                icon.addPixmap(src.pixmap(QSize(size, size)))
            return icon
    return QIcon()


# cap on a `ctl dump-tab` / `ctl dump-state` reply so it stays under the IPC frame limit.
_DUMP_MAX = 512 * 1024


def _fit_dump_reply(text):
    """Trim a dump-reply body so its JSON-encoded {'ok': True, 'text': ...} frame fits
    under the IPC frame cap. A plain character cap is not enough: json.dumps
    (ensure_ascii) expands each non-ASCII char to a 6-byte \\uXXXX escape (and doubles
    "/\\), so the ENCODED reply can still overflow -- which the client then drops,
    silently failing the dump. Fast-cap by character count first, then trim the tail
    (dropping from the FRONT, keeping the most recent output) until the encoded payload
    fits. Shared by dump-tab and dump-state."""
    if len(text) > _DUMP_MAX:
        text = text[-_DUMP_MAX:]             # fast tail-cap by character count
    while text and len(
            json.dumps({'ok': True, 'text': text}).encode('utf-8')
            ) > ipc._MAX_REQUEST:
        text = text[len(text) // 8 + 1:]
    return text

# The shipped default (persisted-string form) of every key _persist writes. save()
# omits a key equal to its default, so the generated config holds ONLY real
# overrides -- a later change to a shipped default then reaches everyone who has not
# customised that key, with no migration and no stale default pinned on disk. The
# drift guard (a test: a fresh-config window persists NOTHING) fails if any value
# here diverges from the constructor's actual default, so this stays honest.
_PERSIST_DEFAULTS = {
    'allow_title': 'true', 'auto_tab_colors': 'true', 'bell': 'tab', 'bell_sound': '',
    'colored_markings': 'true', 'colors': 'true', 'confirm_close': 'true',
    'copy_warn': 'unicode', 'escape_limit': '4096', 'font_family': DEFAULT_FONT_FAMILY,
    'font_size': '11', 'keybindings': '', 'line_editing': 'full', 'osc_clipboard': 'false',
    'osc_clipboard_read': 'false', 'osc_clipboard_read_always': 'false',
    'osc_colors': 'false', 'osc_cwd': 'false', 'osc_hyperlink': 'false',
    'osc_notice': 'true', 'osc_notice_off': ','.join(sorted(OSC_NOTICE_DEFAULT_OFF)),
    'osc_notify': 'false', 'osc_title': 'true', 'paste_delay': '3',
    'paste_warn': 'unicode', 'persist_session': 'true', 'scrollback': '0',
    'systray': 'false', 'theme': 'light', 'tui': 'false', 'tui_autobox_notice': 'true',
    'ui_scale': '100', 'unicode_mode': 'detail', 'zoom': '100',
}

# cap on tabs opened by a single --reuse/open IPC frame. A handoff opens a handful
# (claude-rc-session open-all); ~58k tiny specs fit in the 1 MiB frame and would
# exhaust fds/memory, so a frame past this is a runaway, refused whole.
_MAX_OPEN_TABS = 64

# Bound (seconds) for synchronously reading one framed request off an accepted
# single-instance socket, and for flushing its reply, on the Qt MAIN thread. A legit
# client sends its (tiny) frame before/at connect, so the first read returns it with NO
# wait; this bound only caps a slow/partial/non-reading client. Kept well UNDER the
# client's 1.5s send_request timeout and the hang-watchdog threshold, so a same-UID client
# that connects and then stalls cannot freeze the UI for long -- the socket is owner-only,
# so the worst case is a bounded same-UID self-DoS, not a cross-user one. A dropped slow
# client just retries via _handoff; it is never a crash.
_IPC_SERVE_TIMEOUT = 0.5

# menu label -> scrollback limit in lines (0 = unlimited)
SCROLLBACK_CHOICES = [
    ('1,000 lines', 1000),
    ('10,000 lines', 10000),
    ('100,000 lines', 100000),
    ('Unlimited', 0),
]

# menu label -> paste-warning "Allow" delay in seconds
PASTE_DELAY_CHOICES = [
    ('No delay', 0),
    ('1 second', 1),
    ('3 seconds', 3),
    ('5 seconds', 5),
]

# menu label -> escape-suppression notice threshold, in characters (0 = never
# notify). An unterminated / over-long OSC/DCS string sequence silently suppresses
# CLI-mode output (safe: no escape byte is ever rendered). Once it has suppressed
# this many characters, a one-time notice explains the otherwise-mysterious freeze.
# The output stays suppressed either way; this only tunes when the notice fires.
ESCAPE_LIMIT_CHOICES = [
    ('After 4,096 characters', 4096),
    ('After 65,536 characters', 65536),
    ('After 1,048,576 characters', 1048576),
    ('Never', 0),
]


def _letter_icon(letter, color):
    """A small rounded-square icon with a single ASCII letter, used as the drawn
    fallback when the desktop icon theme has no fitting symbol. ASCII-only and
    always available, so a toolbar toggle is never left iconless."""
    pixmap = QPixmap(16, 16)
    pixmap.fill(QColor(0, 0, 0, 0))
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setBrush(QBrush(QColor(color)))
    painter.setPen(Qt.PenStyle.NoPen)
    painter.drawRoundedRect(1, 1, 14, 14, 3, 3)
    painter.setPen(QColor('#ffffff'))
    font = QFont()
    font.setPixelSize(11)
    font.setBold(True)
    painter.setFont(font)
    painter.drawText(QRect(0, 0, 16, 16), Qt.AlignmentFlag.AlignCenter, letter)
    painter.end()
    return QIcon(pixmap)


def _toggle_icon(theme_name, letter, color):
    """Prefer the desktop theme's symbol for a toolbar toggle; fall back to a
    drawn letter chip when the theme lacks it, so the button always has a mark."""
    icon = QIcon.fromTheme(theme_name)
    if not icon.isNull():
        return icon
    return _letter_icon(letter, color)


# Line editing levels for the settings combo: (config key, label, safety-dot colour).
# The per-item dot is drawn by _dot_icon (defined below, the security-lamp helper).
# Ordered most-permissive first (matching the old checkbox-on == full). Green = safest.
_LINE_EDITING_ITEMS = [
    ('full', 'Full -- tab completion & redraws', '#c6871a'),
    ('read-safe', 'Read-safe -- no escape redraws', '#4a90d9'),
    ('append-only', 'Append-only -- output only grows', '#1f9d63'),
]


def _dot_icon(color):
    """A filled circle in `color` -- the traffic-light lamp of the security
    indicator (green safe / neutral for a chosen mode / red for a live event)."""
    pixmap = QPixmap(14, 14)
    pixmap.fill(QColor(0, 0, 0, 0))
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setBrush(QBrush(QColor(color)))
    painter.setPen(Qt.PenStyle.NoPen)
    painter.drawEllipse(1, 1, 12, 12)
    painter.end()
    return QIcon(pixmap)


def _select_labels(widget, scale=100):
    """Prepare a dialog: make every QLabel under `widget` selectable (so its
    descriptive text can be marked and copied, not just its input fields), and
    scale the whole dialog's font to `scale` percent so the chrome is enlargeable
    for readability. The base point size is captured once, so re-scaling a fresh
    dialog never compounds. Preserves any flags a label already has."""
    if scale != 100:
        global _UI_BASE_POINT
        font = widget.font()
        if _UI_BASE_POINT is None:
            _base = font.pointSizeF()
            _UI_BASE_POINT = _base if _base > 0 else 10.0
        font.setPointSizeF(_UI_BASE_POINT * scale / 100.0)
        widget.setFont(font)
        # A scaled dialog must never grow past the screen (it would draw off-screen,
        # unreachable). Cap it to the available screen; content beyond that scrolls
        # (dialogs that opt into a scroll area) rather than overflowing.
        screen = QApplication.primaryScreen()
        if screen is not None:
            avail = screen.availableGeometry()
            widget.setMaximumSize(avail.width(), avail.height())
    for label in widget.findChildren(QLabel):
        label.setTextInteractionFlags(
            label.textInteractionFlags()
            | Qt.TextInteractionFlag.TextSelectableByMouse
            | Qt.TextInteractionFlag.TextSelectableByKeyboard)


class _ZoomDialog(QDialog):
    """A dialog whose Ctrl+mousewheel live-zooms the chrome (UI) scale, so a
    settings dialog can be enlarged on the fly like the terminal text. Set
    `on_zoom(direction)` (+1 up / -1 down); a plain wheel scrolls as normal.

    Zoom is caught with an application event filter (installed while shown), not
    only the dialog's own wheelEvent: a QSpinBox/QComboBox under the pointer eats
    Ctrl+wheel as a value change, and a scrollable QScrollArea viewport eats it as
    a scroll, so the event never bubbles to the dialog. Filtering every wheel whose
    window() is this dialog makes the WHOLE surface zoomable regardless of the child
    beneath the pointer."""
    def __init__(self, parent=None):
        super().__init__(parent)
        self.on_zoom = None

    def _zoom_wheel(self, event):
        if self.on_zoom is None \
                or not (event.modifiers() & Qt.KeyboardModifier.ControlModifier):
            return False
        self.on_zoom(1 if event.angleDelta().y() >= 0 else -1)
        event.accept()
        return True

    def showEvent(self, event):
        super().showEvent(event)
        app = cast('QApplication | None', QApplication.instance())
        if app is not None:
            app.installEventFilter(self)

    def hideEvent(self, event):
        app = cast('QApplication | None', QApplication.instance())
        if app is not None:
            app.removeEventFilter(self)
        super().hideEvent(event)

    def eventFilter(self, obj, event):
        if event.type() == QEvent.Type.Wheel and isinstance(obj, QWidget) \
                and obj.window() is self and self._zoom_wheel(event):
            return True
        return super().eventFilter(obj, event)

    def wheelEvent(self, event):
        # Fallback for a wheel that reaches the dialog directly (e.g. over its own
        # background); the event filter above handles wheels over child widgets.
        if not self._zoom_wheel(event):
            super().wheelEvent(event)


class _TabEditDialog(QDialog):
    """Combined tab RENAME + tab-COLOUR picker (double-click a tab, or context 'Rename...').

    Holds a PENDING colour selection (a QColor, or None for 'No colour') so Cancel reverts
    it; the caller reads tab_name()/tab_colour() after exec() and applies them through the
    window's own setters (which re-resolve the live tab). The dialog captures NO terminal,
    so its custom-colour picker needs no post-modal liveness guard."""

    def __init__(self, parent, name, current_color, presets):
        super().__init__(parent)
        self.setWindowTitle('Edit Tab')
        # None == 'no colour'; an invalid/empty spec folds to None (matches set_tab_color).
        c = QColor(current_color) if current_color else QColor()
        self._selected = c if c.isValid() else None
        lay = QVBoxLayout(self)
        lay.addWidget(QLabel('Tab name:'))
        self._name = QLineEdit(name)
        self._name.selectAll()
        lay.addWidget(self._name)
        lay.addWidget(QLabel('Colour:'))
        row = QHBoxLayout()
        for cname, value in presets:
            b = QPushButton(cname)
            b.clicked.connect(lambda _checked=False, v=value: self._set(QColor(v)))
            row.addWidget(b)
        custom = QPushButton('Custom...')
        custom.clicked.connect(self._pick_custom)
        row.addWidget(custom)
        clear = QPushButton('No colour')
        clear.clicked.connect(lambda _checked=False: self._set(None))
        row.addWidget(clear)
        # a live swatch of the pending selection, so the choice is visible before OK
        self._swatch = QFrame()
        self._swatch.setFixedSize(22, 22)
        self._swatch.setFrameShape(QFrame.Shape.Box)
        row.addWidget(self._swatch)
        lay.addLayout(row)
        buttons = QHBoxLayout()
        buttons.addStretch(1)
        ok = QPushButton('OK')
        ok.setDefault(True)
        ok.clicked.connect(self.accept)
        cancel = QPushButton('Cancel')
        cancel.clicked.connect(self.reject)
        buttons.addWidget(ok)
        buttons.addWidget(cancel)
        lay.addLayout(buttons)
        self._update_swatch()

    def _set(self, color):
        self._selected = color if (color is not None and color.isValid()) else None
        self._update_swatch()

    def _pick_custom(self):
        # QColorDialog returns an INVALID QColor on Cancel; only a real pick changes the
        # pending selection (Cancel is a no-op), mirroring _pick_custom_tab_color.
        color = QColorDialog.getColor(parent=self)
        if color.isValid():
            self._set(color)

    def _update_swatch(self):
        self._swatch.setStyleSheet(
            'background:%s;' % self._selected.name() if self._selected else '')

    def tab_name(self):
        return self._name.text()

    def tab_colour(self):
        return self._selected


_QWIDGETSIZE_MAX = (1 << 24) - 1   # Qt's QWIDGETSIZE_MAX (no-maximum sentinel; PyQt does not export it)

# Tooltip card colours (background, foreground, border) by theme. Single source shared by
# the custom InfoTip widget AND the app-level QToolTip stylesheet, so the native menu
# tooltip (which cannot use InfoTip) reads the same and never renders dark-on-dark.
# Minimal-crisp tooltip (VSCode/GitHub idiom): near-black on dark (borderless, the
# border == bg), a hairline-bordered white card on light. (bg, fg, border) per theme.
_TIP_COLORS = {'dark':  ('#0f1216', '#e6e6e6', '#0f1216'),
               'light': ('#ffffff', '#1f2328', '#d0d7de')}


class InfoTip(QLabel):
    """A persistent, selectable, zoom- and theme-aware replacement for the plain
    tooltip. Unlike QToolTip you can move the pointer INTO it to select and copy the
    text; its font follows the current zoom and its colours follow the current theme,
    so a long risk explanation is readable and quotable and reads as part of the app.
    It hides on Esc, or when the pointer leaves both it and the widget it describes
    (polled, so no fragile enter/leave bookkeeping)."""

    # Gap between the tip and the widget it describes: keeps the tip OFF the widget
    # so the widget stays clickable, and the leave-poll's hit tests are inflated by
    # this much so crossing the gap to select text does not dismiss the tip.
    _GAP = 4

    def __init__(self, parent=None):
        super().__init__(parent)
        # a non-activating tool window: shows without stealing focus from the
        # terminal, stays on top, and (unlike a QToolTip) accepts mouse events so
        # its text can be selected. Translucent so the rounded card has clean corners
        # (a frameless top-level otherwise shows the square window corners behind the
        # radius). Parented to the window for clean teardown.
        # BypassWindowManagerHint (X11 override-redirect): the window manager must NOT
        # re-place this tip. A WM-managed Tool window is positioned by the WM's own
        # policy, and an "under the pointer" policy drops the tip ONTO the very widget
        # the pointer rests on -- covering the hovered tab close button / review-bar
        # Paste button (the reported un-clickable popup). Override-redirect makes the
        # WM leave it alone, so _place's computed position (clear of the source) is
        # honoured exactly. The tip still receives mouse events (it is not transparent),
        # so the text stays selectable.
        # NOTE: this app is wayland-first (X11 is used ONLY for the traditional-terminal
        # comparison screenshots). This override-redirect flag is the X11 mechanism that
        # keeps the WM off the tip on an X11 session; under wayland the compositor owns
        # placement and the hint is a harmless no-op.
        self.setWindowFlags(Qt.WindowType.FramelessWindowHint | Qt.WindowType.Tool
                            | Qt.WindowType.WindowStaysOnTopHint
                            | Qt.WindowType.BypassWindowManagerHint)
        self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating, True)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse
                                     | Qt.TextInteractionFlag.TextSelectableByKeyboard)
        self.setWordWrap(True)
        # Padding via the stylesheet (not setMargin) so the rounded card wraps the
        # text snugly; a narrower cap keeps the tip a tidy column, not a wide slab.
        self.setMargin(0)
        self.setMaximumWidth(340)
        self._source = None
        self._src_rect = None      # global hit-rect for the leave-poll (a glyph, when set)
        self._zoom = 100           # current tip zoom (percent); Ctrl+wheel adjusts it
        self._poll = QTimer(self)
        self._poll.setInterval(150)
        self._poll.timeout.connect(self._check_pointer)

    def _apply_palette(self, theme):
        """Colours from the active tab's theme -- an elevated surface over the
        terminal background, not a fixed light card that jars on a dark terminal.
        The card background + border are ALSO painted explicitly in paintEvent: a
        QLabel `background:` stylesheet is not reliably honoured under
        WA_TranslucentBackground on every platform style (it left dark text on a
        dark, see-through card -- the reported black-on-black tooltip). The
        stylesheet keeps the padding/radius/fg; paintEvent guarantees the fill."""
        bg, fg, border = _TIP_COLORS['dark' if theme == 'dark' else 'light']
        self._card_bg = QColor(bg)
        self._card_border = QColor(border)
        self.setStyleSheet('QLabel{background:%s;color:%s;'
                           'border:1px solid %s;border-radius:4px;'
                           'padding:5px 9px}' % (bg, fg, border))

    def paintEvent(self, event):
        # Fill the rounded card ourselves before QLabel draws its stylesheet layer +
        # text, so the background is opaque and readable regardless of whether the
        # platform style honours the QLabel `background:` under WA_TranslucentBackground.
        bg = getattr(self, '_card_bg', None)
        if bg is not None:
            painter = QPainter(self)
            painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
            path = QPainterPath()
            path.addRoundedRect(QRectF(self.rect()).adjusted(0.5, 0.5, -0.5, -0.5),
                                4.0, 4.0)
            painter.fillPath(path, self._card_bg)
            painter.setPen(QPen(self._card_border, 1))
            painter.drawPath(path)
            painter.end()
        super().paintEvent(event)

    def show_for(self, widget, text, zoom, theme, at_rect=None, rich=False):
        # Literal text unless the caller says otherwise: QLabel would guess the format
        # from the content, and a tip can quote a title set by the running program.
        # Cleared first: setTextFormat applies the new format to the text still set,
        # which would read the previous tip as HTML.
        self.clear()
        self.setTextFormat(Qt.TextFormat.RichText if rich else Qt.TextFormat.PlainText)
        # at_rect (a GLOBAL QRect) anchors the tip to a sub-region of the widget -- the
        # hovered glyph for the terminal's per-character/gutter tips -- instead of the
        # whole widget, so a terminal-wide source does not push the tip below the terminal.
        self._source = widget
        # Scope the leave-poll to the glyph (at_rect) when given, so a per-character hover
        # tip hides on moving OFF the glyph -- not only on leaving the whole terminal.
        self._src_rect = at_rect
        self._apply_palette(theme)
        # Release any size lock from a previous tip so this text can size freely
        # (keep the 340px width cap that drives the word wrap; height unbounded).
        self.setMaximumSize(340, _QWIDGETSIZE_MAX)
        self.setText(text)
        self._zoom = max(50, min(400, zoom))
        self._apply_tip_font()
        self._place(widget, at_rect)
        self._place_over_modal()
        self.show()
        # A frameless stay-on-top tool window can still be painted under a modal
        # dialog or a menu popup that opened after it; raise it so it floats above
        # the settings menu / OSC-features submenu that anchored it. Kept parented
        # to the main window (stable lifetime -- reparenting to the transient dialog
        # would destroy the shared tip when that dialog closes).
        self.raise_()
        self._poll.start()

    def _apply_tip_font(self):
        """Size the card to the current tip zoom (self._zoom, percent). Split out so
        Ctrl+wheel can re-zoom a shown tip in place without re-anchoring it."""
        font = QFont()
        base = font.pointSizeF() if font.pointSizeF() > 0 else 10.0
        font.setPointSizeF(base * self._zoom / 100.0)
        # Release any prior size lock so the text can re-size freely (keep the 340px
        # width cap that drives the word wrap; height unbounded).
        self.setMaximumSize(340, _QWIDGETSIZE_MAX)
        self.setFont(font)
        self.adjustSize()
        # QLabel + wordWrap UNDER-computes its height in adjustSize once the text wraps at
        # maximumWidth (a long tip at a high zoom), clipping the last line(s). Recompute the
        # height the wrapped text actually needs at the settled width so the whole tip shows.
        self.resize(self.width(), self.heightForWidth(self.width()))
        # Lock the max size to the content: some window managers decorate this frameless tool
        # window and let the user MAXIMIZE it full-screen, where the pointer-leave poll can
        # never fire -- an un-closable tip. Capping max = content makes maximize a no-op.
        self.setMaximumSize(self.size())

    def wheelEvent(self, event):
        # Ctrl+wheel zooms THIS tip live and in place (like the terminal and dialogs are
        # Ctrl+wheel-zoomable), so a hovered tip you are reading can be enlarged. Tip-local:
        # it does not touch the terminal or app zoom. A plain wheel scrolls normally.
        if event.modifiers() & Qt.KeyboardModifier.ControlModifier:
            step = 10 if event.angleDelta().y() >= 0 else -10
            self._zoom = max(50, min(400, self._zoom + step))
            self._apply_tip_font()
            # Re-anchor: growing from the fixed top-left would let the enlarged card cover
            # the source (e.g. a bottom-anchored tip flipped above a status-bar lamp), so the
            # next click lands on the tip. _place re-runs the flip/clamp against the new size.
            if self._source is not None:
                self._place(self._source, self._src_rect)
            event.accept()
        else:
            super().wheelEvent(event)

    @staticmethod
    def _placement(rect, size, avail, gap):
        """Pure geometry -- given the SOURCE global rect, the tip size, the screen's
        available rect and the gap, return the tip's top-left QPoint: below the source by
        preference, flipped above only when below would run off the screen bottom AND there
        is room above (e.g. a bottom status-bar lamp), and clamped so a wide/tall tip never
        runs off-edge. Split out from _place so the flip/clamp DECISION is testable with
        synthetic rects -- a headless Wayland compositor cannot position or query the absolute
        geometry of a standalone top-level, so the old real-window placement test is not
        portable; the pure math is."""
        below = rect.bottom() + 1 + gap
        above = rect.top() - gap - size.height()
        if below + size.height() > avail.bottom() and above >= avail.top():
            y = above
        else:
            y = below
        x = min(max(rect.left(), avail.left()), avail.right() - size.width() + 1)
        y = min(max(y, avail.top()), avail.bottom() - size.height() + 1)
        # A tip too tall for the room above AND below a screen-edge widget would clamp
        # ONTO the widget and cover it (the reported un-clickable countdown Paste button).
        # When neither stack fits, place the tip BESIDE the widget -- on the side with
        # more room, clamped on-screen -- so it never overlaps the source.
        if QRect(QPoint(x, y), size).intersects(rect):
            if avail.right() - rect.right() >= rect.left() - avail.left():
                x = min(rect.right() + 1 + gap, avail.right() - size.width() + 1)
            else:
                x = max(rect.left() - gap - size.width(), avail.left())
            y = min(max(rect.top(), avail.top()), avail.bottom() - size.height() + 1)
        return QPoint(x, y)

    def _place(self, widget, at_rect=None):
        """Anchor the tip to the SOURCE widget's rectangle (or the GLOBAL at_rect
        sub-region when given -- the hovered glyph), never over it, so the widget stays
        clickable the instant it is hovered: below it by preference, flipped above when
        there is no room (e.g. a bottom status-bar lamp), and clamped to the screen so a
        wide tip never runs off-edge. The old placement (cursor + (12,18)) landed the
        opaque tip on the hovered chip and swallowed the next click. The flip/clamp math
        is _placement (testable in isolation)."""
        rect = at_rect if at_rect is not None \
            else QRect(widget.mapToGlobal(QPoint(0, 0)), widget.size())
        screen = cast(QScreen, widget.screen() or QApplication.primaryScreen())
        self.move(self._placement(rect, self.size(), screen.availableGeometry(), self._GAP))

    def _place_over_modal(self):
        """A modal dialog (Global settings / About / ...) is run application-modal via
        QDialog.exec(), which blocks mouse input to every top-level window that is not
        the dialog or a transient child of it. This tip is a tool window kept parented
        (for a stable lifetime) to the MAIN window, so over a modal dialog it showed but
        refused text selection -- the reported un-copyable settings tooltip. Point its
        window's TRANSIENT parent at the active modal widget (QObject ownership
        unchanged, so the shared tip is not destroyed when the dialog closes) so Qt's
        isWindowBlocked walk reaches the modal window and stops blocking its input.
        Falls back to the main-window parent when nothing is modal, resetting it after a
        dialog closes."""
        modal = QApplication.activeModalWidget()
        anchor = cast(QWidget, modal if modal is not None else self.parentWidget())
        self.winId()                      # force the native window to exist (needs a handle)
        target = cast(QWidget, anchor.window()).windowHandle()
        if target is not None:            # the main window may be unshown in the fallback
            cast(QWindow, self.windowHandle()).setTransientParent(target)

    def _check_pointer(self):
        pos = QCursor.pos()
        # Inflate both hit rects past the gap so moving the pointer from the widget
        # into the tip (to select) never falls into the gap and dismisses it.
        pad = self._GAP + 2
        over_tip = (self.isVisible()
                    and self.geometry().adjusted(-pad, -pad, pad, pad).contains(pos))
        over_src = False
        if self._source is not None:
            try:
                if self._src_rect is not None:
                    # glyph-scoped hover (terminal per-character tip): hide on leaving the
                    # glyph, not the whole terminal.
                    over_src = self._src_rect.adjusted(-pad, -pad, pad, pad).contains(pos)
                else:
                    top_left = self._source.mapToGlobal(QPoint(0, 0))
                    over_src = QRect(top_left, self._source.size()).adjusted(
                        -pad, -pad, pad, pad).contains(pos)
            except RuntimeError:                       # the source was destroyed
                self._source = None
        if not over_tip and not over_src:
            self.hide()
            self._poll.stop()

    def keyPressEvent(self, event):
        if event.key() == Qt.Key.Key_Escape:
            self.hide()
            self._poll.stop()
            return
        super().keyPressEvent(event)

    def closeEvent(self, event):
        # If a window manager DOES send a close (it decorated this frameless tool
        # window), tear the poll down too so no stopped-but-alive tip lingers.
        self._poll.stop()
        self._source = None
        super().closeEvent(event)


class _InfoLabel(QLabel):
    """A settings-row label whose trailing "(i)" marker is a real CLICK target:
    clicking the marker shows the persistent, copyable InfoTip at once -- reliable
    and re-openable, unlike a hover tooltip that only fires on a fresh mouse-rest (so
    re-hovering the same spot does nothing). Hover still works (the tooltip is set
    too). The marker is an ANCHOR, not the whole label: clicking the label TEXT selects
    it for copy instead of popping the tip over the very words you are marking (the
    reported 'tooltip overlaps the text I am selecting'). Only the (i) link opens it."""

    _MARK = '<span style="color:#5b9bd5">(i)</span>'
    _LINK = ('<a href="tip" style="color:#5b9bd5;text-decoration:none">(i)</a>')

    def __init__(self, html, tip, window):
        # Turn the "(i)" marker into a link so it, and only it, opens the tip on click;
        # the surrounding text stays plain and selectable.
        super().__init__(html.replace(self._MARK, self._LINK))
        self._tip_text = tip
        self._window = window
        self.setTextFormat(Qt.TextFormat.RichText)
        self.setToolTip(tip)
        # Text selectable for copy AND the marker clickable as a link; _select_labels
        # later ORs in the selection flags too (it preserves these).
        self.setTextInteractionFlags(
            self.textInteractionFlags()
            | Qt.TextInteractionFlag.TextSelectableByMouse
            | Qt.TextInteractionFlag.LinksAccessibleByMouse)
        self.linkActivated.connect(
            lambda _href: self._window.show_info_tip(self, self._tip_text))


class _ToolTipFilter(QObject):
    """Application event filter that renders every tooltip as an interactive,
    zoom-aware InfoTip instead of the plain QToolTip."""

    def __init__(self, window):
        super().__init__(window)
        self._window = window
        self._tip = InfoTip(window)

    def eventFilter(self, obj, event):
        if event.type() == QEvent.Type.ToolTip and isinstance(obj, QWidget):
            # A menu hint is left to Qt's own menu tooltip (menus opt in via
            # setToolTipsVisible): it stacks ABOVE the open popup, whereas our
            # tool-window tip would paint behind the menu (the "OSC-features
            # popups are below the settings menu" report). Copyability matters for
            # the settings-dialog rows, not for a menu that closes on click.
            if isinstance(obj, QMenu):
                return super().eventFilter(obj, event)
            text = obj.toolTip()
            at_rect = None
            rich = False
            if isinstance(obj, QTabBar):
                # A tab's own tooltip (name / program / cwd, set per index) is what Qt
                # would otherwise show via the native, dark-on-dark tab tooltip. Prefer
                # the tab under the pointer, else the bar-level hint -- both via InfoTip.
                idx = obj.tabAt(event.pos())
                if idx >= 0:
                    # A per-element tip (the trust lock / the untrusted line-2 band) wins
                    # over the tab-level tip when the pointer is over that element.
                    element = (obj.element_tooltip(event.pos())
                               if hasattr(obj, 'element_tooltip') else None)
                    if element:
                        text = element
                    elif obj.tabToolTip(idx):
                        text = obj.tabToolTip(idx)
                        # _tab_tooltip escapes its values; it only fills SecureTabBar.
                        rich = isinstance(obj, SecureTabBar)
                    # Anchor to the HOVERED tab's global rect, not the whole bar: else
                    # _place uses the bar's left edge (far left of the window), the tip
                    # lands away from the pointer, and moving toward it leaves the tab so
                    # the leave-poll dismisses it before it is reachable. at_rect also
                    # scopes that poll to the tab.
                    tr = obj.tabRect(idx)
                    at_rect = QRect(obj.mapToGlobal(tr.topLeft()), tr.size())
            if text:
                self._tip.show_for(obj, text,
                                   self._window.current_zoom_percent(),
                                   self._window.current_theme_key(),
                                   at_rect=at_rect, rich=rich)
                return True                            # suppress the plain tooltip
        return super().eventFilter(obj, event)


_BANNER_LABEL_PX = 13
_BANNER_BTN_PX = 15

# Suffix appended to an OSC-feature tooltip naming its risk class. Every risk value in
# OSC_FEATURES MUST have a non-empty entry -- a missing/blank one silently drops the risk
# label from that feature's tooltip (the low-risk osc_cwd bug). Kept module-level so a
# test can assert completeness against OSC_FEATURES.
_RISK_TAG = {'low': '   [risk: low]', 'medium': '   [risk: medium]',
             'high': '   [RISK: HIGH]'}


def _banner_css(zoom):
    """The advisory banner stylesheet at a given zoom: colours fixed, font-size
    scaled so the notice enlarges with Ctrl+/- and Ctrl+wheel like the rest of the
    chrome."""
    lbl = max(1, round(_BANNER_LABEL_PX * zoom / 100.0))
    btn = max(1, round(_BANNER_BTN_PX * zoom / 100.0))
    return ('#advisory{background:#fdf3d0;border-bottom:1px solid #e5c975}'
            '#advisory QLabel{color:#6b5510;font-size:%dpx}'
            '#advisory QPushButton{border:none;background:transparent;'
            'color:#6b5510;font-size:%dpx;font-weight:700}'
            '#advisory QPushButton:hover{color:#3a2e08}' % (lbl, btn))


class _AdvisoryFrame(QFrame):
    """The advisory banner frame. Ctrl+wheel over it zooms the tab (like the
    terminal), so the notice enlarges through the same input as everything else; a
    plain wheel is left to the base frame."""

    def wheelEvent(self, event):
        if route_ctrl_wheel_zoom(self, event):
            return
        super().wheelEvent(event)


class FindBar(QWidget):
    """A dismissible find bar shown below the tabs. It searches only the
    already-neutralized display text of the terminal (never raw bytes), so a
    search can surface nothing a program did not already render. The bar drives
    the search; the window owns the tabs and does the actual finding."""

    def __init__(self, window):
        super().__init__(window)
        self._window = window
        self.setObjectName('findbar')
        self.setVisible(False)
        row = QHBoxLayout(self)
        row.setContentsMargins(8, 4, 8, 4)
        row.setSpacing(6)
        self.input = QLineEdit(self)
        self.input.setPlaceholderText('Find in scrollback')
        self.input.setClearButtonEnabled(True)
        self.input.textChanged.connect(lambda _t: window._find_update())
        self.input.returnPressed.connect(lambda: window._find_step(False))
        self.count = QLabel('', self)
        self.count.setStyleSheet('color: palette(mid)')
        prev_btn = QPushButton('Prev', self)
        prev_btn.setToolTip('Previous match (Shift+Enter)')
        prev_btn.clicked.connect(lambda: window._find_step(True))
        next_btn = QPushButton('Next', self)
        next_btn.setToolTip('Next match (Enter)')
        next_btn.clicked.connect(lambda: window._find_step(False))
        self.case = QCheckBox('Case', self)
        self.case.setToolTip('Case sensitive')
        self.case.toggled.connect(lambda _c: window._find_update())
        self.all_tabs = QCheckBox('All tabs', self)
        self.all_tabs.setToolTip('Search every tab, not just this one')
        self.all_tabs.toggled.connect(lambda _c: window._find_update())
        close_btn = QPushButton('x', self)
        close_btn.setToolTip('Close (Esc)')
        close_btn.setFixedWidth(24)
        close_btn.clicked.connect(window.hide_find)
        row.addWidget(QLabel('Find:', self))
        row.addWidget(self.input, 1)
        row.addWidget(self.count)
        row.addWidget(prev_btn)
        row.addWidget(next_btn)
        row.addWidget(self.case)
        row.addWidget(self.all_tabs)
        row.addWidget(close_btn)

    def keyPressEvent(self, event):
        if event.key() == Qt.Key.Key_Escape:
            self._window.hide_find()
            return
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            backward = bool(event.modifiers() & Qt.KeyboardModifier.ShiftModifier)
            self._window._find_step(backward)
            return
        super().keyPressEvent(event)


## Line-2 title normalization (DISPLAY only). Runs on an ALREADY sanitize_title()'d
## string (printable ASCII, escapes stripped) -- it is not a security sanitizer, so it
## must never be the only thing between untrusted bytes and the screen. It strips the
## noise a shell prompt bakes into its OSC title -- redundant with the trusted tab label
## (cwd basename) and the prompt itself -- leaving the informative residue.
_PTITLE_TTY = re.compile(r'\s*\[(?:pts|tty)/\w+\]\s*$')   # trailing tty tag (grml zsh)
_PTITLE_HOST = re.compile(r'^[^\s@/]+@[^\s:/]+:\s*')       # user@host:  (shell-prompt prefix)
_PTITLE_PATH = re.compile(r'^[~/][^\s(]*\s*')              # leading cwd path token


def _one_paren_group(s):
    """True only when s is a SINGLE parenthesised group -- '(cmd)', not '(a) b (c)'."""
    depth = 0
    for i, ch in enumerate(s):
        if ch == '(':
            depth += 1
        elif ch == ')':
            depth -= 1
            if depth == 0 and i != len(s) - 1:
                return False                  # closed before the end -> not one group
    return depth == 0


def normalize_ptitle(text):
    """Strip a shell prompt's noise from its OSC title -- the trailing [pts/N] tty tag, the
    leading user@host: prefix, and the cwd path that FOLLOWS that prefix -- leaving the
    informative residue (grml zsh's running ` (command)`, or an app's own title such as
    vim's `file (dir) - VIM`). The RAW title is kept elsewhere (tab model + hover), so
    nothing is lost -- this only decides what the narrow band SHOWS.

    The cwd path is stripped ONLY inside a `user@host:` shell prompt, never from a plain
    title: a leading `/path` in an app title (`/tmp/foo.py - VIM`) or a command
    (`/bin/rm ...`) is content, not prompt noise."""
    s = _PTITLE_TTY.sub('', text or '').strip()
    host = _PTITLE_HOST.match(s)
    if host:
        s = _PTITLE_PATH.sub('', s[host.end():]).strip()
    # unwrap ONLY a title that is entirely one parenthesised group (grml zsh's ` (cmd)`);
    # never one that merely starts '(' and ends ')' (e.g. '(gdb) backtrace (full)').
    if len(s) >= 2 and s[0] == '(' and s[-1] == ')' and _one_paren_group(s):
        s = s[1:-1].strip()
    return s


class SecureTabBar(QTabBar):
    """Two-line, trust-tiered tab bar.

    LINE 1 (trusted, app-controlled): a left accent bar in the tab's colour, a lock
    glyph, the tab number, and the trusted label (`tabText`: user rename / cwd
    basename). Every pixel here is our own chrome -- a program cannot write to it.

    LINE 2 (untrusted, program-set): the OSC window/tab title the running program
    set, drawn in a QUARANTINE band -- tinted, hatched, divided off from line 1,
    wrapped in guillemets, prefixed with a caution glyph, in a muted italic face --
    so a misleading title can never pass as the trusted label. The band is reserved
    (drawn empty) when there is no title, so the strip height does not jump as
    titles come and go. Line 2 exists only while `set_two_line(True)` (window's
    osc_title default on); with titles off the bar is single-line.

    BELL MARKER: a trusted bell glyph on the tab that rang while backgrounded, with
    a short bounded pulse (a decaying tint, `_PULSE_TICKS` frames) that then settles
    to a static glyph until the tab is focused. The marker carries NO program text.

    Per-tab state lives in Qt `tabData` (a dict), which Qt migrates with the tab on
    a drag-reorder, so accent / title / bell travel with their tab. The window pushes
    state via set_accent / set_ptitle / mark_bell / clear_bell; the bar paints it.
    """

    _ACCENT_W = 3            # left accent-bar width (px, pre-DPR)
    _PAD = 7                 # horizontal content padding
    _GLYPH = 13              # trust/caution/bell glyph box (px)
    _LINE2_H = 19            # reserved height of the untrusted band (fits the larger title)
    _PULSE_TICKS = 6         # bounded pulse frames (~3 on/off cycles)
    _PULSE_MS = 90           # per-frame interval
    _MIN_LABEL_CHARS = 10    # floor: never squeeze a tab below number + this many label chars
    _RESERVED_MARKERS = 1    # right-side marker slots reserved in the tab width. ONE covers
                             # the common busy-tab case (activity OR bell) with no width jitter
                             # or label elide; the rare bell+activity-at-once briefly elides.
                             # Reserving BOTH unconditionally made every tab ~17px wider, so
                             # far fewer fit before the bar scrolls -- width wins over the rare case.

    # theme -> (muted_fg, band_bg, band_line, caution, bell); light first.
    _THEME = {
        False: ('#5c5c5c', '#fbf1df', '#d9a441', '#8a5713', '#b5540a'),
        True:  ('#98a2ae', '#33291a', '#6a5326', '#e0b579', '#f0b25f'),
    }

    def __init__(self, parent=None):
        super().__init__(parent)
        self._two_line = False
        self._dark = False
        self._pulse = QTimer(self)
        self._pulse.setInterval(self._PULSE_MS)
        self._pulse.timeout.connect(self._tick_pulse)
        # setCurrentIndex re-lays-out the old + new current tab's close button WITHOUT
        # firing tabLayoutChange, dropping those two buttons back to the full-height centre
        # (onto the untrusted band, where a band click then hits the button). Re-place them
        # on every current-tab change too.
        self.currentChanged.connect(self._place_close_buttons)

    # -- per-tab model (stored in tabData, so it rides a drag-reorder) ---------
    # NB: Qt round-trips tabData through a QVariant, so tabData() returns a COPY --
    # a returned dict cannot be mutated in place. Every setter reads a copy, updates
    # it, and writes it back with setTabData (which Qt migrates with the tab on move).
    _DEFAULT_MODEL = {'accent': None, 'ptitle': '', 'bell': False, 'pulse': 0,
                      'activity': False}

    def _model(self, index):
        m = self.tabData(index)
        return dict(m) if isinstance(m, dict) else dict(self._DEFAULT_MODEL)

    def set_accent(self, index, color_name):
        if 0 <= index < self.count():
            m = self._model(index)
            m['accent'] = color_name or None
            self.setTabData(index, m)
            self.update()

    def set_ptitle(self, index, title):
        """Set the UNTRUSTED program title shown on line 2 ('' hides it)."""
        if 0 <= index < self.count():
            m = self._model(index)
            m['ptitle'] = title or ''
            self.setTabData(index, m)
            self.update()

    def set_two_line(self, on):
        on = bool(on)
        if on != self._two_line:
            self._two_line = on
            self.updateGeometry()        # tabSizeHint changed
            self.update()

    def set_theme(self, dark):
        dark = bool(dark)
        if dark != self._dark:
            self._dark = dark
            self.update()

    def two_line(self):
        return self._two_line

    def mark_bell(self, index):
        """Mark the tab that rang: static glyph + a bounded pulse. Idempotent under a
        BEL flood -- re-marking just re-arms the pulse, never spawns a second timer."""
        if not (0 <= index < self.count()):
            return
        m = self._model(index)
        m['bell'] = True
        m['pulse'] = self._PULSE_TICKS
        self.setTabData(index, m)
        if not self._pulse.isActive():
            self._pulse.start()
        self.update()

    def clear_bell(self, index):
        if 0 <= index < self.count():
            m = self._model(index)
            m['bell'] = False
            m['pulse'] = 0
            self.setTabData(index, m)
            self.update()

    def has_bell(self, index):
        return bool(0 <= index < self.count() and self._model(index)['bell'])

    def mark_activity(self, index):
        """Mark a BACKGROUND tab that produced output since it was last viewed: a calm
        STATIC glyph (no pulse -- distinct from the bell's attention pulse), cleared when
        the tab is focused. Idempotent: fired per output chunk, so once set it repaints
        nothing (a busy background tab must not drive a repaint per read)."""
        if not (0 <= index < self.count()):
            return
        m = self._model(index)
        if m['activity']:
            return
        m['activity'] = True
        self.setTabData(index, m)
        self.update()

    def clear_activity(self, index):
        if 0 <= index < self.count():
            m = self._model(index)
            if not m['activity']:
                return
            m['activity'] = False
            self.setTabData(index, m)
            self.update()

    def has_activity(self, index):
        return bool(0 <= index < self.count() and self._model(index)['activity'])

    def tab_lines(self, index):
        """Structural view of a tab's content, for tests (no pixels): the trusted
        line-1 label, the RAW untrusted line-2 program title ('' when hidden or
        single-line -- this is the model value, NOT the normalized string the band paints;
        normalize_ptitle decides the shown form), and whether a bell marker is set."""
        if not (0 <= index < self.count()):
            return {'label': '', 'ptitle': '', 'bell': False, 'accent': None,
                    'activity': False}
        m = self._model(index)
        return {'label': self.tabText(index),
                'ptitle': m['ptitle'] if self._two_line else '',
                'bell': m['bell'], 'accent': m['accent'], 'activity': m['activity']}

    def element_tooltip(self, pos):
        """Tooltip for the specific tab element under `pos` (bar-local): the trust lock or
        the untrusted line-2 title band, each explained separately. None -> the caller
        falls back to the tab-level tooltip. The band tip also shows the FULL program title
        (the band itself elides a long one)."""
        idx = self.tabAt(pos)
        if not (0 <= idx < self.count()):
            return None
        rect = self.tabRect(idx)
        line1_h = rect.height() - (self._LINE2_H if self._two_line else 0)
        lx = rect.left() + 2 + self._ACCENT_W + self._PAD
        ly = rect.top() + (line1_h - self._GLYPH) // 2
        if QRect(lx, ly, self._GLYPH, self._GLYPH).contains(pos):
            return ('Trusted label: set by the app (your rename or the cwd), never by the '
                    'running program, so terminal output cannot spoof it.')
        if self._two_line:
            # match the PAINTED band rect exactly (see _paint_content) so the hit area
            # does not sit one pixel below what the eye sees.
            band = QRect(rect.left(), rect.top() + line1_h,
                         rect.width(), self._LINE2_H - 1)
            if band.contains(pos):
                raw = self._model(idx)['ptitle']
                base = ('Line 2: the window title the RUNNING PROGRAM set (untrusted). '
                        'Quarantined here so it cannot pose as the trusted tab name.')
                if not raw:
                    return base
                # show BOTH the normalized (what the band displays) and the raw title,
                # so a hover reveals everything the display trimmed.
                norm = normalize_ptitle(raw)
                if norm == raw:
                    return '%s\n\nTitle: %s' % (base, raw)
                if not norm:
                    # explain WHY the band is blank (Option B: an all-prompt-noise title).
                    return ('%s\n\nBlank here: this title is only the shell prompt '
                            '(user@host, path, tty) -- nothing beyond the tab name -- so the '
                            'band is left empty.\n\nFull title: %s' % (base, raw))
                return '%s\n\nShown: %s\nFull: %s' % (base, norm, raw)
        return None

    def _tick_pulse(self):
        any_left = False
        for i in range(self.count()):
            m = self._model(i)
            if m['pulse'] > 0:
                m['pulse'] -= 1
                self.setTabData(i, m)
                any_left = any_left or m['pulse'] > 0
        if not any_left:
            self._pulse.stop()
        self.update()

    # -- geometry + paint -----------------------------------------------------
    def tabSizeHint(self, index):
        sz = super().tabSizeHint(index)
        # _paint_content prepends the tab number ("N  ") and draws the label in DemiBold
        # (super() measured only the bare tabText in the REGULAR font), the accent bar +
        # lock glyph on the left, and -- left of the close button -- an optional bell AND
        # activity marker on the right, each shrinking the label's draw area. Reserve the
        # chrome plus _RESERVED_MARKERS marker slots, or a SHORT label elides the moment its
        # tab shows a marker ("dev778" -> "dev..." on a busy session tab). The slots are
        # reserved UNCONDITIONALLY (not by the tab's current bell/activity state) so the tab
        # width stays STABLE as streaming output toggles a marker, instead of jittering.
        f1 = QFont(self.font())
        f1.setWeight(QFont.Weight.DemiBold)
        fm1 = QFontMetrics(f1)
        prefix_w = fm1.horizontalAdvance('%d  ' % (index + 1))
        label = self.tabText(index)
        demibold_excess = max(0, fm1.horizontalAdvance(label)
                              - QFontMetrics(self.font()).horizontalAdvance(label))
        markers_w = self._RESERVED_MARKERS * (self._GLYPH + 4)
        sz.setWidth(sz.width() + self._ACCENT_W + self._PAD + self._GLYPH + 4
                    + prefix_w + demibold_excess + markers_w)
        if self._two_line:
            sz.setHeight(sz.height() + self._LINE2_H)
        return sz

    def minimumTabSizeHint(self, index):
        # The floor Qt will not shrink a tab below when elideMode squeezes N tabs to fit.
        # Default Qt returns a tiny min, so a crowded bar squeezed every tab far below its
        # natural width and _paint_content middle-elided even a short label ("1  dev725" ->
        # "1..25"). Cap the floor at the tab number + _MIN_LABEL_CHARS of label: a SHORT
        # label's natural width is below the cap, so its floor IS its natural width and Qt
        # never squeezes it (it always shows in full); a LONG label may still shrink to the
        # cap, where _paint_content's middle-elide keeps its ends. When even the floors do
        # not fit, Qt falls back to scroll buttons (idiomatic), not unreadable squeezing.
        hint = self.tabSizeHint(index)
        # Measure the label in DemiBold -- the SAME face tabSizeHint now reserves it in (and
        # _paint_content draws it in). The excess measured here must use the same font as the
        # hint's label contribution, or the floor drifts with length: measuring in a NARROWER
        # font than the hint reserved would make the floor SHRINK as the label grows (re-
        # squeezing long names below readability). With both in DemiBold the label-dependent
        # terms cancel, so the floor is a CONSTANT "number + _MIN_LABEL_CHARS + chrome".
        f1 = QFont(self.font())
        f1.setWeight(QFont.Weight.DemiBold)
        fm = QFontMetrics(f1)
        label = self.tabText(index)
        # Only the label portion is capped; the number prefix and chrome extents already summed
        # into tabSizeHint stay in the floor.
        excess = max(0, fm.horizontalAdvance(label)
                     - fm.horizontalAdvance('x' * self._MIN_LABEL_CHARS))
        hint.setWidth(hint.width() - excess)
        return hint

    def tabLayoutChange(self):
        # Qt centres the close button in the FULL (two-line) tab height, dropping it onto
        # the untrusted band -- too far down, and a smaller hit area. Re-centre it on LINE 1
        # (its idiomatic single-line position) after every relayout.
        super().tabLayoutChange()
        self._place_close_buttons()

    def _place_close_buttons(self):
        if not self._two_line:
            return
        for i in range(self.count()):
            btn = self.tabButton(i, QTabBar.ButtonPosition.RightSide)
            if btn is None:
                continue
            r = self.tabRect(i)
            line1_h = r.height() - self._LINE2_H
            btn.move(btn.x(), r.top() + max(0, (line1_h - btn.height()) // 2))

    def paintEvent(self, event):
        sp = QStylePainter(self)
        opt = QStyleOptionTab()
        for i in range(self.count()):
            self.initStyleOption(opt, i)
            text = opt.text
            opt.text = ''                 # paint the SHAPE only; we draw the content
            opt.icon = QIcon()
            sp.drawControl(QStyle.ControlElement.CE_TabBarTabShape, opt)
            self._paint_content(sp, i, self.tabRect(i), text,
                                bool(opt.state & QStyle.StateFlag.State_Selected))

    def _paint_content(self, painter, index, rect, label, selected):
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        # clip everything we draw to this tab's rect: keeps the pulse tint (and any
        # elided text) from bleeding past the tab shape onto the bar or a neighbour.
        painter.setClipRect(rect)
        m = self._model(index)
        muted, band_bg, band_line, caution, bell_c = self._THEME[self._dark]
        fg = self.palette().color(QPalette.ColorRole.WindowText)
        line1_h = rect.height() - (self._LINE2_H if self._two_line else 0)
        line1 = QRect(rect.left(), rect.top(), rect.width(), line1_h)

        # bell pulse: a decaying tint over the tab, brightest at full pulse. Inset by
        # 1px so the semitransparent fill sits inside the tab edge, not on the seam.
        if m['pulse'] > 0:
            frac = m['pulse'] / self._PULSE_TICKS
            tint = QColor(bell_c)
            tint.setAlphaF(0.35 * frac)
            painter.fillRect(rect.adjusted(1, 1, -1, -1), tint)

        # left accent bar (trusted, tab colour; a neutral stub when uncoloured)
        acc = QColor(m['accent']) if m['accent'] else QColor(muted)
        painter.fillRect(QRect(line1.left() + 2, line1.top() + 5,
                               self._ACCENT_W, line1.height() - 10), acc)

        x = line1.left() + 2 + self._ACCENT_W + self._PAD
        gy = line1.top() + (line1.height() - self._GLYPH) // 2
        # lock glyph = "this label is app-controlled"
        self._draw_lock(painter, QRect(x, gy, self._GLYPH, self._GLYPH), fg)
        x += self._GLYPH + 5

        # bell marker sits at the RIGHT of line 1, LEFT of the close button. The close
        # button is a child widget painted AFTER paintEvent, so drawing at the bare
        # right edge would put the bell under it -- reserve its rect.
        right = line1.right() - self._PAD
        btn = self.tabButton(index, QTabBar.ButtonPosition.RightSide)
        if btn is not None and btn.isVisible():
            right = min(right, btn.geometry().left() - 4)
        if m['bell']:
            bx = right - self._GLYPH
            self._draw_bell(painter, QRect(bx, gy, self._GLYPH, self._GLYPH),
                            QColor(bell_c))
            right = bx - 4
        # activity marker: a calm static dot, LEFT of the bell (if any). Muted, so an
        # unfocused tab that merely produced output reads quieter than one that rang.
        if m['activity']:
            ax = right - self._GLYPH
            self._draw_activity(painter, QRect(ax, gy, self._GLYPH, self._GLYPH),
                                QColor(muted))
            right = ax - 4

        # trusted line-1 text: "N label" (semibold, full contrast)
        f1 = QFont(self.font())
        f1.setWeight(QFont.Weight.DemiBold)
        painter.setFont(f1)
        painter.setPen(fg)
        avail = max(0, right - x)
        text = '%d  %s' % (index + 1, label)
        shown = QFontMetrics(f1).elidedText(text, Qt.TextElideMode.ElideMiddle, avail)
        painter.drawText(QRect(x, line1.top(), avail, line1.height()),
                         int(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft),
                         shown)

        # untrusted line-2 quarantine band. DISPLAY the normalized residue (raw stays in the
        # model + hover); empty == the title was pure prompt noise.
        if self._two_line:
            band = QRect(rect.left(), line1.bottom() + 1,
                         rect.width(), self._LINE2_H - 1)
            painter.fillRect(band, QColor(band_bg))
            # divider between the trusted line and the quarantine band -- full width so it
            # meets the vertical tab divider at the corner. Always drawn, so the two-line
            # structure stays put even when this tab has nothing to show.
            painter.setPen(QPen(QColor(band_line), 1, Qt.PenStyle.DashLine))
            painter.drawLine(band.left(), band.top(), band.right(), band.top())
            ptitle = normalize_ptitle(m['ptitle'])
            if ptitle:
                # quarantine markings (hatch + caution glyph) mark UNTRUSTED CONTENT, so
                # they belong only on a tab that actually shows a program title -- an empty
                # band (a bare prompt) recedes to a plain tinted strip instead of drawing
                # the eye with a caution glyph over nothing.
                hatch = QColor(band_line)
                hatch.setAlphaF(0.30)
                painter.setPen(QPen(hatch, 1))
                step = 6
                for hx in range(band.left() - band.height(), band.right(), step):
                    painter.drawLine(hx, band.bottom(), hx + band.height(), band.top())
                bx = band.left() + 2 + self._ACCENT_W + self._PAD
                by = band.top() + (band.height() - self._GLYPH) // 2
                self._draw_caution(painter, QRect(bx, by, self._GLYPH - 2,
                                                  self._GLYPH - 2), QColor(caution))
                tx = bx + self._GLYPH
                f2 = QFont(self.font())
                f2.setItalic(True)
                # only slightly smaller than line 1 -- the older -1.5 was too small to read.
                f2.setPointSizeF(max(7.0, self.font().pointSizeF() - 0.5))
                painter.setFont(f2)
                painter.setPen(QColor(caution))
                # guillemets read the title as "a program's claim", not a fact.
                wrapped = '%s%s%s' % (chr(0x00AB), ptitle, chr(0x00BB))
                avail2 = max(0, band.right() - self._PAD - tx)
                # ElideMiddle: the useful ends (an app's object at the front, a command's
                # tail at the back) both survive a long title.
                shown2 = QFontMetrics(f2).elidedText(
                    wrapped, Qt.TextElideMode.ElideMiddle, avail2)
                painter.drawText(QRect(tx, band.top(), avail2, band.height()),
                                 int(Qt.AlignmentFlag.AlignVCenter
                                     | Qt.AlignmentFlag.AlignLeft), shown2)
        # ONE vertical divider down the tab's right edge, spanning BOTH lines, so the line-1
        # and line-2 borders are a single aligned line (not Qt's tab-shape edge on line 1
        # plus a separate band separator on line 2 at a slightly different x). Also gives
        # each tab's band its own boundary, so line 2 does not read as one strip.
        painter.setPen(QPen(QColor(band_line), 1))
        painter.drawLine(rect.right(), rect.top() + 3, rect.right(), rect.bottom() - 1)
        painter.restore()

    # -- trusted glyphs (drawn, ASCII source, unspoofable by program text) -----
    @staticmethod
    def _draw_lock(painter, box, color):
        painter.save()
        painter.setPen(QPen(color, 1.4))
        painter.setBrush(Qt.BrushStyle.NoBrush)
        w, h = box.width(), box.height()
        body = QRectF(box.left() + w * 0.18, box.top() + h * 0.45,
                      w * 0.64, h * 0.42)
        painter.drawRoundedRect(body, 2, 2)
        shackle = QRectF(box.left() + w * 0.30, box.top() + h * 0.18,
                         w * 0.40, h * 0.42)
        painter.drawArc(shackle, 0, 180 * 16)
        painter.restore()

    @staticmethod
    def _draw_bell(painter, box, color):
        painter.save()
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QBrush(color))
        w, h = box.width(), box.height()
        path = QPainterPath()
        path.moveTo(box.left() + w * 0.5, box.top() + h * 0.12)
        path.lineTo(box.left() + w * 0.8, box.top() + h * 0.68)
        path.lineTo(box.left() + w * 0.2, box.top() + h * 0.68)
        path.closeSubpath()
        painter.drawPath(path)
        painter.drawEllipse(QRectF(box.left() + w * 0.40, box.top() + h * 0.70,
                                   w * 0.20, h * 0.18))
        painter.restore()

    @staticmethod
    def _draw_activity(painter, box, color):
        """A small filled dot: this tab produced output while unfocused. Distinct in
        SHAPE from the bell (a filled disc, not a bell), so the two states read apart
        without relying on colour (accessible / colour-blind safe)."""
        painter.save()
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QBrush(color))
        w, h = box.width(), box.height()
        d = min(w, h) * 0.42
        painter.drawEllipse(QRectF(box.left() + (w - d) / 2.0,
                                   box.top() + (h - d) / 2.0, d, d))
        painter.restore()

    @staticmethod
    def _draw_caution(painter, box, color):
        painter.save()
        painter.setPen(QPen(color, 1.3))
        painter.setBrush(Qt.BrushStyle.NoBrush)
        w, h = box.width(), box.height()
        path = QPainterPath()
        path.moveTo(box.left() + w * 0.5, box.top() + h * 0.10)
        path.lineTo(box.left() + w * 0.92, box.top() + h * 0.88)
        path.lineTo(box.left() + w * 0.08, box.top() + h * 0.88)
        path.closeSubpath()
        painter.drawPath(path)
        cx = box.left() + w * 0.5
        painter.drawLine(int(cx), int(box.top() + h * 0.38),
                         int(cx), int(box.top() + h * 0.66))
        painter.drawPoint(int(cx), int(box.top() + h * 0.78))
        painter.restore()


def _valid_uid(value) -> TypeGuard[int]:
    """A durable tab id is a non-negative int. Reject bool (a JSON true/false is an
    int subclass) and any non-int a hand-edited/corrupt session.json could carry, so
    a bad value falls back to a freshly minted id rather than aliasing a real tab."""
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _checkable_action(*args):
    """QAction(*args), checkable."""
    action = QAction(*args)
    action.setCheckable(True)
    return action


class _ChipFrame(QFrame):
    """A toolbar chip group."""

    caption_label: QLabel


class _TerminalTabs(QTabWidget):
    """The tab widget; its bar is the SecureTabBar that MainWindow installs."""

    if TYPE_CHECKING:  # pragma: no cover - never true at run time
        def tabBar(self) -> SecureTabBar:
            raise NotImplementedError


class MainWindow(QMainWindow):
    if TYPE_CHECKING:  # pragma: no cover - never true at run time
        # Creates the bar on first use, so never None.
        def statusBar(self) -> QStatusBar:
            raise NotImplementedError

    def __init__(self, launch=None, cg_base=None, is_primary=True):
        super().__init__()
        self.setWindowTitle('secure-terminal')
        # Per-tab resource-isolation base (from resource_isolation.base_setup(),
        # computed once in the entry script and passed in; None when the host does
        # not delegate cgroup v2 memory+pids, in which case tabs run unlimited and
        # share the session's own limits). base_setup is NOT called here: it relocates
        # THIS process's cgroup, a global side effect the in-process tests must not
        # trigger -- so the real launcher supplies the base, tests default to None.
        self._cg_base = cg_base
        self._cg_seq = 0             # monotonic per-tab cgroup name, never reused
        # Set the icon on the WINDOW too, not only the QApplication default: some
        # window managers read _NET_WM_ICON off the individual window for the title
        # bar / taskbar, so app.setWindowIcon() alone can leave a generic icon.
        _icon = _app_icon()
        if not _icon.isNull():
            self.setWindowIcon(_icon)
        # Open wide enough that the toolbar (in its compact form) fits without Qt
        # folding controls behind the ">>" overflow chevron; _relayout_toolbar
        # keeps them reachable as the window narrows and restores full labels as it
        # widens. A restored session geometry (below) overrides this default.
        self.resize(TOOLBAR_DEFAULT_WIDTH, 520)
        self.setMinimumSize(640, 400)
        self._launch = launch

        # Global defaults inherited by every NEW tab; each tab then carries its
        # own theme and zoom, which the chrome below reflects and edits.
        # Global defaults, loaded from ~/.config; each is validated so a hand-
        # edited or stale config can never crash or set a bogus value. Changing
        # any of them (below) updates the default and re-persists.
        cfg = settings.load()
        # Keys an admin locked via a privileged drop-in (/etc, /usr/local/etc).
        # A locked setting cannot be changed by the user: its control is disabled,
        # set_* refuses it, and it is never written back to the user config.
        self._locked = cfg.locked
        self._locked_violations = cfg.violations
        self._default_theme = cfg.get('theme') if cfg.get('theme') in THEMES \
            else 'light'
        self._default_mode = cfg.get('unicode_mode') \
            if cfg.get('unicode_mode') in DISPLAY_MODES else 'detail'
        # Default terminal font family (global). Hack disambiguates confusables and
        # has no ligature tables; an uninstalled family falls back in the widget.
        self._default_font_family = (cfg.get('font_family') or '').strip() \
            or DEFAULT_FONT_FAMILY
        # Default base font size (points); the zoom scales it. Clamped so a bad
        # stored value cannot make the glyph unreadable.
        try:
            self._default_font_size = max(FONT_SIZE_MIN,
                                          min(FONT_SIZE_MAX, int(cfg['font_size'])))
        except (KeyError, ValueError, TypeError):
            self._default_font_size = BASE_POINT_SIZE
        # UI (chrome/dialog) scale percent -- enlarges settings + other dialogs.
        try:
            self._ui_scale = max(UI_SCALE_MIN, min(UI_SCALE_MAX, int(cfg['ui_scale'])))
        except (KeyError, ValueError, TypeError):
            self._ui_scale = 100
        # Colours on by default: with a capable TERM the shell prompt, ls, git
        # and friends emit SGR colour, and a terminal that silently dropped it
        # looks broken. Parsing is bounded (16 palette colours) and the renderer's
        # contrast guard keeps text readable. An explicit saved 'false' still wins.
        self._default_colors = cfg.get('colors', 'true') == 'true'
        self._default_markings = cfg.get('colored_markings', 'true') == 'true'
        self._auto_tab_colors = cfg.get('auto_tab_colors', 'true') == 'true'
        # Line-local editing escapes on by default: without them tab completion
        # prints a mangled duplicate instead of updating the line, and a \r
        # progress bar stacks one line per update. Off makes escape-driven editing
        # append-only, so a program cannot redraw a line it already wrote. An
        # explicit saved 'false' still wins.
        self._default_line_editing = cfg.get('line_editing') \
            if cfg.get('line_editing') in LINE_EDITING_MODES else 'full'
        self._auto_color_idx = 0      # cycles TAB_PALETTE so neighbours differ
        try:
            self._default_zoom = max(ZOOM_MIN, min(ZOOM_MAX, int(cfg['zoom'])))
        except (KeyError, ValueError):
            self._default_zoom = 100
        valid_scrollback = {lines for _, lines in SCROLLBACK_CHOICES}
        try:
            self._scrollback = int(cfg['scrollback'])
            if self._scrollback not in valid_scrollback:
                self._scrollback = 0
        except (KeyError, ValueError):
            self._scrollback = 0
        try:
            self._paste_delay = max(0, min(60, int(cfg['paste_delay'])))
        except (KeyError, ValueError):
            self._paste_delay = 3
        try:
            self._escape_limit = max(0, int(cfg['escape_limit']))
        except (KeyError, ValueError):
            self._escape_limit = 4096
        self._paste_warn = cfg.get('paste_warn') \
            if cfg.get('paste_warn') in ('always', 'unicode', 'never') else 'unicode'
        self._copy_warn = cfg.get('copy_warn') \
            if cfg.get('copy_warn') in ('always', 'unicode', 'never') else 'unicode'
        # Set when risky text has crossed the boundary UNREVIEWED (review off); lights
        # the red review lamp until acknowledged (the security-details dialog clears it).
        self._unreviewed_risk = False
        self._default_tui = cfg.get('tui') == 'true'
        _legacy_allow_title = cfg.get('allow_title')   # 'true' / 'false' / None
        _explicit_allow_title = _legacy_allow_title == 'true'
        # granular per-OSC-feature defaults. An ABSENT key takes the feature's OWN
        # default from the registry (OSC_FEATURES); only osc_title ships on (a
        # program-set title is now shown, quarantined on the tab bar's line 2), every
        # other feature ships off (neutralized).
        self._osc_defaults = {}
        for _key, _lbl, _codes, _dflt, _risk, _hint in OSC_FEATURES:
            _v = cfg.get(_key)
            self._osc_defaults[_key] = (_v == 'true') if _v is not None else _dflt
        # legacy allow_title seeds title + notify as a migration fallback ONLY when the
        # granular key is absent (never clobbering an explicit granular value). BOTH
        # directions matter: an explicit legacy allow_title=false is a user's DELIBERATE
        # disable and must survive the osc_title default flip to on -- else a config
        # predating the granular keys silently re-enables titles/notifications.
        if _legacy_allow_title in ('true', 'false'):
            _want = _explicit_allow_title
            if cfg.get('osc_title') is None:
                self._osc_defaults['osc_title'] = _want
            if cfg.get('osc_notify') is None:
                self._osc_defaults['osc_notify'] = _want
        # a locked legacy allow_title enforces BOTH granular title settings, in
        # either direction (an admin can require or forbid the capability).
        if 'allow_title' in self._locked:
            self._osc_defaults['osc_title'] = _explicit_allow_title
            self._osc_defaults['osc_notify'] = _explicit_allow_title
        # the legacy aggregate is the honest OR of the two granular title defaults
        # (same invariant set_osc keeps), so the combined menu action and _persist
        # stay consistent with the granular defaults.
        self._default_allow_title = (self._osc_defaults['osc_title']
                                     or self._osc_defaults['osc_notify'])
        # notice (a dismissible banner) when a program uses an OSC escape that line
        # mode strips; on by default, a global toggle turns it off
        self._osc_notice = cfg.get('osc_notice') != 'false'
        # one-time passive banner when entering TUI auto-switches Reveal/Detail to
        # Box (the grid cannot expand a codepoint inline); on by default, a global
        # toggle turns it off. A notice only -- the auto-switch itself is unconditional.
        self._tui_autobox_notice = cfg.get('tui_autobox_notice') != 'false'
        # OSC types the user has muted individually (still neutralized, just no
        # notice): a set of feature keys, comma-separated in config. Some types
        # (OSC_NOTICE_DEFAULT_OFF: title, palette) are muted by DEFAULT -- they
        # fire on routine output and the notice is noise. An ABSENT key takes the
        # default; a present value (even empty) is the user's own choice, honoured
        # verbatim -- an explicit empty means notify about every type. The lock is
        # enforced downstream (set_osc_notice_type, the settings dialog).
        _raw_notice_off = cfg.get('osc_notice_off')
        if _raw_notice_off is None:
            self._osc_notice_off = set(OSC_NOTICE_DEFAULT_OFF)
        else:
            self._osc_notice_off = set(
                k.strip() for k in _raw_notice_off.split(',') if k.strip())
        # global "always allow clipboard read": auto-answers OSC 52 read in any tab
        # that has made no explicit decision, WITHOUT prompting. Off by default and
        # security-relevant (any untrusted output could then exfiltrate the
        # clipboard), so it is opt-in and lockable like the other high-risk toggles.
        self._osc_clipboard_read_always = cfg.get('osc_clipboard_read_always') == 'true'
        # bell (BEL 0x07) notification channels (comma-separated: audible, visual,
        # tray, tab; empty = silent). Legacy single 'audible'/'visual' still parse.
        # The default is 'tab' (the in-window tab marker) -- the least-intrusive
        # channel: no sound, no window flash, cleared on focus, and program text can
        # never reach it. The louder channels stay opt-in. An optional sound file
        # (restricted to allowed dirs) replaces the beep for 'audible'.
        self._default_bell = SecureTerminal._parse_bell(cfg.get('bell', 'tab'))
        self._default_bell_sound = cfg.get('bell_sound', '')
        # system tray: opt-in, OFF by default. When on, a tray icon offers a few
        # fixed, safe actions (Show/Hide, New Tab, Quit) and the 'tray' bell
        # channel works; when off, no tray icon is ever created.
        self._systray = cfg.get('systray') == 'true'
        self._tray = None             # shared system-tray icon, created on first use
        # Only the group PRIMARY shows the single tray icon, so N coexisting windows
        # never stack N icons. Defaults True (a directly-constructed / single window);
        # main() calls _apply_primary() with the real bind outcome for the multi-process
        # case (a non-primary launch suppresses its icon).
        self._is_primary = True
        # clipboard sanitizer: whether the in-process watcher warns on ANY non-ASCII
        # (default off = only deceptive characters). Persisted.
        self._clip_warn_any = cfg.get('clip_warn_any') == 'true'
        self._clip_reviewer = None    # in-process one-shot ClipboardWatcher (review now)
        self._clip_bg_watcher = None  # in-process CONTINUOUS ClipboardWatcher (run in bg)
        self._really_quit = False     # set by an explicit Quit so closeEvent tears down
                                      # instead of hiding to tray (close-to-tray)
        # user overrides for window keyboard shortcuts: "ident=Seq ident=Seq ...".
        # Only overrides (bindings differing from the built-in default) are stored;
        # _bind() applies them as each action is created, and the Keyboard
        # Shortcuts dialog edits them. An empty Seq unbinds an action.
        self._keybindings = {}
        for _entry in cfg.get('keybindings', '').split():
            if '=' in _entry:
                _kid, _kseq = _entry.split('=', 1)
                self._keybindings[_kid.strip()] = _kseq.strip()
        self._shortcuts = {}          # ident -> (action, default_seq_str, label)
        # session persistence is on unless explicitly disabled
        self._persist_session = cfg.get('persist_session') != 'false'
        # --new-instance is a coexisting STANDALONE window (never the primary of its
        # group's socket). _ephemeral marks that standalone role for the tray menu;
        # its on-disk STATE is isolated per instance group (see _state_group below), so
        # it no longer needs the old "don't save over the shared session" hack.
        self._ephemeral = launch is not None and getattr(launch, 'new_instance', False)
        # confirm before closing a tab/window that still runs a foreground program
        self._confirm_close = cfg.get('confirm_close') != 'false'
        # remote control (the ctl inject-into-tab surface) is OFF unless an admin
        # turned it on in a privileged directory (remote_control is privileged-
        # only, so a home config cannot enable it).
        self._remote_control = cfg.get('remote_control') == 'true'
        # --terminate-verbose (or terminate_verbose=true in a config drop-in): on EVERY
        # Terminate invocation, dump a MAXIMUM diagnostic -- which tab current() resolved,
        # every tab's foreground state, and the per-terminal kill-decision inputs -- to a
        # state-dir file AND a copyable box, so a Terminate that appears to do nothing can be
        # diagnosed from a running instance without a rebuild.
        self._terminate_verbose = (
            bool(launch is not None and getattr(launch, 'terminate_verbose', False))
            or cfg.get('terminate_verbose') == 'true')
        # single-instance group socket: None until this window claims the group's
        # primary socket (a server-less coexisting instance leaves it None).
        self._server = None
        self._instance_group = 'default'
        # Namespace this instance's on-disk state (session.json + tab-<n>.log +
        # transcript-<n>.txt) under its OWN subtree, so a coexisting instance can never
        # share or delete these files -- a tab ordinal is unique only WITHIN one instance,
        # so it must be namespaced by the instance to be a valid on-disk key across
        # processes (the iTerm2 / VTE / tmux-resurrect idiom). Only the PRIMARY (the
        # window that OWNS its group's single-instance socket, is_primary) persists +
        # restores the group's named subtree. A THROWAWAY -- a secondary window that lost
        # the socket bind, a --new-instance, or a degenerate group name -- gets an
        # isolated random subtree (not restorable, self-removed on close) so it never
        # touches the primary's files. The socket group keys the subtree via the SAME
        # ipc.safe_group, so socket identity and state subtree agree.
        _named = getattr(launch, 'instance_group', 'default') if launch is not None \
            else 'default'
        _safe = ipc.safe_group(_named)
        self._throwaway = (
            (launch is not None and getattr(launch, 'new_instance', False))
            or not is_primary or _safe in ('.', '..', ''))
        if self._throwaway:
            session.set_instance_throwaway()
        else:
            session.set_instance_group(_named)
        self._state_group = session.instance_group()
        session.gc_instances()      # backstop-clean crashed throwaway subtrees
        # term -> durable tab id, stable across a restart (persisted in the session,
        # restored in _restore_tab). Names `ctl id:N` AND every per-tab save file, so
        # two tabs never clobber each other and a tab keeps its files across a restart.
        self._tab_ids = {}
        self._next_tab_id = 0

        self.tabs = _TerminalTabs(self)
        # Custom two-line, trust-tiered tab bar: line 1 (trusted, app-controlled)
        # over an optional line 2 quarantine band for the untrusted program-set OSC
        # title, plus the per-tab bell marker. Installed BEFORE configuring the bar.
        self.tabs.setTabBar(SecureTabBar())
        self.tabs.setTabsClosable(True)
        self.tabs.setMovable(True)
        self.tabs.setDocumentMode(True)
        self.tabs.tabCloseRequested.connect(self.close_tab)
        self.tabs.currentChanged.connect(self._sync_chrome_to_tab)
        # double-click a tab to rename it; right-click for rename/colour/close.
        self.tabs.tabBarDoubleClicked.connect(self.rename_tab)
        bar = self.tabs.tabBar()
        # line 2 (untrusted title) is reserved when the window default allows titles
        bar.set_two_line(self._osc_defaults.get('osc_title', False))
        bar.set_theme(self._default_theme == 'dark')
        # Elide in the MIDDLE, not the (default) right: many same-prefixed tabs
        # (claude-rc-session opens dev46x/dev47x/... as one tab each) collapse to
        # window_width/tab_count, and ElideRight drops the trailing session NUMBER
        # -- every tab reads "dev47" and is indistinguishable. ElideMiddle keeps the
        # number ("dev...471"), which is the part that tells the tabs apart.
        bar.setElideMode(Qt.TextElideMode.ElideMiddle)
        # keep the 1..N tab numbers correct after a drag-reorder
        bar.tabMoved.connect(lambda *_: self._renumber_tabs())
        bar.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        bar.customContextMenuRequested.connect(self._tab_context_menu)
        # a pointing-hand cursor over the tab bar hints that a tab is interactive
        # (double-click to rename the title, right-click for rename/colour/close).
        bar.setCursor(Qt.CursorShape.PointingHandCursor)
        bar.setToolTip('Double-click to rename this tab; right-click for more.')
        central = QWidget(self)
        self._central = central
        col = QVBoxLayout(central)
        col.setContentsMargins(0, 0, 0, 0)
        col.setSpacing(0)
        # A dismissible advisory banner, floated as a top OVERLAY over the terminal
        # area (a free child of `central`, positioned in _position_banner -- NOT a
        # layout item). An auto notice must not resize the terminal: as a layout
        # sibling it shrank the grid, which SIGWINCHed the child (re-prompt, and a
        # full-screen reflow). As a TRUE overlay it reserves NO grid pixels, so the
        # child's winsize is untouched AND a full-screen program keeps every row (its
        # bottom line is never clipped); the banner briefly floats over the top row
        # while shown and that region repaints when it hides. Its text is selectable but
        # lives outside any terminal document, so it is never copied as program output.
        # (This mirrors iTerm2's announcement banner and Konsole's KMessageWidget:
        # a top-anchored overlay that leaves the PTY grid intact.)
        self._banner = self._make_banner(central)
        self._find_bar = FindBar(self)
        self._review_bar = ReviewBar(self)
        # Tabs + review bar share a vertical splitter, so the user can DRAG the handle
        # between them to enlarge the review area for a long paste (the bar is otherwise a
        # fixed strip). The bar is hidden until a review opens, so the handle collapses to
        # nothing until then. Tabs take the stretch and keep the full height when the bar
        # is hidden; neither pane collapses to zero (the terminal must stay usable, the bar
        # must stay above its content floor). The find bar stays a plain row below.
        self._vsplit = QSplitter(Qt.Orientation.Vertical, central)
        self._vsplit.setChildrenCollapsible(False)
        self._vsplit.addWidget(self.tabs)
        self._vsplit.addWidget(self._review_bar)
        self._vsplit.setStretchFactor(0, 1)
        self._vsplit.setStretchFactor(1, 0)
        col.addWidget(self._vsplit)
        col.addWidget(self._find_bar)
        self.setCentralWidget(central)
        # Theme the container up front so the very first tab's opaque-viewport
        # paint has a dark backdrop, not white (see _apply_container_theme).
        self._apply_container_theme(self._default_theme)
        # render tooltips as interactive, zoom-aware popups (selectable + copyable)
        self._tip_filter = _ToolTipFilter(self)
        app = cast('QApplication | None', QApplication.instance())
        # Snapshot the desktop style + palette so the light theme restores them exactly.
        self._base_app_palette = app.palette() if app is not None else None
        self._base_style_name = cast(QStyle, app.style()).objectName() if app is not None else None
        if app is not None:
            app.installEventFilter(self._tip_filter)
        self._apply_app_palette(self._default_theme)   # chrome (menus/toolbar) follows ST theme
        # Style Qt's native QToolTip: MENU action hints use it (not InfoTip), and the
        # platform default can paint dark-on-dark. Follows the window default theme.
        self._apply_tooltip_style(self._default_theme)

        self._theme_actions = {}
        self._osc_actions = {}       # osc feature key -> its checkable menu action
        self._osc_notice_actions = {}  # osc feature key -> its notice-toggle action
        self._user_titles = {}       # term -> user-set tab name
        self._prog_titles = {}       # term -> program (OSC) title
        self._osc_cwd = {}           # term -> OSC-7 reported working directory
        self._tab_colors = {}        # term -> tab colour name (for persistence)
        self._advisories = {}        # term -> (kind, banner text); kind tui|osc|frozen|escape
        self._osc_notified = set()   # (term, key) pairs already shown the OSC notice
        self._esc_notified = set()   # terms already shown the escape-suppressed notice
        self._closing_tabs = set()   # terms mid-close (reentrancy guard across the modal)
        self._shell_exited_pending = set()   # shell died DURING a close-confirm modal
        self._syncing = False        # guard: programmatic chip sync vs user click
        # toolbar chip buttons, populated by _build_toolbar; empty here so a
        # _sync during _build_menu (which runs first) is a harmless no-op.
        self._mode_buttons = {}
        self._colors_buttons = {}
        self._tui_buttons = {}
        # Responsive toolbar state, populated by _build_toolbar. Initialised here
        # so a resizeEvent dispatched during construction (before the toolbar is
        # built) finds _toolbar None and is a harmless no-op.
        self._toolbar = None
        self._toolbar_tier = 'full'
        self._toolbar_tiers = []         # [(name, min_width)], richest first
        self._toolbar_full_width = 0     # richest tier's width (TUI-worst-case guard)
        self._compact_hide = []          # chip captions, hidden only in the icons tier
        self._build_menu()
        self._build_toolbar()
        self._build_security_indicator()
        self._apply_locks()

        # Set on a signal-driven / programmatic quit (see _install_signal_quit) so
        # closeEvent tears down directly instead of popping the interactive
        # "a program is still running" confirmation. A SIGTERM/SIGHUP/SIGINT means
        # "go down now" with no user to answer a modal -- and a modal opened while
        # the XCB connection is being torn down (harness windowkill + kill) crashes.
        self._force_close = False

        # Tabs still awaiting a deferred session restore (see below). Completed
        # before the session is saved on quit, so no tab is ever dropped.
        self._deferred_restore: list = []
        self._pending_restore = {}       # placeholder widget -> saved tab info
        # Launch-CLI tabs take precedence over a restored session: opening
        # `secure-terminal --title x -- htop` should give you exactly that.
        if launch is not None and launch.tabs:
            for spec in launch.tabs:
                self._open_launch_tab(spec)
        else:
            # Restore the previous session. Rendering a large scrollback is the
            # dominant startup cost, so draw the whole tab BAR up front (cheap
            # placeholder pages) and fill CONTENT in lazily: the active tab's shell
            # + scrollback now (the window opens usable), the rest one per event-loop
            # turn AFTER the window is shown. The bar no longer grows one tab at a
            # time and the first paint is never blocked by a big multi-tab session.
            _restore_ok = self._persist_session and not self._throwaway
            restored = [i for i in (session.load() if _restore_ok else [])
                        if isinstance(i, dict)]
            # Seed the durable-id counter ABOVE every restored id BEFORE building any
            # tab, so a user-opened new tab cannot grab an id a not-yet-swapped
            # placeholder will later reclaim (placeholders restore lazily).
            saved_uids: set[int] = set()
            for _info in restored:
                _u = _info.get('uid')
                if _valid_uid(_u):
                    saved_uids.add(_u)
            if saved_uids:
                self._next_tab_id = max(self._next_tab_id, max(saved_uids) + 1)
            # Drop per-tab files with no live owner (a crash between a tab close and its
            # unlink) -- but ONLY when we actually restored real tabs (a valid uid anchor).
            # A restore that yields NO valid uid must NOT sweep: that covers both a
            # pre-durable-id upgrade (old tab-<n>.log are the user's real scrollback) AND a
            # missing/corrupt session.json (session.load returns [] on a parse failure,
            # which the code treats as recoverable) -- sweeping either would silently
            # DELETE intact scrollback the index just failed to reference.
            if _restore_ok and saved_uids:
                session.purge_orphans(saved_uids)
            # The tab focused last time is restored FIRST (real content), so it -- not
            # tab 0 -- is what shows the instant the window opens (no first-tab flash);
            # it stays current as the placeholders around it swap in their real shells.
            active = session.load_active() if _restore_ok else None
            if not (isinstance(active, int) and 0 <= active < len(restored)):
                active = 0
            self._deferred_restore = []
            if restored:
                for _i, _info in enumerate(restored):
                    if _i == active:
                        self._restore_tab(_info, activate=True, at=_i)
                    else:
                        self._deferred_restore.append(
                            self._add_placeholder_tab(_info, at=_i))
            if self._deferred_restore:
                QTimer.singleShot(0, self._restore_next_deferred)
        if self.tabs.count() == 0:
            self.new_tab()

        # Reopen at the last session's size + maximized state (over the default
        # resize above), before the caller show()s the window.
        self._restore_window_geometry()

        # Enable Terminate only while a program (not just the shell) is running.
        # There is no event for a foreground-pgrp change, so poll cheaply.
        self._fg_poll = QTimer(self)
        self._fg_poll.timeout.connect(self._update_terminate_enabled)
        self._fg_poll.start(400)
        self._update_terminate_enabled()

    # -- tabs, each its own shell over its own pseudo-terminal -----------------
    def _add_tab(self, term, activate=True, at=None, uid=None):
        # Durable tab id: reuse the caller-supplied uid on restore (kept stable across
        # the restart); otherwise mint the next one. A supplied uid already in use (a
        # corrupt/duplicate session.json) falls back to a fresh id, so two live tabs
        # can never share an id or a save file.
        if not _valid_uid(uid) or uid in self._tab_ids.values():
            uid = self._next_tab_id
        self._tab_ids[term] = uid
        self._next_tab_id = max(self._next_tab_id, uid + 1)
        term.zoom_step.connect(self._on_zoom_step)
        term.tab_step.connect(self._on_tab_step)
        term.tab_move.connect(self._on_tab_move)
        term.shell_exited.connect(lambda t=term: self._on_shell_exited(t))
        term.title_changed.connect(
            lambda title, t=term: self._on_tab_title(t, title))
        term.notified.connect(self._on_notify)
        term.cwd_changed.connect(lambda path, t=term: self._on_cwd_changed(t, path))
        term.clipboard_read_requested.connect(
            lambda t=term: self._on_clipboard_read_requested(t))
        term.advise_signal.connect(lambda msg, t=term: self._on_advise(t, msg))
        term.alt_screen_changed.connect(lambda t=term: self._on_alt_screen_changed(t))
        term.freeze_changed.connect(lambda t=term: self._on_freeze_changed(t))
        term.osc_used.connect(lambda key, code, t=term: self._on_osc_used(t, key, code))
        term.escape_suppressed.connect(
            lambda t=term: self._on_escape_suppressed(t))
        term.unreviewed_risk.connect(self._on_unreviewed_risk)
        term.paste_review_requested.connect(
            lambda raw, delay, t=term: self._show_review(t, raw, delay, 'paste'))
        term.copy_review_requested.connect(
            lambda raw, delay, t=term: self._show_review(t, raw, delay, 'copy'))
        term.paste_review_resolved.connect(
            lambda t=term: self._hide_paste_review(t))
        # sanitize_title like every other tab-label source: cwd_basename is a raw
        # filesystem name and could carry bidi/control/homoglyph into the tab bar.
        label = sanitize_title(term.cwd_basename() or '') or 'shell'
        # `at` places a background-restored tab at its saved position around the
        # already-shown active tab, which stays current across the insert (Qt keeps
        # the current WIDGET), so nothing flashes.
        if at is None:
            index = self.tabs.addTab(term, label)
        else:
            index = self.tabs.insertTab(min(at, self.tabs.count()), term, label)
        # Background-restored session tabs are added WITHOUT switching to them: each
        # setCurrentIndex would show that tab for an instant, so a multi-tab restore
        # flashed the view through every tab. Only the foreground tab activates; the
        # rest load quietly behind it (the saved active tab is restored FIRST, so it
        # is what shows immediately -- never tab 0 first).
        if activate:
            self.tabs.setCurrentIndex(index)
        # auto-colour the new tab so it differs from its neighbour, unless one is
        # already set (a restored or user-chosen colour wins). Advance past a
        # palette colour that matches the adjacent tab's actual colour, so the
        # distinction holds even after a neighbour was recoloured or moved.
        if self._auto_tab_colors and term not in self._tab_colors:
            prev = None
            if index > 0:
                prev = self._tab_colors.get(self.tabs.widget(index - 1))
            color = TAB_PALETTE[self._auto_color_idx % len(TAB_PALETTE)]
            for _ in range(len(TAB_PALETTE)):
                color = TAB_PALETTE[self._auto_color_idx % len(TAB_PALETTE)]
                self._auto_color_idx += 1
                if color != prev:
                    break
            self.set_tab_color(index, QColor(color))
        self._renumber_tabs()          # number a tab that got no auto-colour too
        self._sync_chrome_to_tab()
        term.setFocus()
        # A tab added while the window is already shown must START its child now, at the
        # shared content grid: a hidden QTabWidget page receives neither showEvent nor
        # resizeEvent, so a background / -e / deferred-restore tab would otherwise never
        # spawn until the user selected it. At startup (before show) this is skipped;
        # showEvent runs the same sweep once the window has geometry.
        if self.isVisible():
            self._spawn_pending_tabs()
        return index

    def _spawn_pending_tabs(self):
        """Start every tab whose child has not spawned yet, at the shared tab-widget
        content grid. The deferred-spawn design (terminal.py) waits for a tab's first real
        geometry so the PTY is sized before the shell's first prompt; a HIDDEN page never
        gets that event, so a background tab is spawned here instead. All tabs share the
        content area, so the visible tab's grid is the correct size for every one."""
        cur = self.current()
        if not isinstance(cur, SecureTerminal):
            return
        if getattr(cur, '_spawn_pending', False):
            cur._spawn_child(grid=(cur._tui_grid_size() if cur._tui else cur._grid_size()))
        ref = (cur._cols, cur._rows) if cur._cols else None
        if ref is None:
            return                     # geometry not settled yet; a later sweep will catch it
        for i in range(self.tabs.count()):
            term = self.tabs.widget(i)
            if isinstance(term, SecureTerminal) and getattr(term, '_spawn_pending', False):
                term._spawn_child(grid=ref)

    def showEvent(self, event):
        super().showEvent(event)
        # Spawn any deferred tab now that the window has geometry. Deferred to the next
        # event-loop turn so the visible tab has laid out (its own show/resize spawns it)
        # and its grid is the reference for the hidden pages.
        QTimer.singleShot(0, self._spawn_pending_tabs)

    def _make_banner(self, parent):
        """A dismissible, yellowish advisory banner floated as a top overlay over the
        terminal (see the central-widget setup for why it is an overlay, not a layout
        item). Its text is selectable/copyable but lives OUTSIDE any terminal document,
        so it is never mistaken for -- or copied as -- program output."""
        frame = _AdvisoryFrame(parent)
        frame.setObjectName('advisory')
        frame.setVisible(False)
        frame.setStyleSheet(_banner_css(getattr(self, '_default_zoom', 100)))
        row = QHBoxLayout(frame)
        row.setContentsMargins(14, 8, 8, 8)
        row.setSpacing(10)
        row.addWidget(QLabel('\u26a0', frame))          # warning sign
        self._banner_label = QLabel(frame)
        self._banner_label.setWordWrap(True)
        self._banner_label.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse)
        row.addWidget(self._banner_label, 1)
        close = QPushButton('\u2715', frame)            # X
        close.setFixedSize(24, 24)
        close.setCursor(Qt.CursorShape.PointingHandCursor)
        close.setFocusPolicy(Qt.FocusPolicy.NoFocus)    # do not steal the caret
        close.setToolTip('Dismiss')
        close.clicked.connect(self._dismiss_advisory)
        row.addWidget(close)
        return frame

    def _on_advise(self, term, message, kind='tui'):
        """A terminal raised an advisory. It belongs to THAT tab, so remember it
        per-tab (with its kind) and only show the banner while its tab is current --
        otherwise the hint would hang over an unrelated terminal. kind is 'tui' for
        a full-screen hint (auto-dismissed when TUI is enabled), 'osc', or 'frozen'
        (an expanding mode auto-froze the frame on entering TUI)."""
        # The banner slot is one-per-tab, and the 'escape' notice is the most actionable
        # (output is actively being discarded) AND de-duped (it never re-raises), so a
        # lower-priority notice must not overwrite it -- only another 'escape' may. The
        # 'frozen' notice yields to a pending 'osc'/'escape' at its call site
        # (_on_freeze_changed), the freeze being conveyed by the Freeze button + the lamp.
        if kind != 'escape' and self._advisories.get(term, (None,))[0] == 'escape':
            return
        self._advisories[term] = (kind, message)
        if term is self.current():
            self._refresh_banner()

    def _on_osc_used(self, term, key, code):
        """A program used an OSC escape of TYPE `key` (numeric OSC `code`, or -1 when
        unknowable) that pure CLI mode strips.
        Surface a dismissible notice at most once per TYPE per tab, unless notices
        are off globally or for that type. De-duplicating here (not in the terminal)
        means re-enabling a notice re-arms a tab that was never actually shown it."""
        if not self._osc_notice or key in self._osc_notice_off:
            return
        if (term, key) in self._osc_notified:
            return
        # An over-cap unterminated OSC fires BOTH escape_suppressed (first) and this
        # osc_used('osc_other') in one read. The suppression notice is the actionable
        # diagnosis (the program is misbehaving); "an application used an OSC escape --
        # enable it in Global Settings" is a MISdiagnosis there (enabling the
        # feature does not end the discard). So the freeze notice wins: skip clobbering
        # an active 'escape' advisory, and leave this type un-marked so a later, real
        # OSC use in the same tab can still notice.
        if self._advisories.get(term, (None,))[0] == 'escape':
            return
        self._osc_notified.add((term, key))
        desc = osc_code_description(key, code)
        if code >= 0 and desc:
            # Name the code AND say what it does in plain terms (OSC 52 read/write is
            # disambiguated by key), so a non-expert can judge whether to trust the source.
            label = 'OSC ' + str(code) + ': ' + desc
        elif code >= 0:
            # A code we cannot describe accurately: name it by number, never guess.
            label = 'OSC ' + str(code)
        else:
            # Over-cap dropped OSC: the type is unknowable from the truncated head.
            label = 'an escape'
        self._on_advise(term, 'An application used an OSC escape (' + label + '), '
                        'which secure-terminal neutralized. Enable it in TUI mode '
                        'under Settings > Global Settings > OSC escape features if '
                        'you trust the source; turn this notice off (all or per type) '
                        'under Notify on OSC use there.',
                        'osc')

    def _on_escape_suppressed(self, term):
        """A long unterminated / over-long string sequence (OSC/DCS/...) is silently
        suppressing this tab's output. The suppression is SAFE (no escape byte is
        rendered) but looks like a freeze, so surface a dismissible notice at most
        once per tab, so the user knows the program is misbehaving rather than
        staring at a dead terminal. Gated by the escape_limit threshold in the
        terminal, so a 0 (never) setting never reaches here."""
        if term in self._esc_notified:
            return
        self._esc_notified.add(term)
        self._on_advise(term, 'Output is being suppressed: a program emitted an '
                        'over-long or unterminated escape sequence, so the safe CLI '
                        'mode is discarding it (nothing after it can be shown until '
                        'it ends). The program may be misbehaving -- open a new tab '
                        'if this persists.', 'escape')

    def _on_unreviewed_risk(self):
        """Risky text crossed the boundary with review off: light the red review
        lamp and a brief status hint, so the unreviewed crossing is visible."""
        if not self._unreviewed_risk:
            self._unreviewed_risk = True
            self._update_security_indicator()
        self.statusBar().showMessage(
            'Risky text crossed unreviewed (review is off) -- see the red review '
            'lamp; click it for details.', 6000)

    def _dismiss_advisory(self):
        """The X button: clear the current tab's advisory and hide the banner."""
        self._advisories.pop(self.current(), None)
        self._refresh_banner()

    def _clear_advisories(self, kind):
        """Drop every tab's advisory of a given kind (e.g. all 'osc' notices once
        OSC handling is enabled, or the notice is switched off) and refresh."""
        for term in [t for t, entry in self._advisories.items() if entry[0] == kind]:
            self._advisories.pop(term, None)
        self._refresh_banner()

    def _style_banner(self, zoom):
        """Rescale the advisory banner's fonts to `zoom`, so the notice tracks the
        tab zoom through Ctrl+/- and Ctrl+wheel."""
        self._banner.setStyleSheet(_banner_css(zoom))

    def _refresh_banner(self):
        """Show the current tab's pending advisory, or hide the banner if it has
        none. Called on every tab switch so the banner always matches the tab (and
        its font the tab's zoom)."""
        entry = self._advisories.get(self.current())
        if entry:
            self._style_banner(self.current_zoom_percent())
            self._banner_label.setText(entry[1])
            # The full advisory on hover: at high zoom the banner height is clamped so
            # it cannot occlude the terminal (see _position_banner), which can CLIP the
            # wrapped text -- the tooltip keeps the whole security notice readable.
            self._banner_label.setToolTip(entry[1])
            self._banner.setToolTip(entry[1])
            self._banner.setVisible(True)
            self._position_banner()
        else:
            self._banner.setVisible(False)
            # The banner is a true overlay reserving no viewport pixels, so hiding it
            # exposes the terminal row it floated over; repaint that region so the covered
            # content reappears at once, not only on the program's next frame.
            term = self.current()
            if term is not None:
                term.viewport().update()

    def _position_banner(self):
        """Float the advisory overlay across the top of the terminal content area (below
        the tab strip), OVER the terminal output -- a true overlay that reserves NO grid
        pixels, so a full-screen program keeps every row and its bottom line is never
        clipped. Idempotent; re-run on show, window resize and zoom (the wrapped height
        tracks width and font)."""
        banner = getattr(self, '_banner', None)
        if banner is None or not banner.isVisible():
            return
        tabs = self.tabs
        geo = tabs.geometry()                       # in `central` coordinates
        top = geo.top() + tabs.tabBar().height()    # below the tab strip
        width = geo.width()
        # the wrapped label carries heightForWidth; floor at 1 so a degenerate width
        # still yields a positive inset (never a negative one that hides content).
        height = max(1, banner.heightForWidth(width))
        # CLAMP so the zoom-scaled advisory can never occlude the terminal. Its font
        # scales with zoom, so at a high zoom (or a short window) the wrapped banner
        # grows taller than the viewport and the reserved inset blanks the output behind
        # it. Cap it to HALF the content area below the tab strip, so at least half the
        # terminal always shows; the banner clips (it stays dismissible, full text in the
        # tooltip). Without this, "zoom in -> screen goes blank" (the reported bug).
        avail = max(1, geo.bottom() - top)
        height = min(height, max(1, avail // 2))
        banner.setGeometry(geo.left(), top, width, height)
        banner.raise_()

    def _on_tab_step(self, step):
        """Ctrl+PageUp/Down: move to the previous/next tab, wrapping around."""
        count = self.tabs.count()
        if count > 1:
            target = (self.tabs.currentIndex() + step) % count
            # Skip disabled restore placeholders and KEEP walking in `step`'s direction,
            # wrapping, to the next real tab: setTabEnabled(False) only blocks a mouse
            # click, and a single `if enabled` would DEAD-END the switch on a placeholder
            # (e.g. from live 2 of [live,live,live,ph,ph] a PageDown to the ph never
            # wraps round to live 0). At least the current tab is enabled, so this ends.
            for _ in range(count):
                if self.tabs.isTabEnabled(target):
                    self.tabs.setCurrentIndex(target)
                    return
                target = (target + step) % count

    def _on_tab_move(self, step):
        """Ctrl+Shift+PageUp/Down: move the current tab left/right, wrapping."""
        count = self.tabs.count()
        if count > 1:
            i = self.tabs.currentIndex()
            self.tabs.tabBar().moveTab(i, (i + step) % count)

    def _goto_tab(self, index):
        """Alt+1..9: jump straight to a tab by position (Alt+9 = last)."""
        if index == 8 or index >= self.tabs.count():
            index = self.tabs.count() - 1
        # skip a disabled restore placeholder: setCurrentIndex bypasses setTabEnabled(False)
        # (which only blocks a mouse click), which would make a bare QWidget the current tab.
        if 0 <= index < self.tabs.count() and self.tabs.isTabEnabled(index):
            self.tabs.setCurrentIndex(index)

    def _alloc_cgroup(self):
        """Create a fresh per-tab cgroup and return its path, or None when isolation
        is off (fail-open). The name carries this PROCESS's pid as well as a per-tab
        counter, so two instances that share a base -- or a crashed instance's leftover
        cgroup -- never collide on the same directory (create_tab refuses to adopt a
        pre-existing one). Passed as SecureTerminal(cg_path=...): the child joins it at
        fork, so a fork bomb or memory runaway is bounded to that one tab."""
        if self._cg_base is None:
            return None
        name = 'tab-%d-%d' % (os.getpid(), self._cg_seq)
        self._cg_seq += 1
        return resource_isolation.create_tab(self._cg_base, name)

    def new_tab(self, command=None, tui=None):
        # tui=None -> the window default; True/False forces the mode for this tab
        # so New Tab can offer CLI vs TUI at creation.
        if tui is None:
            tui = self._default_tui
        tui = bool(tui)
        # A new tab opens in the ACTIVE tab's current working directory (as konsole/xterm
        # do), not secure-terminal's own launch dir. shell_cwd() reads the child's cwd from
        # /proc (our own child -- trustworthy, not the OSC-7 self-reported path); '' when
        # there is no active terminal or it is unreadable, and _start falls back to the
        # inherited cwd if the dir has vanished.
        active = self.current()
        inherit_cwd = active.shell_cwd() if isinstance(active, SecureTerminal) else ''
        # line_editing goes through the ctor, not apply_line_editing: the ctor forks the
        # child, so only a ctor value reaches the fork in time to pick the matching
        # terminfo entry (secure-terminal vs secure-terminal-noedit).
        term = SecureTerminal(tui=tui, command=command or None,
                              line_editing=self._default_line_editing,
                              cwd=inherit_cwd or None,
                              show_command=True,
                              cg_path=self._alloc_cgroup())
        term.apply_theme(self._default_theme)
        term.apply_zoom(self._default_zoom)
        term.set_font_family(self._default_font_family)
        term.set_font_size(self._default_font_size)
        term.apply_mode(self._default_mode)
        term.apply_colors(self._default_colors)
        term.apply_markings(self._default_markings)
        term.apply_scrollback(self._scrollback)
        term.apply_paste_delay(self._paste_delay)
        term.apply_escape_limit(self._escape_limit)
        term.apply_paste_warn(self._paste_warn)
        term.apply_copy_warn(self._copy_warn)
        term.apply_bell(self._default_bell)
        term.apply_bell_sound(self._default_bell_sound)
        self._connect_bell_tray(term)
        self._apply_osc_defaults(term)
        # a tab born in TUI cannot render Reveal/Detail -- box it so the chip never
        # claims a mode the grid is not in. Silent: no active mode was yanked.
        self._reconcile_tui_freeze(term)
        self._add_tab(term)

    def _osc_locked(self, feat):
        """An OSC feature is admin-locked directly by its own key, or (for the title
        / notify pair) via the legacy allow_title lock."""
        return feat in self._locked or (
            feat in ('osc_title', 'osc_notify') and 'allow_title' in self._locked)

    def _open_launch_tab(self, spec):
        """Open a tab from a parsed launch spec. Besides --title/--tui/--mode/command,
        a tab may override the window defaults for colours, bell and individual OSC
        features. Admin locks still win: a locked setting is NEVER overridable from
        the command line."""
        def _tab(key, default):
            val = spec.get(key)
            return default if val is None or key in self._locked else val

        tui = self._default_tui if (spec.get('tui') is None
                                    or 'tui' in self._locked) else spec['tui']
        # line_editing via the ctor: it must be set before the ctor forks the child,
        # or the shell is handed the wrong terminfo entry (see new_tab).
        _cmd = spec.get('command')
        # An EXPLICIT empty command (over IPC, `_sanitize_tab_spec` only type-checks it)
        # names no program. Fail closed -- open no tab -- exactly as the CLI's `-e ""` /
        # `-- ""` do (SystemExit there), rather than let `command or None` below drop to a
        # LOGIN SHELL: a locked-down launcher must not be bypassed via the socket. An
        # ABSENT command is None (the deliberate 'no command -> shell') and is untouched.
        if (isinstance(_cmd, str) and not _cmd.strip()) or (
                isinstance(_cmd, (list, tuple))
                and (not _cmd or not str(_cmd[0]).strip())):
            return False              # opened NO tab -> caller must not count it
        term = SecureTerminal(tui=tui, command=_cmd or None,
                              line_editing=_tab('line_editing',
                                                self._default_line_editing),
                              show_command=True,
                              cg_path=self._alloc_cgroup())
        term.apply_theme(self._default_theme)
        term.apply_zoom(self._default_zoom)
        term.set_font_family(spec.get('font_family') or self._default_font_family)
        term.set_font_size(spec.get('font_size') or self._default_font_size)
        mode = spec.get('mode')
        if mode not in DISPLAY_MODES or 'unicode_mode' in self._locked:
            mode = self._default_mode
        term.apply_mode(mode)
        term.apply_colors(_tab('colors', self._default_colors))
        term.apply_markings(self._default_markings)
        term.apply_scrollback(self._scrollback)
        term.apply_paste_delay(self._paste_delay)
        term.apply_escape_limit(self._escape_limit)
        term.apply_paste_warn(self._paste_warn)
        term.apply_copy_warn(self._copy_warn)
        bell = self._default_bell
        if spec.get('bell') is not None and 'bell' not in self._locked:
            bell = SecureTerminal._parse_bell(spec['bell'])
        term.apply_bell(bell)
        term.apply_bell_sound(self._default_bell_sound)
        self._connect_bell_tray(term)
        self._apply_osc_defaults(term)
        # per-tab OSC feature overrides: enable each named, valid, unlocked feature.
        valid = {feature[0] for feature in OSC_FEATURES}
        for feat in (spec.get('osc') or []):
            if feat in valid and not self._osc_locked(feat):
                term.apply_osc(feat, True)
        self._reconcile_tui_freeze(term)
        self._add_tab(term)
        # Carry the launch command ON the term (not a side dict) so it dies with the
        # tab automatically -- no cleanup path to keep in sync. Read by --if-absent
        # dedup in _ipc_open.
        term.launch_command = self._normalize_command(spec.get('command'))
        if spec.get('title'):
            # User/IPC-set titles bypass the program-title sanitizer, so sanitize HERE
            # (one choke for every sink: tab text/tooltip, bell notification, OSC-52
            # consent dialog) -- else a bidi/RLO or homoglyph title spoofs those.
            self._user_titles[term] = sanitize_title(spec['title'])
            self._refresh_tab_label(term)
        return True                   # a real tab was added

    # -- single-instance IPC server (owner-only socket) -----------------------
    def start_instance_server(self, group='default'):
        """Claim the group's owner-only socket as this window's PRIMARY (the one
        --reuse and ctl target), if it is free, and return the claim outcome
        ('claimed' | 'peer_owns' | 'failed'). Multiple independent instances
        coexist, so a claim never steals a live peer's socket. See
        _bind_instance_server for the atomic bind; main() uses the same helper to
        claim BEFORE building a window (so a --reuse launch that loses the race
        hands off instead of opening a redundant window)."""
        self._instance_group = group
        server, status = _bind_instance_server(group)
        if server is not None:
            self.adopt_instance_server(server, group)
        return status

    def adopt_instance_server(self, server, group):
        """Take ownership of a pre-bound group-socket server: parent it to this
        window (so closing the window frees the socket for a successor), wire the
        connection handler, and drain any connections that queued between the bind
        and now (newConnection does not replay a connection that arrived before the
        slot was connected)."""
        self._instance_group = group
        self._server = server
        server.setParent(self)
        server.newConnection.connect(self._on_instance_connection)
        while server.hasPendingConnections():
            self._on_instance_connection()

    def _on_instance_connection(self):
        assert self._server is not None   # newConnection only fires on a live server
        conn = self._server.nextPendingConnection()
        if conn is None:
            return
        cid = _ipc_next_conn_id()
        _ipc_trace('accept', cid)
        # Service each connection SYNCHRONOUSLY, here in the newConnection slot: read the
        # framed request with a bounded wait, dispatch, write + flush the reply, then close.
        # We deliberately do NOT connect the readyRead signal. Qt delivering readyRead on a
        # QLocalSocket that is being torn down under a CONCURRENT --reuse burst (claude-rc-session
        # open-all, or overlapping --reuse clients on the group) segfaults inside Qt's C++
        # dispatch (QAbstractSocketPrivate::canReadNotification) -- a use-after-free BEFORE any
        # Python slot runs (crash.log 2026-10-02: SIGSEGV in on_ready; reproduced by the burst
        # E2E in test_instances). A synchronous read goes straight to the socket fd and never
        # enters that async readyRead-notifier path, so the UAF site is gone. newConnection is
        # delivered one connection at a time, so each is fully served and closed in turn.
        try:
            self._serve_instance_request(conn, cid)
        finally:
            _ipc_trace('finish', cid)
            # abort() closes + frees the socket synchronously (the reply, if any, was already
            # flushed inside _serve_instance_request); deleteLater reaps the QObject on the
            # next event-loop turn.
            conn.abort()
            conn.deleteLater()

    def _serve_instance_request(self, conn, cid):
        """Read one framed request off an accepted single-instance socket (bounded by
        _IPC_SERVE_TIMEOUT), dispatch it, and write the reply. Synchronous, with no readyRead
        signal (see _on_instance_connection for the use-after-free this avoids). A bare
        liveness probe (socket_is_live connects, sends nothing, then closes) delivers no full
        frame and is dropped with no reply."""
        framer = ipc.Framer()
        deadline = time.monotonic() + _IPC_SERVE_TIMEOUT
        payload = None
        while True:
            try:
                payload = framer.feed(bytes(conn.readAll()))
            except ValueError:
                return                      # malformed frame -> drop, no reply
            if payload is not None:
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return                      # no full frame within the budget -> drop
            _ipc_trace('wait-read', cid)
            # Bounded wait for more bytes. False = timeout OR the peer closed with no full
            # frame (a bare liveness probe) -> drop. waitForReadyRead reads this socket's fd
            # directly; it does NOT emit the readyRead signal whose teardown dispatch segfaults.
            if not conn.waitForReadyRead(int(remaining * 1000)):
                return
        _ipc_trace('dispatch-start', cid)
        reply = self._dispatch_request(payload)
        _ipc_trace('dispatch-end', cid)
        conn.write(ipc.frame(json.dumps(reply).encode('utf-8')))
        conn.flush()
        # Flush the reply to the kernel before the caller abort()s the socket (abort discards
        # unsent data). Bounded (reply delivery is best-effort): if a client stops reading, its
        # reply for an already-applied open is lost and it may retry -- open-all passes
        # --if-absent, which dedups the retry. The old async design was equally best-effort here.
        conn.waitForBytesWritten(int(_IPC_SERVE_TIMEOUT * 1000))
        _ipc_trace('replied', cid)

    def _dispatch_request(self, payload):
        """Handle one IPC request; return a reply dict. Every request is same-UID
        (owner-only socket) but is still type-validated. Only 'open'/'ping' are
        handled here; remote-control ops are added (and gated) separately."""
        try:
            request = json.loads(payload.decode('utf-8'))
        # RecursionError: json.loads raises it (a RuntimeError subclass, NOT ValueError) on
        # deeply-nested input; uncaught it escapes this same-UID Qt readyRead slot and aborts
        # the whole instance (SIGABRT), a control-socket DoS. Treat it as a malformed request.
        except (ValueError, UnicodeDecodeError, RecursionError):
            return {'ok': False, 'error': 'malformed request'}
        if not isinstance(request, dict):
            return {'ok': False, 'error': 'malformed request'}
        op = request.get('op')
        # 'open'/'ping' are the single-instance mechanism, always allowed. The
        # remote-control ops (ctl-*) are the inject/list surface and are refused
        # unless an admin enabled remote_control in a privileged directory.
        if op == 'ping':
            return {'ok': True, 'pid': os.getpid()}
        if op == 'open':
            return self._ipc_open(request)
        if isinstance(op, str) and op.startswith('ctl-'):
            if not self._remote_control:
                return {'ok': False, 'error': 'remote control is disabled; an '
                        'administrator must set remote_control=true in '
                        '/etc/secure-terminal.d'}
            return self._ipc_ctl(op, request)
        return {'ok': False, 'error': 'unknown op: %r' % (op,)}

    def _find_tab(self, match):
        """Resolve a `ctl --tab` matcher ('id:N', 'title:NAME', or a bare title)
        to a terminal, or None. The first title match wins."""
        if not isinstance(match, str):
            return None
        kind, sep, value = match.partition(':')
        # Only 'id:' / 'title:' are matcher prefixes; anything else (including a
        # bare title that itself contains a colon, e.g. 'prod:server' or a
        # 'host:port') is a bare title, matched whole. An explicit 'title:' prefix
        # still forces title mode for a title that starts with 'id:'.
        if not sep or kind not in ('id', 'title'):
            kind, value = 'title', match
        for term, tid in self._tab_ids.items():
            index = self.tabs.indexOf(term)
            if index < 0:
                continue
            if kind == 'id' and str(tid) == value:
                return term
            if kind == 'title' and self.tabs.tabText(index) == value:
                return term
        return None

    def _ipc_ctl(self, op, request):
        if op == 'ctl-ls':
            tabs = []
            for term, tid in sorted(self._tab_ids.items(), key=lambda kv: kv[1]):
                index = self.tabs.indexOf(term)
                if index < 0:
                    continue
                tabs.append({'id': tid, 'title': self.tabs.tabText(index),
                             'mode': term.current_mode(),
                             'tui': term.tui_active()})
            return {'ok': True, 'tabs': tabs}
        if op in ('ctl-send-text', 'ctl-set-tab-title', 'ctl-dump-tab',
                  'ctl-dump-state', 'ctl-zoom'):
            term = self._find_tab(request.get('tab'))
            if term is None:
                return {'ok': False, 'error': 'no tab matched %r'
                        % (request.get('tab'),)}
            if op == 'ctl-zoom':
                # Live font-zoom of a tab (no restart): in/out step by ZOOM_STEP,
                # reset -> 100, or an explicit percent, clamped to ZOOM_MIN..ZOOM_MAX.
                if 'zoom' in self._locked:
                    return {'ok': False, 'error': 'zoom is admin-locked'}
                level = request.get('level')
                cur = term.current_zoom()
                if level == 'in':
                    target = cur + ZOOM_STEP
                elif level == 'out':
                    target = cur - ZOOM_STEP
                elif level == 'reset':
                    target = 100
                else:
                    try:
                        target = int(level)
                    except (TypeError, ValueError, OverflowError):
                        # OverflowError: `level` is raw JSON off the ctl socket, so a
                        # number like 1e400 arrives as float('inf') and int(inf) raises
                        # OverflowError -- uncaught it escapes into the Qt loop and aborts.
                        return {'ok': False,
                                'error': 'zoom level must be in|out|reset|<percent>'}
                target = max(ZOOM_MIN, min(ZOOM_MAX, target))
                # Apply to the TARGET tab; when it is the current tab, route through
                # set_zoom so the toolbar zoom box + persisted default track it too.
                if term is self.current():
                    self.set_zoom(target)
                else:
                    term.apply_zoom(target)
                return {'ok': True, 'zoom': term.current_zoom()}
            if op == 'ctl-send-text':
                text = request.get('text')
                if not isinstance(text, str):
                    return {'ok': False, 'error': 'text must be a string'}
                submit = request.get('submit', False)
                if not isinstance(submit, bool):
                    return {'ok': False, 'error': 'submit must be a boolean'}
                # Route through the terminal's ctl guard: a single-line payload is
                # sanitized and left waiting at the prompt (trailing submit stripped);
                # a MULTILINE payload whose embedded newline would auto-run a hidden
                # command is REFUSED, mirroring the GUI's forced multiline-paste review
                # (a bracketed-paste TUI child, which buffers it inert, is exempt).
                # submit=true runs the single delivered line -- an explicit choice on
                # this admin-gated, owner-only surface, whose purpose is to drive.
                err = term.ctl_send_text(text, submit=submit)
                if err:
                    return {'ok': False, 'error': err}
                return {'ok': True}
            if op == 'ctl-dump-tab':
                # read back the tab's CURRENT rendered text (already sanitized --
                # it is exactly what is on screen), for drive-and-assert E2E tests.
                text = term.toPlainText()
                lines = request.get('lines')
                # not a bool: bool is an int subclass, so a request with lines=true would
                # else slice as lines=1 instead of being ignored.
                if isinstance(lines, int) and not isinstance(lines, bool) and lines >= 0:
                    # Slice by an explicit START index: parts[-lines:] is the WHOLE list for
                    # lines==0 (negative-zero slice), which would dump everything instead of the
                    # zero asked for. Clamp the start at 0 so lines > available returns ALL lines
                    # (a negative start would instead return only the last `lines % len`).
                    parts = text.split('\n')
                    text = '\n'.join(parts[max(0, len(parts) - lines):])
                return {'ok': True, 'text': _fit_dump_reply(text)}
            if op == 'ctl-dump-state':
                # A deterministic, full-grid, per-cell state dump (modes, cursor, pen,
                # alt-screen, mouse modes) -- richer than dump-tab's rendered text, for
                # debugging and state-leak regression tests. text | json.
                fmt = request.get('format', 'text')
                if fmt not in ('text', 'json'):
                    return {'ok': False,
                            'error': "format must be 'text' or 'json'"}
                if fmt == 'json':
                    # Bound the JSON at the SNAPSHOT level (drop whole rows / truncate the
                    # document) so it stays VALID JSON, never a byte-sliced fragment that
                    # reports ok:true but fails a consumer's json.load. Half the frame is a
                    # safe budget: the reply's JSON-string envelope at most doubles it (only
                    # " \ and newline expand), so 2 * (MAX/2) stays under the frame cap.
                    text = term.dump_state('json', max_bytes=ipc._MAX_REQUEST // 2)
                else:
                    text = _fit_dump_reply(term.dump_state('text'))
                return {'ok': True, 'text': text}
            title = request.get('title')
            if not isinstance(title, str):
                return {'ok': False, 'error': 'title must be a string'}
            self._user_titles[term] = sanitize_title(title)   # ctl surface: strip bidi/homoglyph
            self._refresh_tab_label(term)
            return {'ok': True}
        return {'ok': False, 'error': 'unknown ctl op: %r' % (op,)}

    @staticmethod
    def _normalize_command(command):
        """Canonical, comparable form of a launch command for --if-absent dedup: a
        -e STRING and its shell-split argv compare equal. None (a plain shell tab)
        is never a dedup key -- two shells are distinct tabs."""
        if isinstance(command, str):
            try:
                return tuple(shlex.split(command))
            except ValueError:
                return (command,)
        if isinstance(command, (list, tuple)):
            # str() each element (as the terminal.py exec path does) so the key is
            # ALWAYS hashable -- an IPC command list may carry a non-str/unhashable
            # element, and a raw tuple of it would crash the set op in _ipc_open.
            return tuple(str(part) for part in command)
        return None

    def _live_commands(self):
        """Map of {normalized launch command -> its tab} for the window's current tabs (skips a
        None key). Includes a tab that reverted to a login shell but KEEPS its launch_command (its
        program exited): _ipc_open reuses that tab (relaunch_command) rather than deduping against a
        dead shell or opening a duplicate. The term is the value so _ipc_open can act on it."""
        by_key: dict = {}
        for term in self._tab_ids:
            if self.tabs.indexOf(term) < 0:
                continue                    # a stale key not in the bar
            key = getattr(term, 'launch_command', None)
            if key is None:
                continue
            existing = by_key.get(key)
            # Duplicate command in two tabs: prefer the one still RUNNING it (its _command is set)
            # over a reverted-to-shell one, so _ipc_open dedups against the LIVE instance (skip),
            # never relaunches a reverted duplicate while another tab already runs the command.
            if existing is None or getattr(existing, '_command', None) is None:
                by_key[key] = term
        return by_key

    def _ipc_open(self, request):
        # Only a --reuse handoff reaches here (an 'open' request). --reuse always
        # asks for a new tab, so a bare reuse (no tab specs) opens a fresh default
        # tab -- 1 tab becomes 2 -- rather than only raising the existing window.
        # With if_absent, a spec whose command already runs in a tab is skipped, so
        # a repeated batch is idempotent (this is what claude-rc-session open-all
        # relies on): opened==0 with skipped>0 must NOT fall through to new_tab().
        tabs = request.get('tabs')
        if isinstance(tabs, list) and len(tabs) > _MAX_OPEN_TABS:
            # A frame opening more tabs than any real handoff needs is a runaway (a
            # 1 MiB frame holds ~58k tiny specs -> fd/memory exhaustion). Refuse the
            # whole frame rather than open a flood.
            return {'ok': False,
                    'error': 'too many tabs requested (max %d)' % _MAX_OPEN_TABS}
        # Strict type check, matching the other IPC fields (submit, lines): a bool-as-int
        # or a "false" STRING must be rejected, not truthy-coerced into the wrong dedup mode.
        if_absent = request.get('if_absent', False)
        if not isinstance(if_absent, bool):
            return {'ok': False, 'error': 'if_absent must be a boolean'}
        present = self._live_commands() if if_absent else {}
        opened = skipped = reattached = 0
        for spec in (tabs if isinstance(tabs, list) else []):
            if not isinstance(spec, dict):
                continue
            spec = _sanitize_tab_spec(spec)
            if if_absent:
                key = self._normalize_command(spec.get('command'))
                if key is not None and key in present:
                    term = present[key]
                    # A tab with this launch command already exists. If it reverted to a login shell
                    # (its program exited -- term._command is None), RE-RUN the command in it so a
                    # reopen reuses the tab (relaunch_command) instead of leaving a dead shell. A tab
                    # still RUNNING the command is left as-is (skip). A None value is a same-batch
                    # placeholder (a duplicate spec), also just skipped.
                    if (term is not None and getattr(term, '_command', None) is None
                            and term.relaunch_command()):
                        reattached += 1
                    else:
                        skipped += 1
                    continue
                if key is not None:
                    present[key] = None     # also dedup within this one batch
            if self._open_launch_tab(spec):
                opened += 1                 # count ONLY a tab that was actually created
        if opened == 0 and skipped == 0 and reattached == 0:
            self.new_tab()                  # a bare reuse (or an all-declined batch): a tab
        self.show()
        # Raise/activate on a CLEAN event-loop turn, NOT synchronously here. _ipc_open runs
        # inside the synchronous single-instance dispatch (_serve_instance_request), and
        # raise_()/activateWindow() pump the platform event loop (a window-activation
        # roundtrip). Pumping mid-serve could re-enter connection handling for a CONCURRENT
        # --reuse client and surface the window before the reply is even framed; deferring the
        # only event-pumping step keeps the dispatch non-reentrant -- the reply is written and
        # the socket closed first, the window surfaces one turn later. show() on the
        # already-visible primary is a no-op, so callers reading isVisible() are unaffected.
        QTimer.singleShot(0, self._raise_activate)
        return {'ok': True, 'opened': opened, 'skipped': skipped, 'reattached': reattached}

    def _raise_activate(self):
        """Bring the window to the front. Deferred from _ipc_open via singleShot so the
        activation roundtrip's event pump cannot re-enter a live IPC dispatch (see _ipc_open)."""
        self.raise_()
        self.activateWindow()

    def _add_placeholder_tab(self, info, at):
        """Insert a lightweight placeholder page for a not-yet-restored session tab,
        carrying its saved label, so the whole tab bar is drawn at once instead of
        growing one tab at a time. _swap_placeholder replaces it with the real shell
        + scrollback lazily. A bare QWidget (no pty, no signals) holds the position
        and renders instantly."""
        ph = QWidget()
        self._pending_restore[ph] = info
        # Label the placeholder like its real tab will be: the saved user name, else
        # the saved cwd's basename (what cwd_basename() shows), else "shell" -- so the
        # label does not visibly change when the real shell swaps in.
        name = info.get('name')
        cwd = info.get('cwd')
        # isinstance, not a bare truth test: a crafted/hand-edited session with a
        # non-string name (a JSON array/object/number) would else become the tab
        # label and crash insertTab at startup -- an unrecoverable restore crash.
        # sanitize_title too (empty -> fall through): the placeholder shows this label
        # in the tab bar BEFORE the real tab swaps in, so a crafted session name must not
        # flash control/bidi/homoglyph there either.
        safe_name = sanitize_title(name) if isinstance(name, str) else ''
        if safe_name:
            label = safe_name
        elif isinstance(cwd, str) and cwd:
            base = '~' if cwd == os.path.expanduser('~') \
                else (os.path.basename(cwd.rstrip('/')) or '/')
            label = sanitize_title(base) or 'shell'   # raw fs name -> neutralize bidi/control
        else:
            label = 'shell'
        index = self.tabs.insertTab(min(at, self.tabs.count()), ph, label)
        # Not selectable until its shell swaps in: a user click must never make a
        # placeholder the current tab, or the many current()-based actions (copy,
        # paste, zoom, per-tab settings) would call a SecureTerminal method on a bare
        # QWidget and crash. The real tab inserted by _swap_placeholder is enabled.
        self.tabs.setTabEnabled(index, False)
        self._renumber_tabs()
        return ph

    def _swap_placeholder(self, ph):
        """Replace a restore placeholder with its real tab (shell + scrollback) at
        the same bar position, keeping the active tab current and unflashed. Removing
        or inserting a tab BELOW the active one shifts the current INDEX (the active
        widget is unchanged), which would emit a spurious currentChanged and flash the
        view -- so block the tab signals across the swap and restore the current tab."""
        info = self._pending_restore.pop(ph, None)
        idx = self.tabs.indexOf(ph)
        if info is None or idx < 0:
            return
        current = self.tabs.currentWidget()
        blocked = self.tabs.blockSignals(True)
        try:
            self.tabs.removeTab(idx)
            ph.deleteLater()
            self._restore_tab(info, activate=False, at=idx)
            if current is not None:
                ci = self.tabs.indexOf(current)
                if ci >= 0:
                    self.tabs.setCurrentIndex(ci)
        finally:
            self.tabs.blockSignals(blocked)

    def _restore_next_deferred(self):
        """Swap one more placeholder for its real tab, then yield to the event loop
        before the next -- so a large session's shells and scrollback fill in
        progressively behind the already-drawn bar, never before the first paint.
        Any remainder is finished in closeEvent so no tab is dropped from the save."""
        if not self._deferred_restore:
            return
        self._swap_placeholder(self._deferred_restore.pop(0))
        if self._deferred_restore:
            QTimer.singleShot(0, self._restore_next_deferred)

    def _restore_tab(self, info, activate=True, at=None):
        """Recreate a tab from saved session state: its settings, name, colour
        and scrollback history, under a fresh shell. `activate` False adds it as a
        background tab (a deferred multi-tab restore, so the view does not flash)."""
        history = info.get('text') if isinstance(info.get('text'), str) else ''
        cwd = info.get('cwd')
        # Admin locks win over whatever the saved session carried, exactly as they
        # do for a freshly-opened tab and for OSC/bell below: a session saved
        # BEFORE a lock was applied must not reopen bypassing it. For every locked
        # per-tab setting use the admin default, else the saved value.
        def _locked(key, saved, default):
            return default if key in self._locked else saved

        def _saved_bool(value, default):
            # A saved flag is honored only when it is a REAL bool. A tampered
            # session.json value like "false"/"off"/0 would coerce truthy through
            # bool() and fail OPEN (re-enabling a feature the user disabled).
            return value if isinstance(value, bool) else default

        def _saved_int(value, default):
            # A saved int (zoom/font_size/scrollback) falls back on a corrupt or
            # hand-edited session.json rather than crash the restore at startup: a
            # non-numeric value raises TypeError/ValueError, and a JSON number like
            # 1e400 arrives as float('inf') whose int() raises OverflowError -- the
            # same class guarded for ctl-zoom. (ai-review)
            try:
                return int(value)
            except (TypeError, ValueError, OverflowError):
                return default
        mode = info.get('mode')
        mode = mode if mode in DISPLAY_MODES else self._default_mode
        # pass the saved display settings to the ctor so the restored scrollback is
        # rendered ONCE in its final mode/colours/markings -- constructing in the
        # default then apply_*-ing the saved values re-rendered the whole history up
        # to three times, flickering the mode and jumping the scrollbar (#78).
        theme = info.get('theme')
        # THEMES is a dict, so an unhashable saved value (a JSON array/object) would
        # raise TypeError on the membership test -- guard the type first, like mode
        # (a tuple) tolerates any type. A non-theme string falls back to the default.
        theme = theme if isinstance(theme, str) and theme in THEMES else self._default_theme
        theme = _locked('theme', theme, self._default_theme)
        term = SecureTerminal(
            tui=_locked('tui', _saved_bool(info.get('tui'), False), self._default_tui),
            history=history,
            cwd=cwd if isinstance(cwd, str) and cwd else None,
            mode=_locked('unicode_mode', mode, self._default_mode),
            colors=_locked('colors',
                           _saved_bool(info.get('colors', self._default_colors),
                                       self._default_colors),
                           self._default_colors),
            line_editing=_locked('line_editing',
                                 info.get('line_editing')
                                 if info.get('line_editing') in LINE_EDITING_MODES
                                 else self._default_line_editing,
                                 self._default_line_editing),
            markings=_locked('colored_markings',
                             _saved_bool(info.get('markings', self._default_markings),
                                         self._default_markings),
                             self._default_markings),
            theme=theme,
            cg_path=self._alloc_cgroup())
        term.apply_theme(theme)          # idempotent (ctor set it): no re-render
        # Clamp to the app's supported ZOOM_MIN..ZOOM_MAX BEFORE applying, like config
        # load / ctl-zoom / set_zoom -- session.json is untrusted, and apply_zoom's own
        # internal clamp is a wider [10, 1000] that would restore below the 25% minimum and
        # desync the toolbar zoom spinbox (which clamps its display to ZOOM_MIN).
        zoom = _saved_int(info.get('zoom'), self._default_zoom)
        zoom = max(ZOOM_MIN, min(ZOOM_MAX, zoom))
        term.apply_zoom(_locked('zoom', zoom, self._default_zoom))
        # font_family comes from the session JSON, like zoom/font_size/scrollback, so
        # a corrupt or hand-edited record must fall back to the default rather than
        # crash the restore: a non-str family hits .strip() (AttributeError), guarded
        # here; the numeric fields fall back via _saved_int. (ai-review)
        font_family = info.get('font_family')
        if not isinstance(font_family, str) or not font_family:
            font_family = self._default_font_family
        term.set_font_family(_locked('font_family', font_family,
                                     self._default_font_family))
        font_size = _saved_int(info.get('font_size'), self._default_font_size)
        term.set_font_size(_locked('font_size', font_size, self._default_font_size))
        scrollback = _saved_int(info.get('scrollback'), self._scrollback)
        # an in-range custom scrollback is honoured (restore is not menu-restricted like the
        # config load), but a value outside Qt's C int32 (e.g. 99999999999) survives int()
        # then overflows apply_scrollback -> setMaximumBlockCount and crashes the restore --
        # fall back to the default for those. (ai-review)
        if not -2147483648 <= scrollback <= 2147483647:
            scrollback = self._scrollback
        term.apply_scrollback(_locked('scrollback', scrollback, self._scrollback))
        term.apply_paste_delay(self._paste_delay)
        term.apply_escape_limit(self._escape_limit)
        term.apply_paste_warn(self._paste_warn)
        term.apply_copy_warn(self._copy_warn)
        # restore the full per-feature OSC map when present; fall back to the legacy
        # allow_title boolean for sessions saved before the granular controls (which
        # collapsed hyperlink/clipboard/colour/cwd/iTerm2 into title+notify).
        osc_state = info.get('osc')
        if isinstance(osc_state, dict):
            for _f in OSC_FEATURES:
                locked = _f[0] in self._locked or (
                    _f[0] in ('osc_title', 'osc_notify') and 'allow_title' in self._locked)
                # _saved_bool, not bool(): a tampered session.json value like "off" /
                # "false" / 0 would coerce truthy through bool() and fail OPEN --
                # re-enabling a risk='high' OSC feature (OSC-52 clipboard) the saved
                # value says is disabled. A non-bool falls back to the feature's own
                # secure default, exactly as the locked branch and the legacy field do.
                # get() with NO default: an absent key (a session saved before this
                # feature existed) yields None -> non-bool -> the feature's default,
                # NOT a forced False. get(key, False) would hand _saved_bool a real
                # bool for an absent key, pinning it off even where the default is on.
                term.apply_osc(_f[0], self._osc_defaults.get(_f[0], False) if locked
                               else _saved_bool(osc_state.get(_f[0]),
                                                self._osc_defaults.get(_f[0], False)))
        else:
            # a legacy session carries only the allow_title bool, which maps to
            # osc_title + osc_notify. Honour a lock on EITHER granular key OR on
            # allow_title, exactly as the granular branch above does, so a legacy
            # record cannot re-enable a locked title/notify capability on restore.
            # (Other OSC features are absent from a legacy record and keep their
            # constructor defaults, as before.)
            legacy_title = _saved_bool(info.get('allow_title'), False)
            for key in ('osc_title', 'osc_notify'):
                locked = key in self._locked or 'allow_title' in self._locked
                term.apply_osc(key, self._osc_defaults.get(key, False)
                               if locked else legacy_title)
        # Seed the global 'always allow clipboard READ (no prompt)' default, exactly as
        # _apply_osc_defaults does for new tabs -- a restored tab that omitted it reverted
        # to per-request prompting, silently dropping the persisted preference. This is the
        # no-prompt policy, NOT the osc_clipboard_read capability (handled per-key above);
        # self._osc_clipboard_read_always already reflects any lock (set_clipboard_read_always
        # early-returns when locked, so config's value stands).
        term.set_clipboard_read_always(self._osc_clipboard_read_always)
        # an admin-locked bell must win over whatever the saved session carried
        term.apply_bell(self._default_bell if 'bell' in self._locked
                        else info.get('bell', self._default_bell))
        term.apply_bell_sound(self._default_bell_sound)
        self._connect_bell_tray(term)
        # a restored TUI tab in an expanding mode (State/Reveal/Detail) cannot fit its
        # badges in the grid, so freeze it -- matching a live entry into TUI. Silent on
        # restore (the banner is driven by freeze_changed only for interactive toggles).
        self._reconcile_tui_freeze(term)
        index = self._add_tab(term, activate=activate, at=at, uid=info.get('uid'))
        name = info.get('name')
        if isinstance(name, str) and name:
            self._user_titles[term] = sanitize_title(name)   # restored session: untrusted file
        color = info.get('color')
        if isinstance(color, str) and color:
            self.set_tab_color(index, QColor(color))
        self._refresh_tab_label(term)

    def new_tab_running(self):
        command, ok = QInputDialog.getText(
            self, 'New Tab Running', 'Command (e.g. ssh host, tmux, claude):')
        if ok and command.strip():
            self.new_tab(command.strip())

    def close_tab(self, index):
        term = self.tabs.widget(index)
        if term is None:
            return
        if not isinstance(term, SecureTerminal):
            # a restore placeholder: no shell to confirm or shut down -- drop it from
            # both pending collections and any name/colour keyed to it, remove the bar
            # entry, and close the window if it was the last tab (as the real path does).
            info = self._pending_restore.pop(term, None)
            # Closing a not-yet-swapped restored tab discards it for good -> remove its
            # app-managed files (scratch exports + restore log), like the real path.
            # Guard on the id NOT being owned by ANOTHER tab: a duplicate saved id (a
            # crafted/corrupt session.json) can leave this placeholder carrying an id a
            # live tab OR another still-pending placeholder also holds -- purging it then
            # would delete that other tab's files. A placeholder never went through
            # _add_tab's dedup, so check both the live ids and the remaining placeholders.
            if isinstance(info, dict) and _valid_uid(info.get('uid')):
                _other_uids = {i.get('uid') for i in self._pending_restore.values()
                               if isinstance(i, dict)}
                if (info['uid'] not in self._tab_ids.values()
                        and info['uid'] not in _other_uids):
                    session.purge_tab_files(info['uid'])
            if term in self._deferred_restore:
                self._deferred_restore.remove(term)
            self._user_titles.pop(term, None)
            self._tab_colors.pop(term, None)
            self.tabs.removeTab(index)
            term.deleteLater()
            self._renumber_tabs()
            if self.tabs.count() == 0:
                self.close()
            return
        # Reentrancy guard: _confirm_running_close spins a NESTED modal loop, during which
        # _on_shell_exited (the program exiting, driven by the pty notifier) or a second
        # tabCloseRequested for THIS term can re-enter close_tab. Both invocations would
        # then run shutdown()+removeTab()+deleteLater() on the same term, and the second
        # deleteLater frees an already-freed C++ object -> crash. Skip a term already
        # mid-close; clear the mark however this exits.
        if term in self._closing_tabs:
            return
        self._closing_tabs.add(term)
        try:
            if not self._confirm_running_close(
                    'Close tab?',
                    'A program is still running in this tab. Close it anyway?',
                    [term]):
                # Cancel. But the shell may have EXITED while the dialog was up: its
                # _on_shell_exited -> restart/close was swallowed by the _closing_tabs
                # guard above, so a plain return would strand a tab with a dead child.
                if term not in self._shell_exited_pending:
                    return                            # still running -> honour the cancel
                # The program exited during the modal. Honour the SAME disposition as a
                # normal exit: a -- PROGRAM tab drops to a fresh shell (the deferred
                # restart), never closing on a cancel; a login-shell tab falls through
                # and closes (its dead child cannot stay).
                self._shell_exited_pending.discard(term)
                if term.restart_as_shell():
                    # Keep launch_command (see _on_shell_exited): a reopen reuses this reverted tab.
                    self._update_terminate_enabled()
                    return
            # If this tab holds a paste/copy review, hide the bar first -- otherwise it
            # keeps the about-to-be-destroyed terminal and its buttons would dispatch
            # onto a deleted C++ object (RuntimeError). F2.
            if self._review_bar.reviewed_term() is term:
                self._review_bar.hide_review()
            term.shutdown()
            self._user_titles.pop(term, None)
            self._prog_titles.pop(term, None)
            self._osc_cwd.pop(term, None)
            self._tab_colors.pop(term, None)
            self._advisories.pop(term, None)
            self._osc_notified = {p for p in self._osc_notified if p[0] is not term}
            self._esc_notified.discard(term)
            uid = self._tab_ids.pop(term, None)
            # A user-initiated single-tab close discards this tab for good -> remove its
            # app-managed files (scratch exports + restore log). NOT reached on app quit,
            # which saves the logs for restore (that path is closeEvent, not close_tab).
            if _valid_uid(uid):
                session.purge_tab_files(uid)
            # Re-resolve the index: closing ANOTHER tab during the modal shifts indices,
            # so the `index` captured at entry may now point at a different tab.
            index = self.tabs.indexOf(term)
            if index != -1:
                self.tabs.removeTab(index)
            term.deleteLater()
            self._renumber_tabs()          # numbers shift left after a close
            if self.tabs.count() == 0:
                self.close()
        finally:
            self._closing_tabs.discard(term)
            self._shell_exited_pending.discard(term)

    def _on_shell_exited(self, term):
        index = self.tabs.indexOf(term)
        if index == -1:
            return
        if term in self._closing_tabs:
            # A close-confirm modal is up for THIS term and its shell just exited, so the
            # "still running?" question is moot. close_tab's reentrancy guard swallows this
            # re-entrant close, so record it; on Cancel close_tab then applies the exit
            # disposition (a -- PROGRAM tab restarts to a shell, a login shell closes)
            # rather than stranding a dead child.
            self._shell_exited_pending.add(term)
            return
        # A tab launched to run a specific program (-- PROGRAM) drops to a fresh login
        # shell when that program exits, rather than closing -- so a finished program
        # (a session, an ssh, an editor) leaves a usable prompt. restart_as_shell()
        # no-ops (returns False) for a plain login-shell tab, which still closes on
        # `exit`, as a real terminal does.
        if term.restart_as_shell():
            # The tab reverted to a login shell but KEEPS its launch_command: a repeated --if-absent
            # for the same command REUSES this tab (relaunch_command, via _ipc_open) instead of
            # opening a duplicate, and the tooltip shows the command as "... (exited)".
            self._update_terminate_enabled()   # _command is now None; refresh chrome/label
            return
        self.close_tab(index)

    # -- tab label: user name + program title kept separately -----------------
    def _tab_is_live(self, term):
        """True if `term` is still one of our tab widgets. A function that holds a term
        across a MODAL (rename/save dialog) must re-check this after it returns: the
        tab's shell can exit during the modal, whose _on_shell_exited -> close_tab
        deleteLater()s the term, and any later method call on that freed C++ object
        (indexOf, transcript_text, ...) RuntimeErrors. Compares by IDENTITY, which never
        enters C++, so it is safe to call even on an already-deleted term."""
        return any(self.tabs.widget(i) is term for i in range(self.tabs.count()))

    # 5 quick tab colours, single-sourced by the double-click dialog AND the context menu.
    _TAB_COLOR_PRESETS = (('Red', '#d83933'), ('Green', '#1f8a54'),
                          ('Blue', '#3b82f6'), ('Yellow', '#e5a50a'),
                          ('Purple', '#8b5cf6'))

    def rename_tab(self, index):
        # Double-click a tab (or context 'Rename...'): a combined RENAME + tab-COLOUR dialog.
        if index < 0:
            return
        term = self.tabs.widget(index)
        # A not-yet-restored session placeholder is a bare QWidget; setTabEnabled(False)
        # blocks it becoming current but NOT tabBarDoubleClicked, so a double-click here
        # would reach _refresh_tab_label -> term.cwd_basename() (no such method) and the
        # uncaught AttributeError in a Qt slot aborts the whole window. Guard like every
        # other placeholder-aware path.
        if not isinstance(term, SecureTerminal):
            return
        current = self._user_titles.get(term, '')
        # Prefill the current effective label: the user title, or the cwd basename when none.
        prefill = current or self.tabs.tabText(index)
        dlg = _TabEditDialog(self, prefill,
                             self._tab_colors.get(term), self._TAB_COLOR_PRESETS)
        _select_labels(dlg, self._ui_scale)   # enlargeable chrome, like every other dialog
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        # The tab's shell may have exited during the modal, deleting term; a stale
        # _refresh_tab_label(term) / indexOf() would touch a freed C++ object and crash.
        if not self._tab_is_live(term):
            return
        name = dlg.tab_name().strip()
        # Record a USER title ONLY when the name was actually changed. Accepting the prefilled
        # cwd default unchanged -- e.g. to set only the colour -- must NOT freeze that basename
        # into a user title (it would then stop tracking the directory). A user name takes
        # precedence over a program-set title and survives a later program title.
        if name != prefill:
            self._user_titles[term] = sanitize_title(name)   # ASCII-only
            self._refresh_tab_label(term)
        # colour incl. "No colour" (None -> set_tab_color clears it)
        self.set_tab_color(self.tabs.indexOf(term), dlg.tab_colour())

    def _default_transcript_path(self, term):
        """This TAB's on-save transcript file path (the state dir is the one place
        AppArmor permits writes). Keyed by the tab's durable id so tabs never clobber
        each other; the same path is named by copy_transcript_path (which writes it)
        and the tab tooltip (which shows it). None when the term has no id yet
        (unregistered, or transiently mid-close/-swap): the tooltip builds this in a Qt
        slot, where an uncaught KeyError would abort() the whole process, so it must NOT
        raise -- the caller's add() drops a None line."""
        uid = self._tab_ids.get(term)
        return session.tab_file('transcript', uid) if uid is not None else None

    def _default_state_dump_path(self, term):
        """This tab's on-save STATE DUMP file path. Unlike the plain screen/transcript
        (lossless text, NO cell attributes), this file carries the full grid WITH
        per-cell SGR attributes (bold/colour/reverse), cursor, modes and alt-screen --
        so a render bug (a leaked bold, a dropped row) is reportable at full fidelity in
        one file. Keyed by the tab's durable id, like its siblings. None (never a raise)
        when the term has no id yet -- same tooltip-Qt-slot safety as the transcript."""
        uid = self._tab_ids.get(term)
        return session.tab_file('state-dump', uid) if uid is not None else None

    @staticmethod
    def _tab_pts(term):
        """The child's controlling pts (e.g. /dev/pts/24), read from the child's own
        stdin symlink -- cheap, and NOT parsed out of the attacker-set OSC title. None
        when there is no live child or it is unreadable."""
        pid = term._pid
        if pid is None or not term._pid_is_current_child():
            return None
        try:
            dev = os.readlink('/proc/%d/fd/0' % pid)
        except OSError:                     # pragma: no cover - a live child's fd 0 is readable
            return None
        if not dev.startswith('/dev/pts/'):  # pragma: no cover - a pty child's stdin is a pts
            return None
        return dev

    def _tab_tooltip(self, term):
        """One consistent multi-line 'field: value' tooltip for EVERY tab, so a renamed
        tab and an OSC-titled tab read the same way instead of one showing 'name:' and
        another 'program:'. Rich text: html.escape every value (the OSC program title is
        attacker-set) and join with <br>. Cheap fields only; a line is omitted only when
        its value is truly unavailable, order kept stable so all tabs read alike."""
        rows = []

        def add(field, value):
            if value:
                rows.append('%s: %s' % (field, html.escape(str(value))))

        tid = self._tab_ids.get(term)
        if tid is not None:      # show id 0 too (add() would skip a falsy value)
            rows.append('tab id: %s' % html.escape(str(tid)))
        # The instance group this window belongs to (its ctl socket + isolated on-disk
        # state subtree); shown on every tab so hovering identifies the group at a glance.
        # Label spelled with a space (not a hyphen) to match the tab-tooltip field-name shape.
        add('instance group', self._instance_group)
        add('name', self._user_titles.get(term))
        add('program', self._prog_titles.get(term))
        # A reverted-to-shell tab (_command is None) still remembers what it RAN: show that as
        # "... (exited)" rather than an anonymous "(login shell)", so a stopped session tab still
        # says which session it was.
        cmd_disp = _command_display(term._command)
        if not cmd_disp and getattr(term, '_exited_command', None):
            cmd_disp = '%s (exited)' % _command_display(term._exited_command)
        add('command', cmd_disp or '(login shell)')
        add('mode', 'TUI' if term.current_tui() else 'CLI')
        add('pid', term._pid)
        add('pts', self._tab_pts(term))
        # _osc_cwd is already sanitize_title'd at its source (terminal.py OSC-7 handler);
        # the /proc fallbacks are RAW fs paths -- a bidi/control byte in a real directory
        # name would ride html.escape into the rich-text tooltip. Neutralize them like the
        # tab label does (_refresh_tab_label), so every cwd surface reads plain ASCII.
        add('cwd', self._osc_cwd.get(term)
            or sanitize_title(term.shell_cwd() or term.cwd_basename() or '', limit=4096)
            or None)
        live = term._transcript_path()
        if live:
            add('transcript', live)
        else:
            add('transcript (on save)', self._default_transcript_path(term))
        # The full-fidelity grid dump path: hand this file to a reviewer for a render bug
        # (it records per-cell bold/colour the plain transcript cannot). Written on demand
        # by Save/Open/Copy-path State Dump or the /dump-state command.
        add('state dump (on save)', self._default_state_dump_path(term))
        return '<br>'.join(rows)

    def _refresh_tab_label(self, term):
        index = self.tabs.indexOf(term)
        if index < 0:
            return
        user = self._user_titles.get(term)
        program = self._prog_titles.get(term)
        # The default is the working-directory name (tracked live by the fg poll),
        # which says far more than a static "shell"; fall back to "shell" only if it
        # is unreadable. sanitize_title like every other label source: the live cwd
        # basename is a raw filesystem name and could carry bidi/control/homoglyph.
        default = sanitize_title(term.cwd_basename() or '') or 'shell'
        # LINE 1 (trusted) carries only OUR text -- a user rename or the cwd basename.
        # The program-set OSC title is UNTRUSTED: it goes to the tab bar's line-2
        # quarantine band, never to setTabText, so it can never pose as line 1.
        self.tabs.setTabText(index, user or default)
        self.tabs.setTabToolTip(index, self._tab_tooltip(term))
        bar = self.tabs.tabBar()
        # show the program title on line 2 only while this tab actually allows it
        shown = program if (program and term.osc_enabled('osc_title')) else ''
        bar.set_ptitle(index, shown)
        # A tab with a title to show forces the quarantine band on even when the
        # WINDOW default is off -- e.g. a restored session tab that kept osc_title
        # while the global default is off. two_line is otherwise window-level (set
        # from the osc_title default), which would hide such a tab's title. Reserved
        # once on, so the strip height stays stable.
        if shown:
            bar.set_two_line(True)

    def set_tab_color(self, index, color):
        if index < 0:
            return
        term = self.tabs.widget(index)
        if color is None or not color.isValid():
            self._tab_colors.pop(term, None)
        else:
            self._tab_colors[term] = color.name()
        # the colour swatch also carries the tab's number, so refresh every tab
        # (a colour change does not move tabs, but this keeps one code path).
        self._renumber_tabs()

    def _pick_custom_tab_color(self, index):
        # QColorDialog.getColor returns an INVALID QColor on Cancel; set_tab_color folds
        # invalid into its Clear path (correct for a bad spec/session colour string), so
        # passing the dialog result straight through would ERASE the tab's colour on
        # Cancel. Only apply a real pick here -- Cancel is a no-op.
        term = self.tabs.widget(index)
        color = QColorDialog.getColor(parent=self)
        if not color.isValid():
            return
        # The picker is modal: a background tab's shell can exit during it and shift
        # indices, so the captured `index` may now point at a DIFFERENT tab. Re-resolve
        # the CURRENT index of the tab we opened the picker for (skipping it if it closed
        # during the modal), so the colour never lands on the wrong tab.
        if term is not None and self._tab_is_live(term):
            self.set_tab_color(self.tabs.indexOf(term), color)

    # -- find in scrollback: per-tab and across all tabs ----------------------
    _FIND_FMT = None

    def _find_format(self):
        if MainWindow._FIND_FMT is None:
            fmt = QTextCharFormat()
            fmt.setBackground(QColor('#ffd54a'))     # amber highlight
            fmt.setForeground(QColor('#1a1a1a'))     # readable on amber
            MainWindow._FIND_FMT = fmt
        return MainWindow._FIND_FMT

    def show_find(self):
        term = self.current()
        if term is None:
            return
        # seed with the current selection, if any, for a quick "find this"
        sel = term.textCursor().selectedText()
        if sel and '\u2029' not in sel:      # not a multi-line selection (Qt joins rows with U+2029)
            self._find_bar.input.setText(sel)
        self._find_bar.setVisible(True)
        self._find_bar.input.setFocus()
        self._find_bar.input.selectAll()
        self._find_update()

    def hide_find(self):
        self._find_bar.setVisible(False)
        for t in self._real_terms():
            t.setExtraSelections([])
        term = self.current()
        if term is not None:
            term.reset_caret()
            term.setFocus()

    # -- paste / copy review (the in-window bar) ------------------------------
    def _show_review(self, term, raw, delay, kind):
        """A tab is holding risky text crossing the boundary (a paste coming in or
        a copy going out): show the review bar for it. Only the active tab can be
        the target, so a background tab's request is ignored (its text stays held
        until the tab is focused and resolved)."""
        if term is not self.current():
            return
        self._review_bar.show_review(term, raw, delay, kind)

    def _hide_paste_review(self, term):
        """The text was resolved (crossed or rejected): hide the bar and return
        focus to the terminal so typing resumes. Hide ONLY if the bar is actually
        showing THIS term's review -- one bar is shared across tabs, so a review
        resolved on tab A must not tear down a review the bar has since been
        re-shown for on tab B (which would strand B: input suspended, bar gone).
        Mirrors close_tab's reviewed_term() guard."""
        if self._review_bar.reviewed_term() is term:
            self._review_bar.hide_review()
        if term is self.current():
            term.setFocus()

    def _find_flags(self):
        flags = QTextDocument.FindFlag(0)
        if self._find_bar.case.isChecked():
            flags |= QTextDocument.FindFlag.FindCaseSensitively
        return flags

    @staticmethod
    def _catch_up_for_search(term):
        """Bring the document level with the output. Rendering pauses while text is selected,
        and each step of a search leaves its match selected."""
        cursor = term.textCursor()
        cursor.clearSelection()
        term.setTextCursor(cursor)
        term._force_current_frame()

    def _highlight_matches(self, term, query, flags):
        """Highlight every match of `query` in `term`; return the match count."""
        if not query:
            term.setExtraSelections([])
            return 0
        selections = []
        self._catch_up_for_search(term)
        doc = term.document()
        cursor = QTextCursor(doc)
        fmt = self._find_format()
        while True:
            cursor = doc.find(query, cursor, flags)
            if cursor.isNull():
                break
            sel = QTextEdit.ExtraSelection()
            sel.cursor = cursor
            sel.format = fmt
            selections.append(sel)
        term.setExtraSelections(selections)
        return len(selections)

    def _find_update(self):
        """Re-run after the query, case or scope changed: highlight matches and
        move to the first one from the top of the current tab."""
        query = self._find_bar.input.text()
        flags = self._find_flags()
        all_tabs = self._find_bar.all_tabs.isChecked()
        term = self.current()
        total = 0
        if all_tabs:
            tabs_hit = 0
            for t in self._real_terms():
                n = self._highlight_matches(t, query, flags)
                total += n
                tabs_hit += 1 if n else 0
            if query:
                self._find_bar.count.setText(
                    '%d in %d tab%s' % (total, tabs_hit,
                                        '' if tabs_hit == 1 else 's')
                    if total else 'no matches')
            else:
                self._find_bar.count.setText('')
        else:
            for t in self._real_terms():
                if t is not term:
                    t.setExtraSelections([])
            if term is None:                 # current tab is a restore placeholder, no doc
                self._find_bar.count.setText('')
                return
            total = self._highlight_matches(term, query, flags)
            if not query:
                self._find_bar.count.setText('')
            elif total == 0:
                self._find_bar.count.setText('no matches')
            else:
                self._find_bar.count.setText(
                    '%d match%s' % (total, '' if total == 1 else 'es'))
        # jump to the first match from the top of the current tab
        if query and term is not None:
            cursor = term.textCursor()
            cursor.movePosition(QTextCursor.MoveOperation.Start)
            term.setTextCursor(cursor)
            self._find_step(False, from_update=True)

    def _find_step(self, backward, from_update=False):
        """Move to the next (or previous) match. In all-tabs mode, roll over into
        the neighbouring tab that has a match when the current tab is exhausted."""
        query = self._find_bar.input.text()
        if not query:
            return
        flags = self._find_flags()
        if backward:
            flags |= QTextDocument.FindFlag.FindBackward
        term = self.current()
        if term is not None and term.find(query, flags):
            term.ensureCursorVisible()
            return
        if not self._find_bar.all_tabs.isChecked():
            # wrap within this tab
            if term is None:
                return
            cursor = term.textCursor()
            cursor.movePosition(QTextCursor.MoveOperation.End if backward
                                else QTextCursor.MoveOperation.Start)
            term.setTextCursor(cursor)
            if term.find(query, flags):
                term.ensureCursorVisible()
            return
        if from_update:
            return                        # the first-match seed found nothing here
        # all-tabs: hop to the next/prev tab that has a match
        count = self.tabs.count()
        start = self.tabs.currentIndex()
        order = range(1, count + 1)
        for off in order:
            idx = (start + (-off if backward else off)) % count
            other = self.tabs.widget(idx)
            if not isinstance(other, SecureTerminal):
                continue                  # skip a not-yet-restored placeholder tab
            self._catch_up_for_search(other)
            cursor = other.textCursor()
            cursor.movePosition(QTextCursor.MoveOperation.End if backward
                                else QTextCursor.MoveOperation.Start)
            other.setTextCursor(cursor)
            if other.find(query, flags):
                self.tabs.setCurrentIndex(idx)
                other.ensureCursorVisible()
                other.setFocus()
                self._find_bar.input.setFocus()
                return

    def _renumber_tabs(self):
        """Push each tab's accent colour to the tab bar and repaint. The tab NUMBER
        and the left accent bar are painted by SecureTabBar (trusted line 1), so the
        numbers stay 1..N left to right after a tab is added, closed or moved."""
        bar = self.tabs.tabBar()
        for i in range(self.tabs.count()):
            term = self.tabs.widget(i)
            bar.set_accent(i, self._tab_colors.get(term))
        bar.update()

    def _tab_index(self, term):
        """indexOf(term) that tolerates a term whose C++ object was DELETED while a menu was
        open. menu.exec spins a nested event loop; if that tab's shell exits during it, the
        SecureTerminal is deleteLater'd and processed by the loop, so a later indexOf(term)
        on the dead wrapper RAISES RuntimeError rather than returning -1. _tab_is_live compares
        by IDENTITY (never enters C++, safe on a freed term), so gate indexOf on it and return
        -1 (a no-op for every consumer) otherwise -- a shell-exit racing an open menu cannot
        then abort the whole window from inside a Qt slot."""
        return self.tabs.indexOf(term) if self._tab_is_live(term) else -1

    def _tab_context_menu(self, point):
        index = self.tabs.tabBar().tabAt(point)
        if index < 0:
            return
        # Bind the actions to the tab WIDGET, re-resolving its index when they fire:
        # menu.exec spins a nested loop during which a background tab can close (a
        # shell exit -> _on_shell_exited), shifting indices, so a captured `index`
        # would then act on the WRONG tab. _tab_index() re-resolves (-1 if it is gone OR
        # its C++ object was deleted during the menu), which every target tolerates as a no-op.
        term = self.tabs.widget(index)
        menu = QMenu(self)
        menu.addAction('Rename...', lambda: self.rename_tab(self._tab_index(term)))
        color_menu = cast(QMenu, menu.addMenu('Colour'))
        for name, value in self._TAB_COLOR_PRESETS:
            color_menu.addAction(
                name, lambda v=value: self.set_tab_color(self._tab_index(term), QColor(v)))
        color_menu.addAction(
            'Custom...', lambda: self._pick_custom_tab_color(self._tab_index(term)))
        color_menu.addAction(
            'Clear', lambda: self.set_tab_color(self._tab_index(term), None))
        menu.addSeparator()
        menu.addAction('Close Tab', lambda: self.close_tab(self._tab_index(term)))
        menu.exec(self.tabs.tabBar().mapToGlobal(point))

    def terminate_foreground(self):
        term = self.current()
        if term is None:
            return
        if self._terminate_verbose:
            self._terminate_verbose_report(term)   # dumps diagnostic AND performs Terminate
        else:
            term.terminate_foreground()

    def _terminate_verbose_report(self, term):
        """--terminate-verbose: the MainWindow-side routing (which tab current() resolved,
        every tab's foreground state) PLUS the per-terminal terminate_debug() -- which ALSO
        performs the real Terminate, so diagnosis and action are one attempt. Written to a
        state-dir file and shown copyable, so a Terminate that does nothing is diagnosable
        (which tab it hit, whether that tab had a killable foreground, the killpg result)."""
        lines = []

        def line(key, val):
            lines.append('%-26s %s' % (key, val))

        line('current tab index', self.tabs.currentIndex())
        line('tab count', self.tabs.count())
        line('act_terminate enabled', self.act_terminate.isEnabled())
        line('current() is this term', term is self.current())
        for i in range(self.tabs.count()):
            widget = self.tabs.widget(i)
            mark = '  <== current' if widget is self.current() else ''
            if isinstance(widget, SecureTerminal):
                # has_foreground_program / _foreground_pgrp self-handle their OSErrors
                # (return False / None), so no extra guard is needed here.
                line('tab %d' % i, 'pid=%s cmd=%r fg=%s fpgrp=%s%s'
                     % (widget._pid, widget._command, widget.has_foreground_program(),
                        widget._foreground_pgrp(), mark))
            else:
                line('tab %d' % i, '%r (not a terminal)%s' % (widget, mark))
        report = ('Terminate (verbose) -- MainWindow routing:\n' + '\n'.join(lines)
                  + '\n\n' + term.terminate_debug())
        # Persist to the state dir so the diagnostic survives the dialog and can be shared
        # (0600 + O_NOFOLLOW, like every sibling capture writer).
        try:
            session.ensure_state_dir()
            path = os.path.join(session._state_dir(), 'terminate-debug.txt')
            fd = os.open(path,
                         os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'w', encoding='utf-8') as handle:
                handle.write(report + '\n')
        except OSError:
            pass                                    # best-effort: never let it abort Terminate
        box = QMessageBox(self)
        box.setWindowTitle('Terminate (verbose diagnostic + result)')
        box.setIcon(QMessageBox.Icon.Information)
        box.setText('Terminate ran. Maximum diagnostic below (select all, copy, send it '
                    'over); also saved to the state dir as terminate-debug.txt:')
        box.setInformativeText(report)
        box.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
            | Qt.TextInteractionFlag.TextSelectableByKeyboard)
        box.exec()

    def _update_terminate_enabled(self):
        term = self.current()
        if not isinstance(term, SecureTerminal):
            self.act_terminate.setEnabled(False)   # a placeholder selected mid-restore
            return
        self.act_terminate.setEnabled(term.has_foreground_program())
        # Keep the current tab's default label in step with its working directory
        # (only when it is not overridden by a user or program title).
        if not self._user_titles.get(term) and not self._prog_titles.get(term):
            self._refresh_tab_label(term)

    def current(self):
        # A restore placeholder (a bare QWidget) can be the current widget: setTabEnabled(False)
        # blocks a MOUSE click but NOT a programmatic setCurrentIndex (_goto_tab / _on_tab_step).
        # Return None unless the current widget is a real terminal, so the many current()
        # consumers that gate on `is not None` (copy/paste/zoom/theme/font/osc/security-lamps)
        # never call a SecureTerminal method on a placeholder -- an AttributeError there escapes
        # the Qt slot and aborts the process.
        w = self.tabs.currentWidget()
        return w if isinstance(w, SecureTerminal) else None

    def _real_terms(self):
        """The fully-restored terminal tabs, skipping any restore placeholder still
        awaiting its shell -- so a bulk operation over all tabs never calls a
        SecureTerminal method on a placeholder (a bare QWidget)."""
        return [w for i in range(self.tabs.count())
                if isinstance((w := self.tabs.widget(i)), SecureTerminal)]

    def show_info_tip(self, anchor, text):
        """Toggle the shared copyable InfoTip for a settings row (a click on its
        "(i)" marker), anchored just under the label -- reliable and re-openable
        without waiting on a hover delay. A second click on the SAME marker hides
        it again rather than re-opening a stacked copy."""
        tip = self._tip_filter._tip
        if tip.isVisible() and tip._source is anchor:
            tip.hide()
            tip._poll.stop()
            return
        tip.show_for(anchor, text, self.current_zoom_percent(),
                     self.current_theme_key())

    def show_hover_tip(self, anchor, text, at_rect=None):
        """Show the shared copyable, zoom/theme-aware InfoTip for a DYNAMIC hover (the
        terminal's per-character / gutter tooltips), so those go through the one readable
        InfoTip path instead of Qt's native QToolTip -- restoring select + zoom. at_rect
        anchors it at the hovered glyph. Idempotent while the pointer rests on the same
        target and text (a hover is not a click, so it never toggles)."""
        tip = self._tip_filter._tip
        if tip.isVisible() and tip._source is anchor and tip.text() == text \
                and tip._src_rect == at_rect:
            return                                     # same glyph AND same anchor: no re-show
        tip.show_for(anchor, text, self.current_zoom_percent(),
                     self.current_theme_key(), at_rect)

    def hide_hover_tip(self, anchor):
        """Hide the shared InfoTip when it is showing THIS anchor's hover (the pointer
        left the marked glyph); scoped to the anchor so it never hides an unrelated tip."""
        tip = self._tip_filter._tip
        if tip.isVisible() and tip._source is anchor:
            tip.hide()
            tip._poll.stop()

    def current_zoom_percent(self):
        """The active tab's zoom (percent), so tooltip text scales with it. Falls
        back to the window default when there is no tab yet."""
        term = self.current()
        if term is not None:
            return term.current_zoom()
        return getattr(self, '_default_zoom', 100)

    def current_theme_key(self):
        """The active tab's theme key, so the tooltip's colours match the terminal
        it floats over. Falls back to the window default when there is no tab yet."""
        term = self.current()
        if term is not None:
            return term.current_theme()
        return getattr(self, '_default_theme', 'light')

    def _apply_tooltip_style(self, theme):
        """Style Qt's native QToolTip app-wide so it is readable in either theme. Menu
        action hints (Global Settings risk hints, ...) go to the native tooltip, not
        the custom InfoTip (_ToolTipFilter leaves QMenu to Qt), and the platform default
        can paint dark text on a dark ground. Matches the InfoTip card via _TIP_COLORS. A
        QToolTip-only rule at the app level does not disturb the per-widget stylesheets
        used elsewhere (nothing else sets an app-level stylesheet)."""
        app = cast('QApplication | None', QApplication.instance())
        if app is None:
            return
        # Idempotent + cheap on the hot path: this runs on every tab switch, but app-level
        # setStyleSheet re-polishes EVERY widget of EVERY window, so re-applying an unchanged
        # theme would make a switch O(all widgets). Skip when the resolved theme is unchanged.
        resolved = 'dark' if theme == 'dark' else 'light'
        if getattr(self, '_tooltip_theme', None) == resolved:
            return
        self._tooltip_theme = resolved
        bg, fg, border = _TIP_COLORS[resolved]
        # Two independent paint paths, BOTH must be pinned:
        #  - the app stylesheet styles the frame (border, radius, padding);
        #  - QToolTip's PALETTE (ToolTipBase/ToolTipText) is what the Fusion style paints
        #    the background and text with under a platform theme (qt5ct). A stylesheet
        #    alone does NOT override that palette, so the text stayed dark-on-dark.
        pal = QToolTip.palette()
        pal.setColor(QPalette.ColorRole.ToolTipBase, QColor(bg))
        pal.setColor(QPalette.ColorRole.ToolTipText, QColor(fg))
        QToolTip.setPalette(pal)
        app.setStyleSheet('QToolTip{background:%s;color:%s;border:1px solid %s;'
                          'border-radius:4px;padding:5px 8px}' % (bg, fg, border))

    # -- copy / paste route through the current tab (paste stays sanitized) ----
    def copy_selection(self):
        term = self.current()
        if term is not None:
            term.copy()

    def paste_clipboard(self):
        term = self.current()
        if term is not None:
            term.paste()
            term.setFocus()

    def select_all(self):
        term = self.current()
        if term is not None:
            term.selectAll()

    def toggle_fullscreen(self, on):
        if on:
            self.showFullScreen()
        else:
            self.showNormal()

    # -- keep the toolbar/menu showing the CURRENT tab's theme and zoom -------
    def _apply_container_theme(self, theme):
        """Paint the tab container's OWN surfaces -- the QTabWidget pane and its
        internal QStackedWidget -- with the active tab's theme background. During a
        tab switch the incoming terminal's viewport is WA_OpaquePaintEvent (Qt does
        not pre-erase it) and its backing store was discarded while hidden, so for
        the frame between the page show() and the first (heavy, per-cell) repaint
        the exposed area composites whatever is behind it. Un-themed, that is the
        system-default WHITE -- the reported flash of white space before the tab
        redraws. Giving the container the terminal's own background makes that
        transient frame invisible. Follows the CURRENT tab (theme is per-tab)."""
        base = THEMES.get(theme, THEMES['dark'])[0]
        self.tabs.setStyleSheet(
            'QTabWidget::pane, QStackedWidget { background: %s; }' % base)
        # the two-line tab bar picks its muted/quarantine/bell colours by theme
        self.tabs.tabBar().set_theme(theme == 'dark')

    # Chrome palette for the dark theme -- modern soft-dark (near-black slate, off-white
    # text), matching the tab container. Base is the terminal's OWN dark bg (#14161b) so
    # the content/input surface stays identical to the terminal theme; Window is a shade
    # above (#1b1e24) so the menu bar/toolbar read as a raised surface over the content.
    _DARK_PALETTE = {
        'Window': '#1b1e24', 'Base': '#14161b', 'AlternateBase': '#1b1e24',
        'WindowText': '#e7ebf1', 'Text': '#e7ebf1', 'ButtonText': '#e7ebf1',
        'Button': '#2b3038', 'Light': '#3a4049', 'Midlight': '#333a43',
        'Mid': '#9aa4b2', 'Dark': '#0e1013', 'Shadow': '#000000',
        'Highlight': '#3b7ddd', 'HighlightedText': '#ffffff',
        'ToolTipBase': '#0f1216', 'ToolTipText': '#e6e6e6',
    }

    def _apply_app_palette(self, theme):
        """Make the whole chrome (menu bar, toolbar chips, dialogs) follow ST's OWN
        theme. The platform default style ignores the palette for parts of the chrome,
        so dark uses the Fusion style (which honours it fully); light restores the
        desktop style + palette, so the shipped default and the (light) competitor
        comparison shots are byte-for-byte unchanged. setStyle resets every widget
        palette, so the per-tab terminal theme is re-applied afterwards."""
        app = cast('QApplication | None', QApplication.instance())
        if app is None:                       # pragma: no cover -- defensive; the app always
            return                            #   has a QApplication when a window applies a theme
        if theme != 'dark':
            if self._base_style_name:
                app.setStyle(self._base_style_name)
            if self._base_app_palette is not None:
                # The base palette is captured from the DESKTOP theme, which may be DARK.
                # Under the native (non-Fusion) light style Qt can paint QToolTip from the
                # APP palette, so a dark desktop leaks dark-on-dark tooltips -- QToolTip's
                # own palette + the QToolTip{} stylesheet are not honoured by every platform
                # style. Pin the light tooltip roles onto the restored palette so the menu
                # hints stay readable regardless of the desktop's Qt platform theme.
                pal = QPalette(self._base_app_palette)
                _tt_bg, _tt_fg, _ = _TIP_COLORS['light']
                pal.setColor(QPalette.ColorRole.ToolTipBase, QColor(_tt_bg))
                pal.setColor(QPalette.ColorRole.ToolTipText, QColor(_tt_fg))
                app.setPalette(pal)
        else:
            app.setStyle('Fusion')                # honours the palette for all chrome
            pal = QPalette()
            role = QPalette.ColorRole
            for name, hexv in self._DARK_PALETTE.items():
                pal.setColor(getattr(role, name), QColor(hexv))
            for r in (role.WindowText, role.Text, role.ButtonText):
                pal.setColor(QPalette.ColorGroup.Disabled, r, QColor('#6a7280'))
            app.setPalette(pal)
        for w in app.allWidgets():             # re-resolve cached palette(...) stylesheets
            s = cast(QStyle, w.style())
            s.unpolish(w)
            s.polish(w)
            w.update()
        # LAST -- AFTER the repolish, which re-applies the style's default palette and
        # would otherwise clobber this: restore each terminal's own theme Base/Text so
        # the body keeps its dark/light background (not the chrome's surface colour).
        for term in self._real_terms():
            term.apply_theme(term.current_theme())

    def _update_render_active(self):
        """Only the foreground tab repaints at interactive speed. Every hidden tab
        still feeds its pyte model on each read, but defers the expensive per-cell
        document rebuild until the document is needed, so many background TUIs cannot
        saturate the single GIL-bound render thread and lag the foreground tab's
        echo. Idempotent: safe to call on every currentChanged."""
        cur = self.tabs.currentWidget()
        for i in range(self.tabs.count()):
            w = self.tabs.widget(i)
            if isinstance(w, SecureTerminal):
                w.set_render_active(w is cur)

    def _sync_chrome_to_tab(self, *_args):
        self._update_render_active()        # foreground tab renders fast, others slow
        # focusing a tab clears its pending bell + activity markers (you are now looking
        # at it, so its unseen-output / bell state is now seen)
        idx = self.tabs.currentIndex()
        if idx >= 0:
            self.tabs.tabBar().clear_bell(idx)
            self.tabs.tabBar().clear_activity(idx)
        term = self.current()
        if not isinstance(term, SecureTerminal):
            return                          # a restore placeholder is transiently current
        self._apply_container_theme(term.current_theme())   # kill the switch white-flash
        self._apply_tooltip_style(term.current_theme())   # native menu tooltip follows the tab
        self._refresh_banner()          # the banner follows the current tab
        self.zoom_box.blockSignals(True)
        self.zoom_box.setValue(term.current_zoom())
        self.zoom_box.blockSignals(False)
        active = term.current_theme()
        for key, action in self._theme_actions.items():
            action.setChecked(key == active)
        self._sync_mode_toggles(term.current_mode())
        self._sync_freeze_button()          # the Freeze toggle follows the current tab
        # These are connected via `toggled`, which fires on a programmatic
        # setChecked too -- so reflecting the current tab's state here would call
        # set_colors/set_tui/set_title and rewrite the persisted defaults on every
        # tab switch (and set_tui would even force the tab's mode). Block signals
        # so a tab switch only DISPLAYS state, never mutates it.
        _sync = [
            (self.act_colors, term.colors_enabled()),
            (self.act_markings, term.markings_enabled()),
            (self.act_tui, term.current_tui()),
            (self.act_title, term.allow_title_enabled()),
        ] + [(self._osc_actions[k], term.osc_enabled(k)) for k in self._osc_actions]
        for action, value in _sync:
            action.blockSignals(True)
            action.setChecked(value)
            action.blockSignals(False)
        # the Bell channels use `triggered` (fires only on a user click), so a
        # programmatic setChecked here just reflects the current tab, no mutation
        for channel, action in self._bell_actions.items():
            action.setChecked(term.bell_enabled(channel))
        self._set_chip(self._colors_buttons,
                       'on' if term.colors_enabled() else 'off')
        self._set_chip(self._tui_buttons,
                       'tui' if term.current_tui() else 'cli')
        self._update_tui_indicator()
        self._update_security_indicator()
        self._update_terminate_enabled()
        self._focus_current_terminal()

    def _focus_current_terminal(self):
        """Give the current tab's terminal the keyboard focus. A QTabWidget hands focus
        to the tab BAR on a switch, and window activation lands focus on no child at all,
        so without this the tab is visible but the caret is elsewhere -- the user must
        click once more before typing (konsole focuses the terminal directly). Skip while
        the find bar OR the paste-review bar is open so a tab switch / re-activation
        mid-search or mid-review does not yank the caret out of the field / away from the
        review buttons -- else the held paste's Enter/Esc would reach the wrong PTY."""
        term = self.current()
        if not isinstance(term, SecureTerminal):
            return
        _fb = getattr(self, '_find_bar', None)
        _rb = getattr(self, '_review_bar', None)
        if (_fb is not None and _fb.isVisible()) or \
                (_rb is not None and _rb.reviewed_term() is not None):
            return
        term.setFocus()

    # -- zoom: per current tab ------------------------------------------------
    def set_zoom(self, percent):
        if 'zoom' in self._locked:
            return                        # admin-locked; not user-changeable
        percent = max(ZOOM_MIN, min(ZOOM_MAX, int(percent)))
        term = self.current()
        if term is not None:
            term.apply_zoom(percent)
        self.zoom_box.blockSignals(True)
        self.zoom_box.setValue(percent)
        self.zoom_box.blockSignals(False)
        self._default_zoom = percent
        self._review_bar.rerender_mirror()   # an open review mirrors the tab's font
        self._style_banner(percent)          # the advisory banner scales with zoom too
        self._position_banner()              # a taller/shorter banner re-insets the grid
        self._persist()

    def _on_zoom_step(self, direction):
        term = self.current()
        if term is not None:
            self.set_zoom(term.current_zoom() + direction * ZOOM_STEP)

    def zoom_in(self):
        term = self.current()
        if term is not None:
            self.set_zoom(term.current_zoom() + ZOOM_STEP)

    def zoom_out(self):
        term = self.current()
        if term is not None:
            self.set_zoom(term.current_zoom() - ZOOM_STEP)

    def zoom_reset(self):
        self.set_zoom(100)

    # -- theme: per current tab -----------------------------------------------
    def set_theme(self, theme):
        if 'theme' in self._locked:
            return                        # admin-locked; not user-changeable
        term = self.current()
        if term is not None:
            term.apply_theme(theme)
            self._apply_container_theme(theme)   # container follows the current tab
        self._default_theme = theme
        self._apply_app_palette(theme)       # chrome (menus/toolbar/dialogs) follows the theme
        self._apply_tooltip_style(theme)     # native menu tooltip follows the theme
        # _apply_tooltip_style's app-level setStyleSheet re-polishes every widget and
        # resets each per-tab terminal palette -- so re-assert the terminal theme LAST,
        # keeping the body's own dark/light background (not the chrome surface colour).
        # The scroll-area VIEWPORT (which paints the empty body) is a separate child that
        # setStyle gave its own palette, so sync it to the terminal's too.
        for _t in self._real_terms():
            _t.apply_theme(_t.current_theme())
            _t.viewport().setPalette(_t.palette())
        self._review_bar.rerender_mirror()   # an open review follows the theme
        self._persist()

    # -- unicode display mode: per current tab --------------------------------
    def set_mode(self, mode):
        if 'unicode_mode' in self._locked:
            return                        # admin-locked; not user-changeable
        term = self.current()
        if term is not None:
            # Expanding modes (reveal/detail/state) are allowed in TUI now -- apply_mode
            # auto-freezes the frame to render their badges (they no longer fall back to Box).
            term.apply_mode(mode)
        self._sync_mode_toggles(mode)
        self._update_security_indicator()
        self._default_mode = mode
        self._review_bar.rerender_mirror()   # flip the tab's mode -> mirror re-renders
        self._persist()

    def _sync_mode_toggles(self, mode):
        """Check the button for the active display mode in the exclusive group.
        setChecked() does not fire triggered, so this cannot loop back into
        set_mode."""
        action = self._mode_actions.get(mode)
        if action is not None and not action.isChecked():
            action.setChecked(True)
        self._set_chip(self._mode_buttons, mode)
        self._sync_mode_availability()

    def _sync_mode_availability(self):
        """Every display mode is selectable in every context: Box/Show render live in the TUI
        grid, and the expanding modes (reveal/detail/state) FREEZE the frame there (they no longer
        fall back to Box), so none is greyed. Ensure the expanding-mode controls are enabled and
        carry no stale TUI note. A no-op when an admin has locked unicode_mode (_apply_locks owns
        those controls then and re-enabling here would undo the lock)."""
        if 'unicode_mode' in self._locked:
            return
        for key in EXPANDING_MODES:
            for control in (self._mode_actions.get(key), self._mode_buttons.get(key)):
                if control is None:
                    continue
                control.setEnabled(True)
                tip = control.toolTip()
                if tip.endswith(_TUI_MODE_NOTE):
                    control.setToolTip(tip[:-len(_TUI_MODE_NOTE)])

    def set_colors(self, enabled):
        if 'colors' in self._locked:
            return                        # admin-locked; not user-changeable
        term = self.current()
        if term is not None:
            term.apply_colors(enabled)
        self.act_colors.setChecked(enabled)
        self._set_chip(self._colors_buttons, 'on' if enabled else 'off')
        self._default_colors = bool(enabled)
        self._persist()

    def set_auto_tab_colors(self, enabled):
        if 'auto_tab_colors' in self._locked:
            return                        # admin-locked; not user-changeable
        self._auto_tab_colors = bool(enabled)
        self.act_auto_tab_colors.setChecked(enabled)
        self._persist()               # affects new tabs; existing keep their colour

    def set_tui(self, enabled):
        if 'tui' in self._locked:
            return                        # admin-locked; not user-changeable
        term = self.current()
        if term is not None:
            if not term.apply_tui(enabled):
                # refused -- a program is running, so the shell's terminfo cannot be
                # switched under it (apply_tui already advised why). Revert the
                # toggle to the mode still in effect and do NOT change the default.
                # Block signals across the revert: setChecked would otherwise emit
                # `toggled` and re-enter set_tui(actual), whose success path persists
                # `actual` as the global _default_tui -- exactly the change we are
                # refusing (visible when this tab's mode differs from the default).
                actual = term.current_tui()
                _blocked = self.act_tui.blockSignals(True)
                self.act_tui.setChecked(actual)
                self.act_tui.blockSignals(_blocked)
                self._set_chip(self._tui_buttons, 'tui' if actual else 'cli')
                self._update_tui_indicator()
                return
            if enabled:
                # Turning TUI on answers a "this program needs a full-screen
                # interface -- turn on TUI mode" advisory, so that hint is no longer
                # valid: clear it. Only the TUI hint -- an unrelated OSC notice on
                # the same tab must stay.
                if self._advisories.get(term, (None,))[0] == 'tui':
                    self._advisories.pop(term, None)
                    self._refresh_banner()
            # Reconcile the freeze for the new context: an expanding mode (reveal/detail/state) in
            # TUI freezes the frame to render its badges; leaving TUI (or a non-expanding mode)
            # unfreezes to the live view. apply_tui above already reconciled it; this is idempotent
            # and keeps the one choke point. The FROZEN banner is driven by freeze_changed.
            self._reconcile_tui_freeze(term)
            self._sync_mode_toggles(term.current_mode())
        self._default_tui = bool(enabled)
        self.act_tui.setChecked(enabled)
        self._set_chip(self._tui_buttons, 'tui' if enabled else 'cli')
        self._update_tui_indicator()
        self._update_security_indicator()
        self._persist()

    def _reconcile_tui_freeze(self, term):
        """Keep a tab's freeze in step with its mode + TUI: an EXPANDING badge mode
        (reveal/detail/state) in the TUI grid FREEZES the frame to render its badges (the fixed
        grid cannot expand a codepoint inline); any other case is the live view. The terminal also
        self-reconciles on apply_mode / apply_tui; this covers tab construction / restore / switch,
        where neither is called. The FROZEN banner + the Freeze button are driven by freeze_changed
        (_on_freeze_changed), so nothing to raise here. set_frozen is idempotent."""
        if not isinstance(term, SecureTerminal):
            return
        term.set_frozen(term.tui_active() and term.current_mode() in EXPANDING_MODES)

    def _update_tui_indicator(self):
        term = self.current()
        active = term is not None and term.tui_active()
        self.tui_dot_action.setVisible(active)
        if not active:
            return
        # Alt-screen active: a full-screen program holds the visible screen. Mark the dot
        # distinctly (a ring) so the takeover reads at a glance, not only in the lamp detail.
        if term.alt_active():
            self.tui_dot.setStyleSheet('background-color:%s; border-radius:7px; '
                                       'border:2px solid #e6e6e6;' % MODE_NEUTRAL)
            self.tui_dot.setToolTip(
                'TUI mode -- a full-screen program holds the ALTERNATE screen right now: '
                'the visible screen is its to repaint, and your scrollback is hidden and '
                'frozen behind it until it exits.')
        else:
            self.tui_dot.setStyleSheet('background-color:%s; border-radius:7px;' % MODE_NEUTRAL)
            self.tui_dot.setToolTip(TUI_TOOLTIP)

    def _on_alt_screen_changed(self, term):
        """A tab entered or left the alternate screen. Refresh the alt-state indicators if
        it is the CURRENT tab (a background tab's change is picked up when it is selected)."""
        if term is self.current():
            self._update_tui_indicator()
            self._update_security_indicator()

    def _on_freeze_changed(self, term):
        """A tab's freeze (paused-view) state toggled. Keep the FROZEN banner + the Freeze
        button + the indicators in step; only the CURRENT tab drives the button/indicators (a
        background tab's change is picked up on select). The banner is per-tab so it survives a
        switch. Gated on the notify setting; the button/lamp show frozen even with it off."""
        frozen = isinstance(term, SecureTerminal) and term.frozen()
        pending = self._advisories.get(term, (None,))[0]
        have = pending == 'frozen'
        # A pending 'osc'/'escape' notice is more actionable (a program used/over-ran an
        # escape) and owns the one-per-tab slot; the freeze is already conveyed by the
        # Freeze button + the lamp, so the FROZEN banner yields to them.
        if frozen and not have and self._tui_autobox_notice \
                and pending not in ('osc', 'escape'):
            self._on_advise(term, _FROZEN_MESSAGE, 'frozen')
        elif have and not frozen:
            self._advisories.pop(term, None)
            self._refresh_banner()
        if term is self.current():
            self._sync_freeze_button()
            self._update_security_indicator()

    def _sync_freeze_button(self):
        """Reflect the current tab's freeze state on the Freeze toggle (no signal loop:
        setChecked does not emit triggered)."""
        term = self.current()
        frozen = isinstance(term, SecureTerminal) and term.frozen()
        if self.act_freeze.isChecked() != frozen:
            _b = self.act_freeze.blockSignals(True)
            self.act_freeze.setChecked(frozen)
            self.act_freeze.blockSignals(_b)
        self.act_freeze.setEnabled(isinstance(term, SecureTerminal))

    def set_frozen(self, on=None):
        """Freeze/unfreeze the current tab's live view (the toolbar toggle / menu / /freeze). A
        general debugging aid: pause a buggy-looking CLI or TUI frame to read (or dump-state) it
        while the program keeps running. `on=None` toggles."""
        term = self.current()
        if not isinstance(term, SecureTerminal):
            return
        term.set_frozen((not term.frozen()) if on is None else bool(on))

    # -- security indicator: three lamps, one per independent risk axis -------
    def _build_security_indicator(self):
        self.sec_display = QPushButton(self)
        self.sec_mode = QPushButton(self)
        self.sec_osc = QPushButton(self)
        self.sec_review = QPushButton(self)
        for lamp in (self.sec_display, self.sec_mode, self.sec_osc, self.sec_review):
            lamp.setFlat(True)
            lamp.setCursor(Qt.CursorShape.PointingHandCursor)
            lamp.clicked.connect(self._show_security_details)
            self.statusBar().addPermanentWidget(lamp)
        self._update_security_indicator()

    def _osc_level(self):
        """The OSC risk axis as (colour, short, detail). OSC side-effects (clipboard,
        title, notify) escape the tab -- they reach the SYSTEM clipboard / window /
        status bar -- and a BACKGROUND tab keeps honoring them, so risk is computed
        across ALL tabs, not just the current one. A feature is honored only where its
        tab is in TUI (terminal gates _handle_osc on tui_active); enabled with no tab
        in TUI is armed-but-inert. Green when nothing is enabled anywhere, or nothing
        is live; yellow when a live low/medium feature is on; red when a live high-risk
        one (clipboard) is."""
        order = list(self._osc_actions)
        armed, live = set(), set()
        for t in self._real_terms():
            on = {k for k in order if t.osc_enabled(k)}
            armed |= on
            if t.tui_active():
                live |= on
        live_l = [k for k in order if k in live]
        armed_l = [k for k in order if k in armed]
        if live_l:
            risks = [OSC_FEATURE_BY_KEY[k][3] for k in live_l]
            labels = ', '.join(OSC_FEATURE_BY_KEY[k][0] for k in live_l)
            colour, word = (('#e5484d', 'OSC red') if 'high' in risks
                            else ('#e5a50a', 'OSC on'))
            return (colour, word,
                    'OSC: live features (%s).\n\n'
                    % ('high risk' if 'high' in risks else 'elevated') +
                    'Live now (a tab in TUI): ' + labels + '.\n\n'
                    'Untrusted output can now trigger these side-effects (not only a '
                    'program you chose to run -- any output, including a file you view '
                    'or a server banner), and a BACKGROUND TUI tab counts. Turn them '
                    'off under Settings > Global Settings > OSC escape features to '
                    'return to green.\n\n'
                    + _OSC_THREAT_MODEL)
        if armed_l:
            labels = ', '.join(OSC_FEATURE_BY_KEY[k][0] for k in armed_l)
            return ('#1f8a54', 'OSC idle',
                    'OSC: enabled but inactive (green).\n\n'
                    'Enabled: ' + labels + '. OSC side-effects take effect only in '
                    'the opt-in TUI mode, and no tab is in TUI now, so no output can '
                    'trigger them -- there is no live risk. A tab switching to TUI '
                    'activates them (at your own risk); turn them off under '
                    'Settings > Global Settings > OSC escape features.\n\n'
                    + _OSC_THREAT_MODEL)
        return ('#1f8a54', 'OSC off',
                'OSC: all neutralized (green).\n\n'
                'Every way OUTPUT can reach out of the terminal (set the window '
                'title, write your clipboard, make hyperlinks, change colours, '
                '...) is turned off, so viewing untrusted output cannot trigger '
                'those side-effects. Enable individual ones in TUI mode under '
                'Settings > Global Settings > OSC escape features, at your own '
                'risk.\n\n' + _OSC_THREAT_MODEL)

    def _display_level(self):
        """The display (unicode) risk axis as (colour, short, detail). Show
        renders deceptive glyphs, so its lamp is neutral (a chosen mode, not a live
        event). Reveal is safe AND lossless -- the exact <U+XXXX> codepoint is shown
        (green). Box is safe too -- non-ASCII becomes a coloured box, hard to miss
        (green); lossy, but nothing deceptive."""
        term = self.current()
        mode = term.current_mode() if term is not None else 'detail'
        if mode == 'state':
            return ('#1f8a54', 'State',
                    'Display: STATE (green, safe).\n\n'
                    'Every character -- printable ASCII included -- is shown as its <U+XXXX> '
                    'badge tinted by the program\'s own SGR attributes (codepoint + attributes); '
                    'tabs and newlines preserve layout and BEL is dropped. '
                    'In CLI mode the badges are live; a TUI tab FREEZES the frame (the live grid '
                    'is paused) so one snapshot can be read -- switch mode or Unfreeze to resume, '
                    'or Save Screen State Dump for a savable capture. Escapes are removed and '
                    'pasting is sanitized.')
        if mode == 'show':
            return (MODE_NEUTRAL, 'Show',
                    'Display: SHOW.\n\n'
                    'Non-ASCII output is drawn as its glyph. With colour markings on '
                    '(the default) each glyph is tinted by its risk class -- a '
                    'homoglyph in rose -- so a look-alike is flagged rather than '
                    'posing cleanly as ASCII; but you still have to NOTICE the '
                    'colour, so this stays the highest risk, above TUI mode. The '
                    'invisible, bidi and control classes are neutralized to a box '
                    'and pasting is still sanitized.\n\nSwitch to Box or Reveal to '
                    'remove the risk entirely.')
        if mode == 'reveal':
            return ('#1f8a54', 'Reveal',
                    'Display: REVEAL (green, safe).\n\n'
                    'Every non-ASCII character is shown as a <U+XXXX> badge: you '
                    'see the exact codepoint, so nothing can pose as a look-alike '
                    'and nothing is silently dropped. Escape sequences are removed '
                    'and pasting is sanitized.')
        if mode == 'detail':
            return ('#1f8a54', 'Detail',
                    'Display: DETAIL (green, safe).\n\n'
                    'Like Reveal but verbose: every non-ASCII character is shown '
                    'as a <U+XXXX NAME> badge -- the exact codepoint plus its '
                    'official Unicode name -- so a homoglyph reads as its '
                    'identity, not just a number (the annotation unicode-show '
                    'prints). Escape sequences are removed and pasting is '
                    'sanitized.')
        return ('#1f8a54', 'Box',
                'Display: BOX (green, safe).\n\n'
                'Non-ASCII output is drawn as a coloured box -- one per character, '
                'coloured by risk class -- so nothing deceptive is drawn and a '
                'neutralized character is hard to miss. Still lossy: you see that '
                'something was there, not which codepoint; switch to Reveal for '
                'the exact <U+XXXX>. Escape sequences are removed and pasting is '
                'sanitized either way.\n\nThis is a DISPLAY setting: it never alters '
                'the bytes a program pipes or redirects elsewhere, so "cat file | '
                'bash" runs the file regardless of the mode.')

    def _mode_level(self):
        """The interpretation (mode) risk axis: TUI interprets escapes in a
        confined screen (a chosen mode, so its lamp is neutral); the strict CLI mode
        is green (safe)."""
        term = self.current()
        if term is not None and term.tui_active():
            if term.alt_active():
                return (MODE_NEUTRAL, 'TUI (alt)',
                        'Mode: TUI, alternate screen ACTIVE.\n\n'
                        'A full-screen program (vim, htop, less, ...) is holding the '
                        'alternate screen right now: the visible screen is its to '
                        'repaint, and your primary scrollback is hidden and FROZEN '
                        'behind it until it exits. Nothing you already saw is lost -- '
                        'Save Transcript / State Dump capture it, and it returns when '
                        'the program quits. This is why TUI is LESS contained on-screen '
                        'than CLI: the whole visible screen is repaintable, not just the '
                        'current line.\n\n'
                        'Turn TUI mode off (at a shell prompt) to return to the safe '
                        'CLI mode.')
            return (MODE_NEUTRAL, 'TUI',
                    'Mode: TUI.\n\n'
                    'Escape sequences are interpreted through a confined screen '
                    'model so full-screen programs (ssh, vim, htop, tmux) work. '
                    'Every cell is still character-filtered, and a program\'s '
                    'output cannot drive that interpreter to act on the OS: it '
                    'cannot set the clipboard, or the window title unless you '
                    'allow it -- unlike terminals where an escape sequence can. '
                    'This constrains escape sequences, not the programs: a '
                    'program you run (nano, bash) has your normal user access, as '
                    'in any terminal, and can still draw a misleading interface '
                    'within its own screen, so only run programs you trust.\n\n'
                    'Turn TUI mode off to return to the safe CLI mode.')
        return ('#1f8a54', 'CLI',
                'Mode: CLI (green, the safe default).\n\n'
                'No escape parser: every escape sequence in program output is '
                'removed in the renderer, in every unicode display mode, '
                'regardless of TERM (which stays a normal xterm-256color so the '
                'opt-in TUI mode can run full-screen programs). So merely '
                'viewing a file or log (the "cat a crafted file and it runs a '
                'command" risk) cannot execute anything here, whatever the '
                'unicode setting.\n\n'
                'How non-ASCII characters themselves are shown is the separate '
                'unicode setting (Box / Reveal / Show); none of those re-enable '
                'escapes, so none can be used to deceive you into running code.')

    def _review_level(self):
        """The paste/copy REVIEW axis. Green when both directions are reviewed;
        yellow when a direction's review is off ('never'), so risky text can cross
        unseen; red once risky text HAS actually crossed unreviewed (cleared when
        you open this Security level dialog)."""
        paste_w, copy_w = self._paste_warn, self._copy_warn
        term = self.current()
        if term is not None:
            paste_w, copy_w = term.current_paste_warn(), term.current_copy_warn()
        off = [name for name, warn in (('paste', paste_w), ('copy', copy_w))
               if warn == 'never']
        common = ('Review holds risky text (unicode, control or multi-line) crossing '
                  'the boundary until you confirm it. When a direction is set to '
                  "'never' the text is NOT stripped -- so you can still paste/copy "
                  'real unicode -- but nothing checks it, so this lamp turns red the '
                  'moment risky text actually crosses, to keep the risk visible.\n\n'
                  'Set the levels under Settings > Global Settings > Paste review and '
                  'Copy review.')
        if self._unreviewed_risk:
            return ('#e5484d', 'review!',
                    'Review: risky text has crossed UNREVIEWED (red).\n\n' + common)
        if off:
            return ('#e5a50a', 'review off',
                    'Review: %s review is off (yellow).\n\n' % ' + '.join(off) + common)
        return ('#1f8a54', 'review on',
                'Review: paste and copy are both reviewed (green).\n\n' + common)

    def _update_security_indicator(self):
        for lamp, level, axis in (
                (self.sec_display, self._display_level(), 'Display'),
                (self.sec_mode, self._mode_level(), 'Mode'),
                (self.sec_osc, self._osc_level(), 'OSC'),
                (self.sec_review, self._review_level(), 'Review')):
            colour, short, _detail = level
            lamp.setIcon(_dot_icon(colour))
            lamp.setText(' ' + short)
            lamp.setToolTip(axis + ': ' + short + ' -- click for details')

    def _show_security_details(self):
        detail = (self._display_level()[2] + '\n\n' + self._mode_level()[2]
                  + '\n\n' + self._osc_level()[2] + '\n\n' + self._review_level()[2])
        # Opening the details acknowledges the unreviewed-risk warning: clear the red
        # lamp back to its config colour (green/yellow).
        if self._unreviewed_risk:
            self._unreviewed_risk = False
            self._update_security_indicator()
        dialog = QDialog(self)
        dialog.setWindowTitle('Security level')
        layout = QVBoxLayout(dialog)
        # read-only, selectable so the explanation can be copied and discussed
        body = QPlainTextEdit(detail)
        body.setReadOnly(True)
        body.setMinimumSize(480, 300)
        layout.addWidget(body)
        buttons = QHBoxLayout()
        buttons.addStretch(1)
        copy = QPushButton('Copy')
        copy.clicked.connect(lambda: cast(QClipboard, QApplication.clipboard()).setText(detail))
        buttons.addWidget(copy)
        close = QPushButton('Close')
        close.clicked.connect(dialog.accept)
        buttons.addWidget(close)
        layout.addLayout(buttons)
        _select_labels(dialog, self._ui_scale)
        dialog.exec()

    def set_allow_title(self, enabled):
        # allow_title is the LEGACY combined control for osc_title + osc_notify, so a
        # lock on EITHER granular key (or on allow_title itself) must refuse it -- else
        # this control bypasses a granular osc_title/osc_notify lock (set_osc guards
        # both directions; this is the reverse gap).
        if self._locked & {'allow_title', 'osc_title', 'osc_notify'}:
            return                        # admin-locked; not user-changeable
        term = self.current()
        if term is not None:
            term.apply_allow_title(enabled)
            # refresh the tab-bar line-2 now: disabling must drop a still-showing
            # program title immediately, not leave a stale (possibly spoofed) title
            # up until some later, unrelated label refresh.
            self._refresh_tab_label(term)
        self._default_allow_title = bool(enabled)
        # Sync the granular OSC defaults that seed NEW tabs (_apply_osc_defaults reads
        # _osc_defaults), mirroring set_osc's reverse sync -- else unchecking the legacy
        # "Allow title" leaves osc_title/osc_notify True for any tab opened afterward,
        # so a title spoof / fake notification still reaches new tabs.
        self._osc_defaults['osc_title'] = bool(enabled)
        self._osc_defaults['osc_notify'] = bool(enabled)
        self.act_title.setChecked(enabled)
        if enabled:
            # letting titles/notifications through answers the OSC "was ignored"
            # notice, so it is no longer valid.
            self._clear_advisories('osc')
        self._persist()

    def _on_tab_title(self, term, title):
        if title:
            self._prog_titles[term] = title
            self._refresh_tab_label(term)

    def _on_notify(self, text):
        # passive, non-intrusive: a timed status-bar message, already ASCII-safe
        self.statusBar().showMessage('Notification: ' + text, 6000)

    # -- granular OSC features ------------------------------------------------
    def _apply_osc_defaults(self, term):
        for key, enabled in self._osc_defaults.items():
            term.apply_osc(key, enabled)
        term.set_clipboard_read_always(self._osc_clipboard_read_always)

    def set_clipboard_read_always(self, on):
        """Global 'always allow clipboard read' default. Applies to every tab (an
        explicit per-tab decision still wins) and to new tabs."""
        if 'osc_clipboard_read_always' in self._locked:
            return
        self._osc_clipboard_read_always = bool(on)
        self.act_clip_read_always.setChecked(bool(on))
        for t in self._real_terms():
            t.set_clipboard_read_always(bool(on))
        self._persist()

    def _bell_sound_locked(self):
        return 'bell' in self._locked or 'bell_sound' in self._locked

    def set_bell_sound(self, path):
        """Set the audible-channel sound file (accepted only inside an allowed
        directory), apply it to every tab, and persist."""
        if self._bell_sound_locked():
            return
        self._default_bell_sound = sound_file_allowed(path) or ''   # RESOLVED realpath
        for t in self._real_terms():
            t.apply_bell_sound(self._default_bell_sound)
        if hasattr(self, 'act_bell_sound'):
            self.act_bell_sound.setText(self._bell_sound_label())
        self._persist()

    def _bell_sound_label(self):
        if self._default_bell_sound:
            return 'Sound file: ' + os.path.basename(self._default_bell_sound) + '...'
        return 'Sound file (beep)...'

    def _pick_bell_sound(self):
        if self._bell_sound_locked():
            return
        start = next((d for d in BELL_SOUND_DIRS if os.path.isdir(d)),
                     BELL_SOUND_DIRS[0])
        path, _ = QFileDialog.getOpenFileName(
            self, 'Choose bell sound', start, 'Sound files (*.wav *.ogg)')
        if not path:
            return
        if not sound_file_allowed(path):
            QMessageBox.warning(
                self, 'Sound file not allowed',
                'The bell sound must be a file inside an allowed folder:\n\n  '
                + '\n  '.join(BELL_SOUND_DIRS)
                + '\n\nCopy the file into one of these and try again.')
            return
        self.set_bell_sound(path)

    def _tray_icon(self):
        """The shared system-tray icon. Created lazily on first use, but ONLY when
        the tray is enabled in settings (opt-in, default off) AND this window is the
        group PRIMARY -- so multiple coexisting windows never stack multiple icons
        (the reported second-icon class). Returns None if the tray is disabled, this
        window is non-primary, or the platform has no tray."""
        if not self._systray or not self._is_primary:
            return None
        if self._tray is None:
            from PyQt6.QtWidgets import QSystemTrayIcon
            if not QSystemTrayIcon.isSystemTrayAvailable():
                return None
            self._tray = QSystemTrayIcon(self.windowIcon(), self)
            self._tray.setToolTip('secure-terminal')   # a fixed string, never output
            self._tray.setContextMenu(self._build_tray_menu())
            self._tray.activated.connect(self._on_tray_activated)
            self._tray.show()
        return self._tray

    def _sync_tray_presence(self):
        """Create or drop the tray icon to match the current state: shown only when
        the tray is enabled AND this window is the group primary. Idempotent -- safe
        to call at startup, on a systray toggle, and when the primary role is set."""
        if self._systray and self._is_primary:
            self._tray_icon()
        elif self._tray is not None:
            self._tray.hide()
            self._tray = None

    def _apply_primary(self, is_primary):
        """main() reports whether this launch became the group primary. Only the
        primary shows the single tray icon; a coexisting / non-primary window
        suppresses it, so N windows never stack N icons."""
        self._is_primary = bool(is_primary)
        self._sync_tray_presence()

    def _enter_tray_mode(self):
        """--tray login autostart: run HIDDEN with the tray icon + the clipboard
        sanitizer armed, in this single app process (window not shown; close-to-tray
        keeps it alive). The caller (main()) has already confirmed a system tray is
        available AND that no admin systray lock forbids it. Forces the tray on for this
        session WITHOUT persisting (a launch mode, not a settings change)."""
        self._systray = True
        # Display-only: block signals so setChecked does not emit `toggled` -> set_systray
        # -> _persist, which would write systray=true to the user config and leave the tray
        # permanently on for later NORMAL launches (breaking the no-persist contract above).
        _blocked = self.act_systray.blockSignals(True)
        self.act_systray.setChecked(True)
        self.act_systray.blockSignals(_blocked)
        self._sync_tray_presence()          # we are the primary -> the single icon
        self._update_bell_tray_action()
        self.set_clip_run(True)             # arm the in-process sanitizer (admin-lock aware)

    def _build_tray_menu(self):
        """The tray context menu: SAFE, fixed actions only. Nothing here is derived
        from program output -- a tray surface is out-of-grid and trusted-looking, so
        untrusted text on it could phish. Show/Hide, New Tab, Quit."""
        from PyQt6.QtWidgets import QMenu
        menu = QMenu(self)
        cast(QAction, menu.addAction('Show / Hide window')).triggered.connect(
            self._toggle_window_visibility)
        cast(QAction, menu.addAction('New Tab')).triggered.connect(
            lambda: (self._restore_window(), self.new_tab()))
        menu.addSeparator()
        cast(QAction, menu.addAction('Quit')).triggered.connect(self._quit_from_tray)
        return menu

    def _quit_from_tray(self):
        """An explicit Quit really tears down, even when close-to-tray would otherwise
        keep the background sanitizer alive: set the flag closeEvent checks, then close."""
        self._really_quit = True
        self.close()

    def _on_tray_activated(self, reason):
        from PyQt6.QtWidgets import QSystemTrayIcon
        if reason == QSystemTrayIcon.ActivationReason.Trigger:
            self._toggle_window_visibility()

    def _toggle_window_visibility(self):
        if self.isVisible() and not self.isMinimized():
            self.hide()
        else:
            self._restore_window()

    def _restore_window(self):
        # Clear only the minimized bit, preserving maximized / full-screen state --
        # showNormal() would shrink a maximized or full-screen window on restore.
        self.setWindowState(self.windowState() & ~Qt.WindowState.WindowMinimized)
        self.show()
        self.raise_()
        self.activateWindow()

    def _window_state(self):
        """The current window geometry as a base64 string (Qt saveGeometry keeps
        the size AND the maximized/full-screen state), for the saved session."""
        return self.saveGeometry().toBase64().data().decode('ascii')

    def _restore_window_geometry(self):
        """Reopen at the last session's window size + maximized state. A no-op when
        session persistence is off, nothing was saved, or this is an unnamed throwaway
        (--new-instance) window (keeps the default size; nothing to restore)."""
        if not self._persist_session or self._throwaway:
            return
        blob = session.load_window()
        if isinstance(blob, str) and blob:
            # base64 is ASCII; a non-str or non-ASCII blob in a corrupt / hand-edited
            # session would crash .encode('ascii') and abort startup. Coerce with
            # 'ignore' -- a mangled blob then yields invalid base64, a harmless no-op
            # restore (keeps the default geometry), never an exception.
            self.restoreGeometry(QByteArray.fromBase64(blob.encode('ascii', 'ignore')))

    def _connect_bell_tray(self, term):
        term.bell_tray.connect(lambda label: self._on_bell_tray(term, label))
        term.bell_tab.connect(lambda: self._on_bell_tab(term))
        term.activity.connect(lambda: self._on_activity(term))

    def _on_activity(self, term):
        """Output arrived on a tab. Mark it ONLY while it is a BACKGROUND tab -- the
        focused tab needs no 'unseen output' marker. Fires per output chunk, so
        mark_activity is idempotent (no repaint once set)."""
        if term is self.current():
            return
        index = self.tabs.indexOf(term)
        if index >= 0:
            self.tabs.tabBar().mark_activity(index)

    def _on_bell_tab(self, term):
        """A bell rang with the 'tab' channel on: mark the tab (a trusted glyph +
        a short pulse), but only while it is a BACKGROUND tab -- a bell on the
        focused tab needs no marker (you are already looking at it), and it would
        be cleared on the next chrome sync anyway. The marker carries no program
        text; the flood rate-limit lives in Terminal._ring()."""
        if term is self.current():
            return
        index = self.tabs.indexOf(term)
        if index >= 0:
            self.tabs.tabBar().mark_bell(index)

    def _on_bell_tray(self, term, _label):
        from PyQt6.QtWidgets import QSystemTrayIcon
        tray = self._tray_icon()
        if tray is None:
            return
        # Only TRUSTED text in the notification: the user-set tab name, else a
        # generic locator. NEVER the program-set title (_label) -- untrusted output
        # must not reach this out-of-grid, trusted-looking surface (the whole threat
        # model is "output lies"; a "Bell: <arbitrary text>" popup is a phish vector).
        name = self._user_titles.get(term)
        if not name:
            index = self.tabs.indexOf(term)
            name = 'tab %d' % (index + 1) if index != -1 else 'a background tab'
        tray.showMessage('secure-terminal', 'Bell in ' + name,
                         QSystemTrayIcon.MessageIcon.Information, 3000)

    def set_systray(self, enabled):
        """Enable/disable the opt-in system-tray icon (default off). Turning it off
        removes any existing icon; the 'tray' bell channel follows suit."""
        if 'systray' in self._locked:
            return
        enabled = bool(enabled)
        if enabled:
            from PyQt6.QtWidgets import QSystemTrayIcon
            if not QSystemTrayIcon.isSystemTrayAvailable():
                # Don't present the feature as active where the desktop has no tray:
                # the icon can't show and popups would be silently discarded.
                self._systray = False
                self.act_systray.setChecked(False)
                self._update_bell_tray_action()
                self.statusBar().showMessage(
                    'No system tray is available on this desktop.', 8000)
                return
        self._systray = enabled
        self.act_systray.setChecked(enabled)
        self._sync_tray_presence()     # create/drop now, so the effect is immediate
        if not enabled:
            # Coupling: the clipboard watcher is a tray app, so turning the tray OFF
            # also disables its start-on-login -- autostarting it with no tray just
            # makes it exit (it never runs invisibly). Only touch the override when
            # it was actually enabled, so this does not write on every toggle.
            from secure_terminal import clipboard_watch   # noqa: PLC0415
            if clipboard_watch.autostart_enabled():
                clipboard_watch.set_autostart(False)
        self._update_bell_tray_action()
        self._persist()

    def _update_bell_tray_action(self):
        """The 'Tray popup' bell channel needs the tray enabled; grey it out (with a
        hint) when the tray is off, so it is never a silent dead setting. An admin
        'bell' lock, if present, already governs it and wins."""
        act = self._bell_actions.get('tray')
        if act is None or 'bell' in self._locked:
            return
        act.setEnabled(self._systray)
        tip = self._bell_tray_base_tip
        if not self._systray:
            tip += ('\n\nEnable the system tray (Settings > Global Settings > System '
                    'tray icon) to use this channel.')
        act.setToolTip(tip)

    # -- clipboard sanitizer (in-process; shares this window's single tray icon) --
    def _clip_controls_enabled(self):
        """The clipboard sanitizer is tray-coupled, so its Run / Start-on-login
        controls make sense only when the user wants a tray AND one is available --
        the systray <-> autostart coupling. Turning trays off disables them (and
        clears autostart in set_systray)."""
        from PyQt6.QtWidgets import QSystemTrayIcon   # noqa: PLC0415
        return bool(self._systray) and QSystemTrayIcon.isSystemTrayAvailable()

    def _refresh_clipboard_menu(self, menu):
        menu.clear()
        self._populate_clipboard_menu(menu)

    def _populate_clipboard_menu(self, menu):
        """Fill a Clipboard-sanitizer menu with FRESH actions reflecting the live
        state (is the watcher running, the warn-any setting, autostart). Shared by the
        View submenu (repopulated on show) and the right-click context menu."""
        from secure_terminal import clipboard_watch   # noqa: PLC0415
        enabled = self._clip_controls_enabled()
        run_act = menu.addAction('Run in the background')
        run_act.setCheckable(True)
        run_act.setChecked(self._clip_bg_watcher is not None)
        # gated HERE as well as in the setter (like warn_act below): an admin-locked
        # control must be un-clickable from this ephemeral tray menu, not only refused.
        run_act.setEnabled(enabled and 'clip_run' not in self._locked)
        run_act.setToolTip(
            'Start / stop the background clipboard watcher: it pops a review only '
            'when copied text hides deceptive Unicode.' if enabled else
            'Needs the system tray on.')
        run_act.toggled.connect(self.set_clip_run)
        warn_act = menu.addAction('Warn on any non-ASCII')
        warn_act.setCheckable(True)
        warn_act.setChecked(self._clip_warn_any)
        warn_act.setToolTip('Off: warn only on hidden/deceptive characters. '
                            'On: warn on any non-ASCII (accents, CJK, emoji) too.')
        # this ephemeral tray action is rebuilt each menu open, so it is gated HERE
        # rather than in _apply_locks: a locked clip_warn_any must be un-clickable from
        # the tray too, not only refused by set_clip_warn_any (the #6 bypass gap).
        warn_act.setEnabled('clip_warn_any' not in self._locked)
        warn_act.toggled.connect(self.set_clip_warn_any)
        menu.addAction('Review clipboard now').triggered.connect(self._clip_review_now)
        menu.addSeparator()
        auto_act = menu.addAction('Start on login')
        auto_act.setCheckable(True)
        auto_act.setChecked(clipboard_watch.autostart_enabled())
        auto_act.setEnabled(enabled and 'clip_autostart' not in self._locked)
        auto_act.toggled.connect(self.set_clip_autostart)

    def set_clip_run(self, on):
        """Start or stop the background clipboard sanitizer. Runs IN-PROCESS (a
        continuous ClipboardWatcher held on self) sharing this window's single tray
        icon -- never a separate daemon process with a second icon. Close-to-tray
        (closeEvent) keeps it alive after the window is hidden; an explicit Quit stops
        it. Idempotent."""
        if 'clip_run' in self._locked:
            return                        # admin-locked; not user-changeable
        from secure_terminal import clipboard_watch   # noqa: PLC0415
        if on:
            if self._clip_bg_watcher is None:
                self._clip_bg_watcher = clipboard_watch.ClipboardWatcher(
                    QApplication.instance(), theme=self._default_theme,
                    any_mode=self._clip_warn_any, watch=True)
        elif self._clip_bg_watcher is not None:
            self._clip_bg_watcher.stop()
            self._clip_bg_watcher = None

    def set_clip_warn_any(self, on):
        if 'clip_warn_any' in self._locked:
            return                        # admin-locked; not user-changeable
        self._clip_warn_any = bool(on)
        ## Persist with a single-key write (not the bulk _persist) so a concurrent
        ## config write by another instance does not clobber the value.
        settings.set_user_key('clip_warn_any', 'true' if on else 'false')
        if self._clip_bg_watcher is not None:
            self._clip_bg_watcher.set_any_mode(self._clip_warn_any)   # live-update the watcher

    def _clip_review_now(self):
        """Review whatever is on the clipboard now, in-process. Held on self so the
        popup survives until the user resolves it."""
        from secure_terminal import clipboard_watch   # noqa: PLC0415
        # Re-invoking this while a previous review popup is still open would reassign
        # self._clip_reviewer and silently GC the first ClipboardWatcher (and its
        # unresolved popup) -- the pending review would vanish with no notice. If one is
        # still open, re-raise it instead of discarding it.
        existing = getattr(self, '_clip_reviewer', None)
        if existing is not None and existing.review_is_open():
            existing.raise_popup()
            return
        self._clip_reviewer = clipboard_watch.ClipboardWatcher(
            QApplication.instance(), theme=self._default_theme,
            any_mode=self._clip_warn_any, watch=False)
        self._clip_reviewer.review_now()

    def set_clip_autostart(self, on):
        if 'clip_autostart' in self._locked:
            return                      # admin-locked; not user-changeable
        from secure_terminal import clipboard_watch   # noqa: PLC0415
        if on and not self._clip_controls_enabled():
            return                      # cannot autostart a tray watcher without a tray
        clipboard_watch.set_autostart(bool(on))

    def add_terminal_context_actions(self, menu):
        """Append the app-level toggles (system tray + clipboard sanitizer) to a
        terminal widget's right-click menu, so they are reachable there too. Called
        by SecureTerminal._reviewed_context_menu through self.window()."""
        menu.addSeparator()
        tray_act = menu.addAction('System tray icon')
        tray_act.setCheckable(True)
        tray_act.setChecked(self._systray)
        tray_act.toggled.connect(self.set_systray)
        self._populate_clipboard_menu(menu.addMenu('Clipboard sanitizer'))

    def _on_cwd_changed(self, term, path):
        # OSC 7 working directory changed (only when osc_cwd is enabled): remember the
        # reported path and refresh the tab's UNIFIED tooltip, which shows it (html-escaped)
        # on the cwd line -- instead of CLOBBERING the whole tooltip with a bare unlabeled
        # path. The OSC-7 value is kept (it is the only cwd source for a remote/ssh session);
        # _tab_tooltip escapes it, and falls back to the real /proc cwd when none was reported.
        self._osc_cwd[term] = path
        self._refresh_tab_label(term)

    def _on_clipboard_read_requested(self, term):
        """A program in `term` asked to READ the clipboard (OSC 52). Ask the user
        for this tab; the two Allow buttons are disabled for the paste delay so a
        stray Enter cannot wave them through, and the default is Deny-once. Four
        choices -- allow or deny, ONCE (this request) or ALWAYS (remembered for the
        tab). Closing the dialog denies once. The choice is recorded on the tab."""
        # Only the ACTIVE tab may raise this consent, mirroring _show_review's gate: a
        # background tab popping a modal over the focused one is context-confusion (the
        # user could approve believing it belongs to the tab they are looking at). Resolve
        # the pending request as deny-once WITHOUT a prompt -- grant_clipboard_read resets
        # the tab to un-decided, so a later read (once the tab is focused) asks properly. A
        # bare return would strand the tab in 'pending' forever (no reply, no re-ask).
        if term is not self.current():
            if self._tab_is_live(term):
                term.grant_clipboard_read(SecureTerminal.CLIP_DENY_ONCE)
            return
        index = self.tabs.indexOf(term)
        name = self._user_titles.get(term) or (
            self.tabs.tabText(index) if index != -1 else 'this tab')
        name = name.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
        dialog = QDialog(self)
        dialog.setWindowTitle('Clipboard read request')
        layout = QVBoxLayout(dialog)
        msg = QLabel(
            'A program in <b>%s</b> is asking to READ your system clipboard '
            '(OSC&nbsp;52).<br><br>Your clipboard may hold passwords, keys or other '
            'secrets, and the contents would be sent to that program.<br><br>'
            '<b>Once</b> answers only this request; <b>Always</b> remembers your '
            'choice for this tab. Only allow if you trust everything running here: '
            'any output, including a log you merely view, could then read your '
            'clipboard.' % name)
        msg.setTextFormat(Qt.TextFormat.RichText)
        msg.setWordWrap(True)
        layout.addWidget(msg)

        # Closing the dialog (Esc / window close) is the safe default: deny once.
        result = {'decision': SecureTerminal.CLIP_DENY_ONCE}

        def _choose(decision):
            result['decision'] = decision
            dialog.accept()

        buttons = QHBoxLayout()
        deny_once = QPushButton('Deny once')
        deny_once.setDefault(True)                 # the safe default
        deny_once.clicked.connect(lambda: _choose(SecureTerminal.CLIP_DENY_ONCE))
        deny_always = QPushButton('Always deny (this tab)')
        deny_always.clicked.connect(lambda: _choose(SecureTerminal.CLIP_DENY_ALWAYS))
        buttons.addWidget(deny_once)
        buttons.addWidget(deny_always)
        buttons.addStretch(1)
        allow_once = QPushButton()
        allow_once.setEnabled(False)
        allow_once.clicked.connect(lambda: _choose(SecureTerminal.CLIP_ALLOW_ONCE))
        allow_always = QPushButton()
        allow_always.setEnabled(False)
        allow_always.clicked.connect(lambda: _choose(SecureTerminal.CLIP_ALLOW_ALWAYS))
        buttons.addWidget(allow_once)
        buttons.addWidget(allow_always)
        layout.addLayout(buttons)

        secs = max(1, int(self._paste_delay))
        state = {'left': secs}

        def _sync():
            suffix = '' if state['left'] <= 0 else ' (%d)' % state['left']
            allow_once.setText('Allow once' + suffix)
            allow_always.setText('Always allow (this tab)' + suffix)

        def _tick():
            state['left'] -= 1
            if state['left'] <= 0:
                allow_once.setEnabled(True)
                allow_always.setEnabled(True)
                countdown.stop()
            _sync()
        _sync()
        countdown = QTimer(dialog)
        countdown.timeout.connect(_tick)
        countdown.start(1000)
        _select_labels(dialog, self._ui_scale)
        dialog.exec()
        # The tab's shell can exit DURING this modal (an OSC 52 read request then
        # `exit`), whose _on_shell_exited->close_tab deletes term; grant_clipboard_read
        # on the freed C++ object would RuntimeError out of the Qt slot and abort the
        # WHOLE app. Skip the grant if the tab closed during the dialog -- deny-by-default
        # already holds, so no clipboard byte was released.
        if self._tab_is_live(term):
            term.grant_clipboard_read(result['decision'])

    def set_scrollback(self, lines):
        if 'scrollback' in self._locked:
            return                        # admin-locked; not user-changeable
        self._scrollback = int(lines)
        for t in self._real_terms():
            t.apply_scrollback(lines)
        self._persist()

    def set_paste_delay(self, seconds):
        if 'paste_delay' in self._locked:
            return                        # admin-locked; not user-changeable
        self._paste_delay = int(seconds)
        for t in self._real_terms():
            t.apply_paste_delay(seconds)
        self._sync_paste_delay_menu()
        self._persist()

    def set_escape_limit(self, limit):
        if 'escape_limit' in self._locked:
            return                        # admin-locked; not user-changeable
        self._escape_limit = max(0, int(limit))
        for t in self._real_terms():
            t.apply_escape_limit(self._escape_limit)
        self._persist()

    def _sync_paste_delay_menu(self):
        """Reflect the current paste delay in the Paste delay actions.
        They are built once, so a change via the settings dialog (or a custom
        config value outside the presets) would otherwise leave a stale or missing
        mark. A non-preset value leaves every entry unchecked."""
        for secs, act in getattr(self, '_paste_delay_actions', {}).items():
            want = secs == self._paste_delay
            if act.isChecked() != want:
                act.setChecked(want)

    # The two captures share one writer each, differing only in the text getter:
    #   Transcript      -> scrollback_text(): append-only history, alt grid EXCLUDED
    #   Current Screen  -> transcript_text():  the live current frame (incl. a TUI app)
    # Both getters are lossless plain ASCII (Box names each neutralized character inline
    # <U+XXXX NAME> rather than collapsing to '_'), so a saved file is safe to open
    # anywhere, unlike a normal terminal's raw log.
    def save_transcript(self):
        self._save_capture('Save Transcript', 'secure-terminal-transcript',
                           SecureTerminal.scrollback_text)

    def save_current_screen(self):
        self._save_capture('Save Current Screen', 'secure-terminal-screen',
                           SecureTerminal.transcript_text)

    def save_state_dump(self):
        self._save_capture('Save Screen State Dump', 'secure-terminal-state-dump',
                           SecureTerminal.dump_state)

    def open_transcript(self):
        self._open_capture('transcript', SecureTerminal.scrollback_text)

    def open_current_screen(self):
        self._open_capture('screen', SecureTerminal.transcript_text)

    def open_state_dump(self):
        self._open_capture('state-dump', SecureTerminal.dump_state)

    def copy_transcript_path(self):
        """Write this tab's scrollback to the app's default transcript file and show its
        path with a one-click copy, so it can be found or shared without hunting."""
        self._copy_capture_path(
            'Transcript file path', "This tab's transcript file:",
            'transcript', SecureTerminal.scrollback_text)

    def copy_current_screen_path(self):
        """Write this tab's CURRENT SCREEN to the app's default screen file and show its
        path with one-click copy -- the screen counterpart of copy_transcript_path."""
        self._copy_capture_path(
            'Screen file path', "This tab's current-screen file:",
            'screen', SecureTerminal.transcript_text)

    def copy_state_dump_path(self):
        """Write this tab's full-fidelity STATE DUMP (grid + per-cell attributes) to the
        app's default state-dump file and show its path with one-click copy -- the file to
        hand a reviewer for a render bug the plain screen/transcript cannot show."""
        self._copy_capture_path(
            'State dump file path', "This tab's state dump file:",
            'state-dump', SecureTerminal.dump_state)

    def _copy_capture_path(self, title, heading, stem, getter):
        """Write getter(current tab) to that tab's per-id state-dir file `stem`-<id>.txt
        (refreshed NOW so the shown path always names a real, current file), then show
        that path with a one-click copy. Independent of any env var; names the SAME
        per-tab file the matching Open action writes (the one place AppArmor permits
        writes). Single builder shared by the transcript / screen / state-dump actions."""
        term = self.current()
        if term is None or not self._tab_is_live(term):
            return
        path = session.tab_file(stem, self._tab_ids[term])
        try:
            session.ensure_state_dir()
            # 0600 (on CREATE) + O_NOFOLLOW, exactly as the matching Open action writes it;
            # a planted symlink at the target fails the open rather than redirecting. The
            # owner-only guarantee comes from ensure_state_dir's 0700 dir (+ the AppArmor
            # confinement on these writes), not the per-file mode -- 0600 does not re-tighten
            # a pre-existing looser file, but no other user can reach one inside the 0700 dir.
            fd = os.open(path,
                         os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'w', encoding='utf-8') as handle:
                handle.write(getter(term))
        except OSError as exc:
            QMessageBox.warning(
                self, title,
                'Could not write the file:\n%s\n\n%s' % (path, exc.strerror or exc))
            return
        dlg = QDialog(self)
        dlg.setWindowTitle(title)
        lay = QVBoxLayout(dlg)
        lay.addWidget(QLabel(heading, dlg))
        field = QLineEdit(path, dlg)     # read-only + selectable: copy by hand too
        field.setReadOnly(True)
        field.setCursorPosition(0)
        lay.addWidget(field)
        row = QHBoxLayout()
        copied = QLabel('', dlg)
        copy_btn = QPushButton('&Copy path', dlg)
        # Copy does NOT close the dialog, so the confirmation is visible; the path is
        # a plain ASCII filesystem path (no untrusted bytes), safe to place verbatim.

        def _copy_path(_checked=False):
            cast(QClipboard, QApplication.clipboard()).setText(path)
            copied.setText('Copied.')
        copy_btn.clicked.connect(_copy_path)
        close_btn = QPushButton('Close', dlg)
        close_btn.clicked.connect(dlg.accept)
        row.addWidget(copy_btn)
        row.addWidget(copied)
        row.addStretch(1)
        row.addWidget(close_btn)
        lay.addLayout(row)
        dlg.exec()

    def _save_capture(self, title, stem, getter):
        term = self.current()
        if term is None:
            return
        # Per-tab default name so the pre-filled Save target does not collide between
        # tabs; the user still picks the final path (this is a user document, not
        # app-managed state -- it is NOT auto-purged on tab close).
        default_name = '%s-%d.txt' % (stem, self._tab_ids[term])
        # Open the dialog IN a folder the AppArmor profile permits writes to (the
        # app's state dir): the home directory is confined read-only, so defaulting
        # there (Qt's default) offers only locations the save would then be denied.
        try:
            session.ensure_state_dir()
            start_path = os.path.join(session._state_dir(), default_name)
        except OSError:
            start_path = default_name
        path, _ = QFileDialog.getSaveFileName(
            self, title, start_path, 'Text files (*.txt);;All files (*)')
        if not path:
            return
        # The tab's shell may have exited during the save dialog, deleting term;
        # a getter on the freed C++ object would then crash.
        if not self._tab_is_live(term):
            return
        try:
            # O_NOFOLLOW + 0600: a symlink planted at the chosen path (the pre-filled
            # default is predictable) must fail the open -- caught below and reported --
            # never silently follow-and-overwrite the link target. Owner-only, matching
            # every sibling transcript writer (_open_capture, copy_transcript_path,
            # the dump-state file). An existing REGULAR file the user picked is still
            # truncated and written; only a symlink final component is refused.
            fd = os.open(path,
                         os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'w', encoding='utf-8') as handle:
                handle.write(getter(term))
        except OSError as exc:
            # A denied/failed save must TELL the user, never vanish -- a silently
            # swallowed AppArmor denial (writing outside the state dir) looks
            # exactly like a successful save. Name the reason and the writeable dir.
            QMessageBox.warning(
                self, title,
                'Could not save to:\n%s\n\n%s\n\nWrites are confined to %s -- '
                'choose a location there.'
                % (path, exc.strerror or exc, session._state_dir()))

    def _open_capture(self, stem, getter):
        term = self.current()
        if term is None or not self._tab_is_live(term):
            return
        # Hand the text to the system default viewer/editor (xdg-open via Qt), no dialog.
        # Written to this tab's per-id file under the app's XDG state dir: the shipped
        # AppArmor profile allows ~/.local/state/secure-terminal/** but NOT /tmp, and
        # reusing one file per tab (rather than a fresh temp each time) keeps sensitive
        # history from accumulating. ensure_state_dir + 0o600 keep it owner-only; an
        # OSError must NOT propagate out of this Qt slot and take the whole window (all
        # tabs) down with it. The file is unlinked when the tab closes (purge_tab_files).
        path = session.tab_file(stem, self._tab_ids[term])
        try:
            session.ensure_state_dir()
            # O_NOFOLLOW: refuse to follow a symlink at the target (defence in depth; the
            # shipped AppArmor profile already confines writes to the state dir). A planted
            # symlink then fails the open, caught below -- never an arbitrary-file overwrite.
            fd = os.open(path,
                         os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'w', encoding='utf-8') as handle:
                handle.write(getter(term))
        except OSError:
            return
        QDesktopServices.openUrl(QUrl.fromLocalFile(path))

    def _apply_locks(self):
        """Reflect admin-locked settings in the UI: disable the controls the user
        cannot change (greyed out with a note), and warn once if the user's own
        config tried to override a lock (that override was ignored)."""
        note = '\n\nLocked by the system administrator (a privileged drop-in in ' \
               '/etc/secure-terminal.d).'
        gated = [
            ('unicode_mode', list(self._mode_actions.values())),
            ('colors', [self.act_colors]),
            ('colored_markings', [self.act_markings]),
            ('auto_tab_colors', [self.act_auto_tab_colors]),
            ('osc_notice', [self.act_osc_notice]),
            # the per-TYPE notice toggles: set_osc_notice_type refuses a locked
            # osc_notice_off change, so they must be greyed too -- else each sits
            # clickable, showing a tick the click never applies (a UI that lies).
            ('osc_notice_off', list(self._osc_notice_actions.values())),
            ('tui_autobox_notice', [self.act_tui_autobox_notice]),
            ('osc_clipboard_read_always', [self.act_clip_read_always]),
            ('tui', [self.act_tui]),
            ('allow_title', [self.act_title]),
            ('bell', list(self._bell_actions.values())
             + [self.act_bell_sound, self.act_bell_sound_clear]),
            ('bell_sound', [self.act_bell_sound, self.act_bell_sound_clear]),
            ('systray', [self.act_systray]),
            ('paste_warn', list(self._paste_warn_actions.values())),
            ('copy_warn', list(self._copy_warn_actions.values())),
            # These setters refuse a locked change, so their controls must be
            # disabled too: Qt updates a checkable action or a spin box BEFORE
            # the handler returns, so an ungated control would sit showing a
            # value that was never applied -- a UI that lies about the setting.
            ('theme', list(self._theme_actions.values())),
            ('paste_delay', list(self._paste_delay_actions.values())),
            ('scrollback', list(getattr(self, '_scrollback_actions', {}).values())),
            ('persist_session', [self.act_persist]),
            ('confirm_close', [self.act_confirm_close]),
            # momentary triggers (no checked state to lie), greyed only so a
            # locked zoom is un-clickable in the View menu too, matching the
            # greyed zoom_box spin below.
            ('zoom', [self.act_zin, self.act_zout, self.act_zreset]),
            # the font picker's setter (set_font_family) refuses a locked change, so
            # gate its trigger too -- else the dialog opens and silently discards the
            # pick, a UI that lies about the font.
            ('font_family', [self.act_font]),
        ] + [(k, [self._osc_actions[k]]) for k in self._osc_actions]
        # a legacy allow_title lock also greys the granular title + notify controls
        if 'allow_title' in self._locked:
            gated += [('allow_title', [self._osc_actions[k]])
                      for k in ('osc_title', 'osc_notify') if k in self._osc_actions]
        # the REVERSE: a granular osc_title/osc_notify lock greys the legacy combined
        # "Allow title" control, which set_allow_title now refuses -- so it must not sit
        # clickable-but-inert (the #3 bypass gap).
        gated += [('osc_title', [self.act_title]), ('osc_notify', [self.act_title])]
        for key, actions in gated:
            if key in self._locked:
                for act in actions:
                    act.setEnabled(False)
                    # Some actions are gated by TWO lock keys (act_title by allow_title +
                    # osc_title/osc_notify; the bell-sound actions by bell + bell_sound), so
                    # append the note only once -- else it is concatenated back-to-back.
                    if note not in act.toolTip():
                        act.setToolTip(act.toolTip() + note)
        # disable the matching toolbar chip groups too, so a locked setting is
        # visibly un-clickable in both the menu and the toolbar.
        for key, buttons in (('unicode_mode', self._mode_buttons),
                             ('colors', self._colors_buttons),
                             ('tui', self._tui_buttons)):
            if key in self._locked:
                for btn in buttons.values():
                    btn.setEnabled(False)
                    btn.setToolTip(btn.toolTip() + note)
        # the zoom control is a spin box, not an action, so it is gated here
        zoom_box = getattr(self, 'zoom_box', None)
        if zoom_box is not None and 'zoom' in self._locked:
            zoom_box.setEnabled(False)
            zoom_box.setToolTip(zoom_box.toolTip() + note)
        if self._locked_violations:
            keys = ', '.join(self._locked_violations)
            msg = ('These settings are locked by the administrator; your home '
                   'config for them was ignored: ' + keys)
            self.statusBar().showMessage(msg, 15000)
            sys.stderr.write('secure-terminal: ' + msg + '\n')

    # Every key the global Settings dialog can set, as
    # (config key, dialog field, attribute). One table so the lock check and the
    # store cannot fall out of step -- the whole reason a locked paste_warn was
    # once overridable from the dialog while its menu setter refused. Keys not
    # listed here are not settable from that dialog; their own set_* method owns
    # the lock check. test_mainwin drives this table against the _persist() key
    # set, so a persisted key that becomes dialog-settable without being added
    # here fails rather than silently escaping lock=.
    _GLOBAL_KEYS = (
        ('theme', 'theme', '_default_theme'),
        ('zoom', 'zoom', '_default_zoom'),
        ('unicode_mode', 'mode', '_default_mode'),
        ('font_family', 'font_family', '_default_font_family'),
        ('font_size', 'font_size', '_default_font_size'),
        ('ui_scale', 'ui_scale', '_ui_scale'),
        ('colors', 'colors', '_default_colors'),
        ('colored_markings', 'markings', '_default_markings'),
        ('line_editing', 'line_editing', '_default_line_editing'),
        ('tui', 'tui', '_default_tui'),
        ('osc_notice', 'osc_notice', '_osc_notice'),
        ('tui_autobox_notice', 'tui_autobox_notice', '_tui_autobox_notice'),
        ('scrollback', 'scrollback', '_scrollback'),
        ('paste_delay', 'paste_delay', '_paste_delay'),
        ('escape_limit', 'escape_limit', '_escape_limit'),
        ('paste_warn', 'paste_warn', '_paste_warn'),
        ('copy_warn', 'copy_warn', '_copy_warn'),
    )

    def _persist(self):
        # Merge-preserving: a key another process owns (clip_warn_any, set by the
        # clipboard-watch tray via settings.set_user_key) must survive this bulk
        # write, so update_user updates only these keys and keeps the rest. Pass the
        # STARTUP lock snapshot (self._locked): a key locked at launch is never
        # written back as a user override even if the admin unlocks it while open.
        settings.update_user({
            'theme': self._default_theme,
            'zoom': str(self._default_zoom),
            'unicode_mode': self._default_mode,
            'font_family': self._default_font_family,
            'font_size': str(self._default_font_size),
            'ui_scale': str(self._ui_scale),
            'colors': 'true' if self._default_colors else 'false',
            'line_editing': self._default_line_editing,
            'colored_markings': 'true' if self._default_markings else 'false',
            'auto_tab_colors': 'true' if self._auto_tab_colors else 'false',
            'scrollback': str(self._scrollback),
            'paste_delay': str(self._paste_delay),
            'escape_limit': str(self._escape_limit),
            'paste_warn': self._paste_warn,
            'copy_warn': self._copy_warn,
            'tui': 'true' if self._default_tui else 'false',
            'allow_title': 'true' if self._default_allow_title else 'false',
            'bell': ','.join(sorted(self._default_bell)),
            'bell_sound': self._default_bell_sound,
            'systray': 'true' if self._systray else 'false',
            'keybindings': ' '.join('%s=%s' % (i, self._keybindings[i])
                                    for i in sorted(self._keybindings)),
            'osc_notice': 'true' if self._osc_notice else 'false',
            'tui_autobox_notice': 'true' if self._tui_autobox_notice else 'false',
            'osc_clipboard_read_always': ('true' if self._osc_clipboard_read_always
                                          else 'false'),
            'osc_notice_off': ','.join(sorted(self._osc_notice_off)),
            'persist_session': 'true' if self._persist_session else 'false',
            'confirm_close': 'true' if self._confirm_close else 'false',
            **{k: 'true' if v else 'false' for k, v in self._osc_defaults.items()},
        }, defaults=_PERSIST_DEFAULTS, locked=self._locked)

    # -- chrome ---------------------------------------------------------------
    def _build_menu(self):
        bar = cast(QMenuBar, self.menuBar())

        file_menu = cast(QMenu, bar.addMenu('&File'))
        self.act_new = QAction(
            QIcon.fromTheme('tab-new', _letter_icon('+', '#5a5a5a')),
            'New &Tab', self)
        self._bind(self.act_new, 'new_tab', 'Ctrl+Shift+T')
        self.act_new.triggered.connect(lambda: self.new_tab())
        file_menu.addAction(self.act_new)

        # explicit-mode variants so a tab's CLI/TUI mode is chosen at creation
        # (the plain New Tab uses the window default). Grouped under act_new on
        # the toolbar as a dropdown.
        # unbound by default (Ctrl+Shift+C/V/T are taken); rebindable in the
        # Keyboard Shortcuts dialog.
        self.act_new_cli = QAction('New Tab (&CLI)', self)
        self._bind(self.act_new_cli, 'new_tab_cli', '')
        self.act_new_cli.setToolTip(
            'Open a tab in CLI (line) mode -- append-only, escapes stripped.')
        self.act_new_cli.triggered.connect(lambda: self.new_tab(tui=False))
        file_menu.addAction(self.act_new_cli)

        self.act_new_tui = QAction('New Tab (T&UI)', self)
        self._bind(self.act_new_tui, 'new_tab_tui', '')
        self.act_new_tui.setToolTip(TUI_TOOLTIP)
        self.act_new_tui.triggered.connect(lambda: self.new_tab(tui=True))
        file_menu.addAction(self.act_new_tui)

        self.act_new_cmd = QAction('New Tab &Running...', self)
        self._bind(self.act_new_cmd, 'new_command_tab', 'Ctrl+Shift+R')
        self.act_new_cmd.setToolTip(
            'Open a tab running a specific program (e.g. ssh host, tmux, claude) '
            'instead of the login shell.')
        self.act_new_cmd.triggered.connect(self.new_tab_running)
        file_menu.addAction(self.act_new_cmd)

        self.act_close = QAction(QIcon.fromTheme('window-close'),
                                 'C&lose Tab', self)
        self._bind(self.act_close, 'close_tab', 'Ctrl+Shift+W')
        self.act_close.triggered.connect(
            lambda: self.close_tab(self.tabs.currentIndex()))
        file_menu.addAction(self.act_close)

        self.act_save = QAction(QIcon.fromTheme('document-save'),
                                '&Save Transcript...', self)
        self._bind(self.act_save, 'save_transcript', 'Ctrl+Shift+S')
        self.act_save.setToolTip(
            "Save this tab's scrollback (its command history) to a file. A running "
            'full-screen program (vim, htop) is not part of the scrollback -- use Save '
            'Current Screen for that. Sanitized plain ASCII, safe to open anywhere.')
        self.act_save.triggered.connect(self.save_transcript)
        file_menu.addAction(self.act_save)

        self.act_open = QAction(QIcon.fromTheme('document-open'),
                                'Op&en Transcript...', self)
        self._bind(self.act_open, 'open_transcript', '')
        self.act_open.setToolTip(
            "Open this tab's scrollback in your system default text editor. "
            'Sanitized plain ASCII, so it is safe to open anywhere.')
        self.act_open.triggered.connect(self.open_transcript)
        file_menu.addAction(self.act_open)

        # No mnemonic: the File menu's letters are already saturated (a duplicate
        # would fail the no-dup-mnemonic gate); these two niche actions go without.
        self.act_save_screen = QAction(QIcon.fromTheme('document-save'),
                                       'Save Current Screen...', self)
        self._bind(self.act_save_screen, 'save_current_screen', '')
        self.act_save_screen.setToolTip(
            'Save what is on screen right NOW -- including a full-screen program (vim, '
            'htop) the scrollback does not capture. Sanitized plain ASCII, safe '
            'anywhere.')
        self.act_save_screen.triggered.connect(self.save_current_screen)
        file_menu.addAction(self.act_save_screen)

        self.act_open_screen = QAction(QIcon.fromTheme('document-open'),
                                       'Open Current Screen...', self)
        self._bind(self.act_open_screen, 'open_current_screen', '')
        self.act_open_screen.setToolTip(
            'Open what is on screen right NOW -- including a full-screen program -- in '
            'your system default text editor. Sanitized plain ASCII, safe anywhere.')
        self.act_open_screen.triggered.connect(self.open_current_screen)
        file_menu.addAction(self.act_open_screen)

        self.act_transcript_path = QAction('Copy Transcript File Pat&h...', self)
        self._bind(self.act_transcript_path, 'copy_transcript_path', '')
        self.act_transcript_path.setToolTip(
            "Write this tab's transcript to the app's default file (the same file Open "
            'Transcript uses, in the state directory), then show and copy its path in '
            'one click.')
        self.act_transcript_path.triggered.connect(self.copy_transcript_path)
        file_menu.addAction(self.act_transcript_path)

        # No mnemonic (File menu letters are saturated -- the no-dup-mnemonic gate). Screen
        # copy-path completes the pair with Save/Open Current Screen.
        self.act_screen_path = QAction('Copy Current Screen File Path...', self)
        self._bind(self.act_screen_path, 'copy_current_screen_path', '')
        self.act_screen_path.setToolTip(
            "Write what is on screen right NOW to the app's default screen file, then "
            'show and copy its path in one click. Sanitized plain ASCII, safe anywhere.')
        self.act_screen_path.triggered.connect(self.copy_current_screen_path)
        file_menu.addAction(self.act_screen_path)

        # The full-fidelity state dump (grid + per-cell bold/colour/cursor/modes): the file
        # to hand a reviewer for a render bug the plain screen/transcript cannot show.
        self.act_save_state = QAction(QIcon.fromTheme('document-save'),
                                      'Save Screen State Dump...', self)
        self._bind(self.act_save_state, 'save_state_dump', '')
        self.act_save_state.setToolTip(
            'Save the FULL terminal state -- every grid cell WITH its bold/colour '
            'attributes, cursor, modes and alt-screen. The file to attach to a render-bug '
            'report; the plain screen/transcript carries no attributes.')
        self.act_save_state.triggered.connect(self.save_state_dump)
        file_menu.addAction(self.act_save_state)

        self.act_open_state = QAction(QIcon.fromTheme('document-open'),
                                      'Open Screen State Dump...', self)
        self._bind(self.act_open_state, 'open_state_dump', '')
        self.act_open_state.setToolTip(
            'Open the FULL terminal state dump (grid + attributes) in your system default '
            'text editor.')
        self.act_open_state.triggered.connect(self.open_state_dump)
        file_menu.addAction(self.act_open_state)

        self.act_state_path = QAction('Copy State Dump File Path...', self)
        self._bind(self.act_state_path, 'copy_state_dump_path', '')
        self.act_state_path.setToolTip(
            "Write this tab's full state dump to the app's default file, then show and "
            'copy its path in one click.')
        self.act_state_path.triggered.connect(self.copy_state_dump_path)
        file_menu.addAction(self.act_state_path)

        file_menu.addSeparator()
        self.act_terminate = QAction(
            QIcon.fromTheme('process-stop', _letter_icon('X', '#d83933')),
            'Terminate &Program', self)
        self._bind(self.act_terminate, 'terminate', 'Ctrl+Shift+K')
        self.act_terminate.setToolTip(
            'Force-terminate the running program (SIGTERM, then SIGKILL). '
            'Use when Ctrl+C and Ctrl+\\ are ignored, e.g. a stuck full-screen '
            'program.')
        self.act_terminate.triggered.connect(self.terminate_foreground)
        file_menu.addAction(self.act_terminate)

        self.act_freeze = _checkable_action(
            QIcon.fromTheme('media-playback-pause', _letter_icon('P', '#1f8a54')),
            '&Freeze view', self)
        self._bind(self.act_freeze, 'freeze', 'Ctrl+Shift+B')
        self.act_freeze.setToolTip(
            'FREEZE the live view on the current frame so you can read it (or dump it) while the '
            'program keeps running -- a debugging aid for a buggy-looking CLI or TUI frame. Works '
            'in every display mode. Unfreeze to resume. Expanding modes (State/Reveal/Detail) freeze '
            'automatically in TUI, since a badge cannot fit a grid cell.')
        self.act_freeze.triggered.connect(
            lambda checked: self.set_frozen(checked))
        file_menu.addAction(self.act_freeze)

        file_menu.addSeparator()
        self.act_persist = _checkable_action('Restore session &on start', self)
        self.act_persist.setChecked(self._persist_session)
        self.act_persist.setToolTip(
            'Save the open tabs and their scrollback on exit and restore them '
            'next time. The running programs are not resurrected; a fresh shell '
            'starts under the restored history. Stored under ~/.local/state.')
        self.act_persist.toggled.connect(self.set_persist_session)
        file_menu.addAction(self.act_persist)

        self.act_confirm_close = _checkable_action('Co&nfirm close if a program is running',
                                         self)
        self.act_confirm_close.setChecked(self._confirm_close)
        self.act_confirm_close.setToolTip(
            'Ask before closing a tab -- or the whole window -- while a program '
            'other than the shell is still running in it, so a long job or an '
            'editor is not lost to a stray click. On by default.')
        self.act_confirm_close.toggled.connect(self.set_confirm_close)
        file_menu.addAction(self.act_confirm_close)

        act_clear_session = QAction('Clear Save&d Session', self)
        act_clear_session.triggered.connect(self.clear_saved_session)
        file_menu.addAction(act_clear_session)

        file_menu.addSeparator()
        act_quit = QAction(QIcon.fromTheme('application-exit'), '&Quit', self)
        self._bind(act_quit, 'quit', 'Ctrl+Q')
        act_quit.triggered.connect(self.close)
        file_menu.addAction(act_quit)

        edit_menu = cast(QMenu, bar.addMenu('&Edit'))
        self.act_copy = QAction(
            QIcon.fromTheme('edit-copy', _letter_icon('C', '#5a5a5a')),
            '&Copy', self)
        self._bind(self.act_copy, 'copy', 'Ctrl+Shift+C')
        self.act_copy.triggered.connect(self.copy_selection)
        edit_menu.addAction(self.act_copy)

        self.act_paste = QAction(
            QIcon.fromTheme('edit-paste', _letter_icon('V', '#5a5a5a')),
            '&Paste', self)
        self._bind(self.act_paste, 'paste', 'Ctrl+Shift+V')
        self.act_paste.triggered.connect(self.paste_clipboard)
        edit_menu.addAction(self.act_paste)

        self.act_select_all = QAction(QIcon.fromTheme('edit-select-all'),
                                      'Select &All', self)
        self._bind(self.act_select_all, 'select_all', 'Ctrl+Shift+A')
        self.act_select_all.triggered.connect(self.select_all)
        edit_menu.addAction(self.act_select_all)
        edit_menu.addSeparator()
        self.act_find = QAction(QIcon.fromTheme('edit-find'), '&Find...', self)
        # Ctrl+Shift+F, not Ctrl+F: a bare Ctrl+<letter> is forwarded to the
        # running program (^F), so the search shortcut uses the Shift variant.
        self._bind(self.act_find, 'find', 'Ctrl+Shift+F')
        self.act_find.triggered.connect(self.show_find)
        edit_menu.addAction(self.act_find)

        view_menu = cast(QMenu, bar.addMenu('&View'))
        self.act_zin = QAction(QIcon.fromTheme('zoom-in'), 'Zoom &In', self)
        self._bind(self.act_zin, 'zoom_in', QKeySequence.StandardKey.ZoomIn)
        self.act_zin.triggered.connect(self.zoom_in)
        view_menu.addAction(self.act_zin)

        self.act_zout = QAction(QIcon.fromTheme('zoom-out'), 'Zoom &Out', self)
        self._bind(self.act_zout, 'zoom_out', QKeySequence.StandardKey.ZoomOut)
        self.act_zout.triggered.connect(self.zoom_out)
        view_menu.addAction(self.act_zout)

        self.act_zreset = QAction(QIcon.fromTheme('zoom-original'),
                                  '&Reset Zoom', self)
        self._bind(self.act_zreset, 'zoom_reset', 'Ctrl+0')
        self.act_zreset.triggered.connect(self.zoom_reset)
        view_menu.addAction(self.act_zreset)

        view_menu.addSeparator()
        self.act_full = _checkable_action(QIcon.fromTheme('view-fullscreen'),
                                '&Full Screen', self)
        self._bind(self.act_full, 'fullscreen', 'Ctrl+Shift+M')
        self.act_full.triggered.connect(self.toggle_fullscreen)
        view_menu.addAction(self.act_full)

        # The per-tab display/OSC/paste toggles below duplicated Global settings and
        # disagreed with it on scope (menu = current tab, dialog = all tabs), so they
        # are no longer shown on the View menu (Global settings is the single source of
        # truth). Their QAction objects are still BUILT -- as hidden state-holders that
        # _sync_chrome_to_tab ticks, _apply_locks greys, and the slash-commands /
        # toolbar chips drive -- but never added to a menu (the act_systray /
        # act_auto_tab_colors pattern).
        group = QActionGroup(self)
        group.setExclusive(True)
        for label, key in THEME_LABELS:
            act = _checkable_action(label, self)
            act.setChecked(key == self._default_theme)
            act.triggered.connect(lambda _checked, k=key: self.set_theme(k))
            group.addAction(act)
            self._theme_actions[key] = act

        # Mutually-exclusive display modes as a colour-coded segmented control.
        # Ordered Box, Reveal, Detail, Show so Box and Show are never
        # adjacent. Box, Reveal and Detail are green (all safe): Box replaces
        # non-ASCII with a coloured box, hard to miss though lossy; Reveal/Detail
        # show the exact codepoint. Show is red (a rendered glyph can deceive).
        self._mode_group = QActionGroup(self)
        self._mode_group.setExclusive(True)
        self._mode_actions = {}
        for label, key, colour, tip in (
            ('&State', 'state', '#1f8a54',
             'Show EVERY character (printable ASCII included) as its <U+XXXX> badge, tinted by '
             'the PROGRAM\'S OWN attributes -- codepoint + attributes, the live sibling of Save '
             'Screen State Dump. Live in CLI; a TUI tab FREEZES the frame so you can read it '
             '(switch mode or Unfreeze to resume).'),
            ('&Box', 'box', '#1f8a54',
             'Non-ASCII OUTPUT is drawn as a coloured box (by risk class): safe and '
             'hard to miss, though lossy -- you see something was there, not which '
             'codepoint (Reveal shows the exact <U+XXXX>). A DISPLAY setting only: it '
             'does not change bytes a program pipes elsewhere, so "cat file | bash" '
             'still runs the file.'),
            ('&Reveal', 'reveal', '#1f8a54',
             'Show every non-ASCII character as a <U+XXXX> badge: safe and '
             'lossless, you see the exact codepoint, nothing can pose as a '
             'look-alike.'),
            ('De&tail', 'detail', '#1f8a54',
             'Like Reveal but verbose: <U+XXXX NAME>, the codepoint plus its '
             'official Unicode name inline (what unicode-show annotates), so a '
             'homoglyph reads as its identity, not just a number.'),
            ('S&how', 'show', MODE_NEUTRAL,
             'Render printable non-ASCII output as its glyph -- and, with colour '
             'markings on, tint each by its risk class (a homoglyph in rose), so a '
             'look-alike is flagged instead of blending in as ASCII. Still the least '
             'safe mode: you have to NOTICE the colour. The invisible, bidi and '
             'control classes are neutralized to a box either way.'),
        ):
            act = _checkable_action(_dot_icon(colour), label, self)
            act.setToolTip(tip)
            act.triggered.connect(lambda _checked, k=key: self.set_mode(k))
            self._mode_group.addAction(act)
            self._mode_actions[key] = act
        self.act_state = self._mode_actions['state']
        self.act_box = self._mode_actions['box']
        self.act_reveal = self._mode_actions['reveal']
        self.act_detail = self._mode_actions['detail']
        self.act_show = self._mode_actions['show']

        self.act_tui_autobox_notice = _checkable_action(
            '&Notify on freeze', self)
        self.act_tui_autobox_notice.setChecked(self._tui_autobox_notice)
        self.act_tui_autobox_notice.setToolTip(
            'Show a dismissible banner when a tab FREEZES the live view -- either you froze it, '
            'or a TUI tab entered an expanding badge mode (State/Reveal/Detail), which freezes the '
            'frame to render its badges. On by default. The Freeze button + the security lamp still '
            'show the frozen state even with this off.')
        self._sync_mode_toggles(self._default_mode)

        self.act_font = QAction('Fo&nt...', self)
        self.act_font.setToolTip(
            'Choose the terminal font for this tab, and the default for new tabs. '
            'The default, Hack, is designed to disambiguate look-alike glyphs '
            '(dotted zero, distinct 1/l/I) and ships no ligatures, which could '
            'otherwise hide characters.')

        self.act_colors = _checkable_action(
            _toggle_icon('format-text-color', 'C', '#0969da'),
            '&Colors', self)
        self.act_colors.setChecked(self._default_colors)
        self.act_colors.setToolTip(
            'Render safe ANSI colour (16-, 256- and 24-bit truecolor SGR) in the current '
            'tab. Off by default; contrast-guarded so text can never be painted '
            'invisibly. Honors the NO_COLOR convention (no-color.org): if the '
            'NO_COLOR environment variable is set, colors stay off even when this '
            'is on.')
        self.act_colors.toggled.connect(self.set_colors)

        # Line editing is a 3-level combo in Global settings (no per-tab chrome control):
        # no hidden QAction state-holder, unlike colors/tui/mode which have toolbar chips.

        self.act_markings = _checkable_action('Colored &markings', self)
        self.act_markings.setChecked(self._default_markings)
        self.act_markings.setToolTip(
            'Colour each neutralized or revealed character -- the box placeholder '
            'and the <U+XXXX> badge -- by its risk class: red for bidi controls '
            'that reorder text, amber for zero-width and invisible characters, '
            'blue for control bytes, purple for other non-ASCII (homoglyph-prone). '
            'The colour comes from the risk class, never from the program, so '
            'output cannot recolour a marking to blend in, and the contrast guard '
            'keeps it readable, so it cannot be hidden. On by default; independent '
            'of the ANSI Colors setting.')

        self.act_auto_tab_colors = _checkable_action('&Automatic tab colours', self)
        self.act_auto_tab_colors.setChecked(self._auto_tab_colors)
        self.act_auto_tab_colors.setToolTip(
            'Give each new tab a colour that differs from its neighbour, so tabs '
            'are easy to tell apart at a glance. On by default; a colour you set '
            'on a tab (right-click) overrides the automatic one.')
        self.act_auto_tab_colors.toggled.connect(self.set_auto_tab_colors)
        # Window-global (not per-tab): lives in Global settings, not this menu. The
        # action is kept as the state-holder set_auto_tab_colors ticks.

        self.act_osc_notice = _checkable_action('&All OSC notices', self)
        self.act_osc_notice.setChecked(self._osc_notice)
        self.act_osc_notice.setToolTip(
            'Show a dismissible banner (at most once per TYPE per tab) when a '
            'program uses an OSC escape secure-terminal neutralized. On by '
            'default. Untick a specific type below to mute just that one.')
        for key, label, codes, _d, _r, _h in OSC_FEATURES:
            act = _checkable_action(label + '  (OSC ' + codes + ')', self)
            act.setChecked(key not in self._osc_notice_off)   # ticked == notify
            act.setToolTip('Notify when untrusted output uses this OSC escape.')
            self._osc_notice_actions[key] = act

        # Granular OSC control: every way a program can reach OUT of the terminal,
        # each individually toggleable with its layman attack-surface hint. All off
        # by default; enabling one only has effect in TUI mode and dims the OSC
        # security lamp by its risk class. Kept next to "Notify on OSC use" -- both
        # govern the same OSC escapes.
        for key, label, codes, _dflt, risk, hint in OSC_FEATURES:
            act = _checkable_action(label + '  (OSC ' + codes + ')', self)
            act.setChecked(self._osc_defaults.get(key, False))
            act.setToolTip(hint + _RISK_TAG[risk])
            self._osc_actions[key] = act
        self.act_clip_read_always = _checkable_action(
            'Always allow clipboard READ (all tabs, no prompt)', self)
        self.act_clip_read_always.setChecked(self._osc_clipboard_read_always)
        self.act_clip_read_always.setToolTip(
            'Auto-answer OSC 52 clipboard-read requests in every tab WITHOUT the '
            'once-per-tab prompt. HIGH RISK: any untrusted output could then read '
            'your clipboard (passwords, keys). Off by default; only has effect where '
            'the "System clipboard (read)" OSC feature is also enabled. A per-tab '
            'Deny still wins over this.')
        self.act_clip_read_always.toggled.connect(self.set_clipboard_read_always)

        # Bell lives in Global settings (all four channels + the sound file). The
        # channel/sound QActions are kept as hidden state-holders: _apply_locks greys
        # them, _sync_chrome_to_tab ticks the channels, _update_bell_tray_action drives
        # the tray channel -- the dialog's Bell section is the user-facing control.
        # Independent channels (not mutually exclusive): a BEL may ring any combination.
        self._bell_actions = {}
        for label, channel, tip in (
            ('&Audible', 'audible',
             'Ring a short system beep (or a chosen sound file). Rate-limited, so '
             'a program spamming BEL cannot machine-gun it.'),
            ('&Visual', 'visual',
             'Flag the window for attention (a window-manager urgency hint / '
             'taskbar flash). Rate-limited.'),
            ('&Tray popup', 'tray',
             'Show a passive system-tray popup. A subtle, non-focus-stealing '
             'notification. Rate-limited.'),
            ('Tab &marker', 'tab',
             'Mark the tab that rang while it was in the background (a bell glyph '
             'on the tab, a brief pulse), cleared when you focus the tab. On by '
             'default, the least-intrusive channel -- no sound, no window flash.'),
        ):
            act = _checkable_action(label, self)
            act.setToolTip(tip)
            act.setChecked(channel in self._default_bell)
            self._bell_actions[channel] = act
        # base tooltip for the tray channel, so _update_bell_tray_action can append
        # / remove the "needs the tray enabled" hint without mangling the text.
        self._bell_tray_base_tip = self._bell_actions['tray'].toolTip()
        self.act_bell_sound = QAction(self._bell_sound_label(), self)
        self.act_bell_sound.setToolTip(
            'Choose the sound file for the audible bell. Restricted to the allowed '
            'sound folders (' + ', '.join(BELL_SOUND_DIRS) + ') so the AppArmor '
            'profile stays enforceable. Clear it to use the plain system beep.')
        self.act_bell_sound_clear = QAction('Use system beep (clear sound)', self)
        self.act_bell_sound_clear.setToolTip(
            'Clear the chosen sound file so the audible bell is the plain system beep.')

        self.act_tui = _checkable_action(_toggle_icon('utilities-terminal', 'T', MODE_NEUTRAL),
                               'TUI mo&de', self)
        self.act_tui.setChecked(self._default_tui)
        self.act_tui.setToolTip(TUI_TOOLTIP)
        self.act_tui.toggled.connect(self.set_tui)

        self.act_systray = _checkable_action('S&ystem tray icon', self)
        self.act_systray.setChecked(self._systray)
        self.act_systray.setToolTip(
            'Show a system-tray icon with a few fixed actions (Show/Hide window, '
            'New Tab, Quit) and enable the Tray-popup bell channel. Off by default. '
            'The tray shows only fixed text -- never a program-set title or other '
            'output -- so untrusted output cannot deceive you through it.')
        self.act_systray.toggled.connect(self.set_systray)
        # Window-global (not per-tab): lives in Global settings, not this menu. The
        # action is kept as the state-holder set_systray ticks; the tray-icon and
        # bell-channel wiring below still run at startup.
        self._update_bell_tray_action()
        self._sync_tray_presence()     # show the icon at startup when enabled + primary

        # Clipboard sanitizer: discover + control the in-process background watcher
        # from the terminal. Repopulated on show so "Run in the background" reflects
        # whether the watcher is actually running.
        clip_menu = cast(QMenu, view_menu.addMenu('Clipboard sanitizer'))
        clip_menu.aboutToShow.connect(lambda: self._refresh_clipboard_menu(clip_menu))
        self._refresh_clipboard_menu(clip_menu)   # populate once so it is never empty

        # act_title stays as a compatibility action (the combined title+notify
        # toggle used by the settings dialog / session), but is NOT shown in the
        # menu: the granular OSC submenu supersedes it.
        self.act_title = _checkable_action('Allow program title / notifications', self)
        self.act_title.setChecked(self._default_allow_title)
        self.act_title.toggled.connect(self.set_allow_title)

        sb_group = QActionGroup(self)
        sb_group.setExclusive(True)
        self._scrollback_actions = {}
        for label, lines in SCROLLBACK_CHOICES:
            act = _checkable_action(label, self)
            act.setChecked(lines == self._scrollback)
            act.triggered.connect(lambda _checked, n=lines: self.set_scrollback(n))
            sb_group.addAction(act)
            self._scrollback_actions[lines] = act

        pd_group = QActionGroup(self)
        pd_group.setExclusive(True)
        self._paste_delay_actions = {}
        for label, secs in PASTE_DELAY_CHOICES:
            act = _checkable_action(label, self)
            act.setChecked(secs == self._paste_delay)
            act.triggered.connect(lambda _checked, n=secs: self.set_paste_delay(n))
            pd_group.addAction(act)
            self._paste_delay_actions[secs] = act

        pw_group = QActionGroup(self)
        pw_group.setExclusive(True)
        self._paste_warn_actions = {}
        for label, key, tip in (
            ('&Always', 'always', 'Show the paste-warning dialog on every paste.'),
            ('If &unicode', 'unicode',
             'Show it when the paste carries unicode or control characters, OR spans '
             'multiple lines (the default) -- a multi-line paste is held so a hidden '
             'second command cannot run the instant you paste. A single plain-ASCII '
             'line goes straight through.'),
            ('&Never', 'never',
             'Never prompt. The paste is still sanitized (escapes and hidden '
             'bytes removed) before it reaches the shell.'),
        ):
            act = _checkable_action(label, self)
            act.setToolTip(tip)
            act.setChecked(key == self._paste_warn)
            pw_group.addAction(act)
            self._paste_warn_actions[key] = act

        cw_group = QActionGroup(self)
        cw_group.setExclusive(True)
        self._copy_warn_actions = {}
        for label, key, tip in (
            ('&Always', 'always', 'Review every copy before it reaches the clipboard.'),
            ('If &unicode', 'unicode',
             'Review a copy only when the selection carries unicode or control '
             'characters (the default) -- e.g. a homoglyph shown in Show mode. A '
             'plain-ASCII copy goes straight through.'),
            ('&Never', 'never',
             'Never prompt on copy. The displayed text is copied as-is (already '
             'sanitized: hidden characters are shown as boxes).'),
        ):
            act = _checkable_action(label, self)
            act.setToolTip(tip)
            act.setChecked(key == self._copy_warn)
            cw_group.addAction(act)
            self._copy_warn_actions[key] = act

        tabs_menu = cast(QMenu, bar.addMenu('Ta&bs'))
        act_next_tab = QAction('&Next Tab', self)
        act_next_tab.triggered.connect(lambda: self._on_tab_step(1))
        tabs_menu.addAction(act_next_tab)
        act_prev_tab = QAction('&Previous Tab', self)
        act_prev_tab.triggered.connect(lambda: self._on_tab_step(-1))
        tabs_menu.addAction(act_prev_tab)
        # Ctrl+PageUp/Down (switch) and Ctrl+Shift+PageUp/Down (move) are handled
        # in the terminal widget so they win over a full-screen program; the menu
        # entries above stay unbound to avoid firing them twice.
        tabs_menu.addSeparator()
        for _n in range(1, 10):
            act = QAction('Tab &%d' % _n, self)
            # via _bind, not setShortcut: a bare setShortcut leaves the key out of
            # self._shortcuts, so it was absent from the Keyboard Shortcuts dialog
            # AND invisible to the duplicate check -- a user could bind another
            # action to Alt+3 and be told there was no conflict.
            self._bind(act, 'goto_tab_%d' % _n, 'Alt+%d' % _n)
            act.triggered.connect(lambda _c=False, i=_n - 1: self._goto_tab(i))
            tabs_menu.addAction(act)

        settings_menu = cast(QMenu, bar.addMenu('&Settings'))
        act_global = QAction('&Global Settings...', self)
        act_global.setToolTip(
            'Set the defaults for every tab in one place; changes apply to all '
            'open tabs and to new ones.')
        act_global.triggered.connect(self.show_global_settings)
        settings_menu.addAction(act_global)
        act_command = QAction('&Command...', self)
        self._bind(act_command, 'command_palette', 'Ctrl+Shift+P')
        act_command.setToolTip('Type a slash command to change a setting, e.g. '
                               '/mode reveal or /help.')
        act_command.triggered.connect(self.show_command_palette)
        settings_menu.addAction(act_command)
        settings_menu.addSeparator()
        # '&&' is a LITERAL ampersand to Qt; a bare '&' would be eaten as the
        # mnemonic marker and the item would read "Folders  Files...".
        act_locations = QAction('&Folders && Files...', self)
        act_locations.setToolTip(
            'Show where settings and session state are stored, with buttons to '
            'copy the path or open the folder.')
        act_locations.triggered.connect(self.show_locations)
        settings_menu.addAction(act_locations)

        help_menu = cast(QMenu, bar.addMenu('&Help'))
        act_keys = QAction(QIcon.fromTheme('preferences-desktop-keyboard'),
                           '&Keyboard Shortcuts...', self)
        act_keys.setToolTip('List every window shortcut and rebind it.')
        act_keys.triggered.connect(self.show_shortcuts)
        self._bind(act_keys, 'shortcuts_help', 'Ctrl+Shift+H')
        help_menu.addAction(act_keys)
        help_menu.addSeparator()
        act_about = QAction(QIcon.fromTheme('help-about'), '&About', self)
        act_about.triggered.connect(self.show_about)
        help_menu.addAction(act_about)

        # Show each menu's action tooltips as Qt's native menu tooltip (which
        # stacks above the open popup), since _ToolTipFilter leaves QMenu hints to
        # Qt so they no longer paint behind the submenu.
        for _m in bar.findChildren(QMenu):
            _m.setToolTipsVisible(True)

    # -- window keyboard shortcuts: documented + configurable -----------------
    def _bind(self, action, ident, default_seq):
        """Give `action` a documented, user-configurable window shortcut. Applies
        the config/user override for `ident` when present, else `default_seq` (a
        QKeySequence string or a QKeySequence.StandardKey), and registers it so the
        Keyboard Shortcuts dialog can list and rebind it."""
        if isinstance(default_seq, QKeySequence.StandardKey):
            default = QKeySequence(default_seq).toString()
        else:
            default = default_seq
        seq = self._keybindings.get(ident, default)
        # _is_reserved_shortcut guards the Keyboard Shortcuts dialog, but a config
        # keybindings= override reaches here UNVALIDATED. Honor the same guarantee (a
        # terminal control key like Ctrl+C is never remappable): drop a reserved OVERRIDE
        # back to the trusted default, while a built-in default that is itself reserved
        # (quit = Ctrl+Q) is allowed to stand -- exactly as _set_shortcuts decides.
        if (QKeySequence(seq).toString() != QKeySequence(default).toString()
                and self._is_reserved_shortcut(seq)):
            seq = default
        # Cross-action collision: a config `keybindings=` override duplicating another
        # action's chord makes Qt render BOTH dead ("ambiguous shortcut") -- e.g.
        # copy=Ctrl+Shift+K silently disables the Terminate panic key. The OVERRIDE loses
        # (reverts to its own default); a built-in default is protected. _bind runs per
        # action during _build_menu, so resolve against the already-registered ones
        # (_set_shortcuts guards the interactive dialog with the same rule).
        norm = QKeySequence(seq).toString()
        this_override = bool(norm) and norm != QKeySequence(default).toString()
        if norm:
            for _oid, (_oact, _odef, _olbl) in self._shortcuts.items():
                if QKeySequence(_oact.shortcut()).toString() != norm:
                    continue
                other_override = (QKeySequence(_oact.shortcut()).toString()
                                  != QKeySequence(_odef).toString())
                if this_override:
                    seq = default                          # this override collides -> drop it
                elif other_override:
                    _oact.setShortcut(QKeySequence(_odef))  # the OTHER was the override -> revert it
                else:
                    # Two BUILT-IN defaults share a chord: a developer accident, not a
                    # user override. Qt renders BOTH dead ("ambiguous shortcut") and the
                    # Keyboard Shortcuts dialog hangs on the duplicate -- so fail LOUD at
                    # build time rather than ship a silent, dialog-wedging collision.
                    raise RuntimeError(
                        'duplicate default shortcut %r for %r and %r -- pick a free chord'
                        % (norm, ident, _oid))
                break
        action.setShortcut(QKeySequence(seq))
        label = action.text().replace('&', '').replace('...', '').strip()
        self._shortcuts[ident] = (action, default, label)

    def _is_reserved_shortcut(self, seq):
        """A window shortcut must not shadow a key the terminal forwards to the
        running program, or the dialog's promise (Ctrl+C/U/R reach the program) is
        broken -- QAction shortcut processing would fire first. Reserved: a bare
        Ctrl+<letter> (the tty/readline control keys) and a bare printable key
        (which would eat ordinary typing). Ctrl+Shift/Ctrl+Alt combos are fine.

        The unmodified keys come from the terminal's OWN forwarding tables rather
        than a list repeated here, so the two agree by construction: this docstring
        used to claim "function keys are fine" while _build_tui_keys maps F1 to
        ESC O P and F11 to ESC [ 23 ~, so the F1/F11 window defaults shadowed them
        and vim/htop never received either key in TUI mode."""
        qks = QKeySequence(seq)
        if qks.isEmpty():
            return False
        combo = qks[0]
        mods = combo.keyboardModifiers()
        key = combo.key()
        ctrl = Qt.KeyboardModifier.ControlModifier
        shift = Qt.KeyboardModifier.ShiftModifier
        # Ctrl+<letter> and Ctrl+<@ [ \ ] ^ _> / Ctrl+Space all become a C0 control byte
        # the terminal forwards (Ctrl+[ -> ESC, Ctrl+_ -> 0x1F, Ctrl+Space -> NUL), so a
        # window shortcut on one would shadow it. Key_At..Key_Underscore is 0x40..0x5F,
        # the contiguous @ A-Z [ \ ] ^ _ block.
        if mods == ctrl and (Qt.Key.Key_At <= key <= Qt.Key.Key_Underscore
                             or key == Qt.Key.Key_Space):
            return True
        # A printable key with NO modifier OR with Shift alone still produces TYPED text
        # ('1'/'a' vs '!'/'A'), so a window shortcut on either would eat ordinary typing --
        # e.g. a find:Shift+1 binding would make WindowShortcut swallow '!' app-wide, even
        # at a password prompt. Reserve both; Ctrl/Alt printable combos (no typed text) stay
        # rebindable.
        if mods in (Qt.KeyboardModifier.NoModifier, shift) and 0x20 <= key <= 0x7E:
            return True
        # A bare key the terminal forwards to the running program: the cursor keys,
        # Home/End, PageUp/Down, Insert/Delete and every function key.
        if mods == Qt.KeyboardModifier.NoModifier and key in _forwarded_keys():
            return True
        # A cursor / Home / End key WITH a modifier is forwarded to the program (re-encoded
        # as the xterm CSI ESC[1;<p><final>, e.g. Ctrl+End -> ESC[1;5F), so a rebound
        # shortcut on one would shadow it. EXCEPT Ctrl+Shift+<nav>: keyPressEvent routes
        # every Ctrl+Shift combo to the window shortcuts, never the child (tui_active and
        # `not (ctrl and shift)`), so it stays available to rebind. The bare (no modifier)
        # form is already reserved above, so reaching here means a modifier.
        if key in _modifiable_forwarded_keys() and not (mods & ctrl and mods & shift):
            return True
        # Shift+Tab is the back-tab (ESC[Z) the terminal forwards in TUI mode (vim
        # shift-dedent, fzf, readline menu-complete-backward). It lives in _tui_key, not
        # _build_tui_keys (whose bare Tab is \t), so the derived _modifiable_forwarded_keys
        # above does not cover it -- reserve it explicitly so a window shortcut cannot shadow
        # it. Qt reports the combo as Key_Tab+Shift OR the dedicated Key_Backtab (which IS
        # the back-tab, mods-independent); cover both. Ctrl+Shift+Tab is routed to the window
        # shortcuts, so only the bare Shift form of Key_Tab is reserved.
        if key == Qt.Key.Key_Backtab or (key == Qt.Key.Key_Tab and mods == shift):
            return True
        # Ctrl+PageUp/Down (switch tab) and Ctrl+Shift+PageUp/Down (move tab) are
        # consumed by the widget itself, so a window shortcut there never fires.
        if key in (Qt.Key.Key_PageUp, Qt.Key.Key_PageDown) and mods in (
                ctrl, ctrl | Qt.KeyboardModifier.ShiftModifier):
            return True
        return False

    def _set_shortcuts(self, mapping):
        """Apply a {ident: seq_string} mapping to the registered actions. Returns a
        list of human-readable PROBLEM strings (admin lock, a key reserved for the
        terminal, or the same combination on two actions); when non-empty NOTHING is
        applied. Otherwise applies, records only the non-default overrides, and
        persists."""
        if 'keybindings' in self._locked:
            return ['Keyboard shortcuts are locked by the system administrator.']
        problems = []
        for ident, seq in mapping.items():
            entry = self._shortcuts.get(ident)
            default = entry[1] if entry else ''
            norm = QKeySequence(seq).toString()
            # a built-in default (e.g. quit = Ctrl+Q) is allowed to stand; only
            # reject a user NEWLY assigning a key the terminal forwards
            if (norm and norm != QKeySequence(default).toString()
                    and self._is_reserved_shortcut(seq)):
                label = entry[2] if entry else ident
                problems.append('%s: %s is reserved for the terminal (always sent '
                                'to the running program).' % (label, norm))
        # Seed from the LIVE registry, not just the submitted mapping: the dialog
        # may send one ident, and a collision with an action it did not mention is
        # still a collision. Checking the mapping alone accepted
        # {'copy': 'Ctrl+Q'} and left both copy and quit on Ctrl+Q.
        seen: dict = {}
        for ident, entry in self._shortcuts.items():
            if ident in mapping:
                continue                          # the submitted value wins below
            norm = QKeySequence(entry[0].shortcut()).toString()
            if norm:
                seen.setdefault(norm, []).append(ident)
        for ident, seq in mapping.items():
            norm = QKeySequence(seq).toString()   # canonicalise ("ctrl+t" -> "Ctrl+T")
            if norm:
                seen.setdefault(norm, []).append(ident)
        for norm, ids in seen.items():
            if len(ids) > 1:
                problems.append('%s is assigned to more than one action: %s.'
                                % (norm, ', '.join(self._shortcuts[i][2] for i in ids)))
        if problems:
            return problems
        for ident, seq in mapping.items():
            entry = self._shortcuts.get(ident)
            if entry is None:
                continue
            action, default, label = entry
            norm = QKeySequence(seq).toString()
            action.setShortcut(QKeySequence(norm))
            self._shortcuts[ident] = (action, default, label)
            if norm == QKeySequence(default).toString():
                self._keybindings.pop(ident, None)     # back to default -> no override
            else:
                self._keybindings[ident] = norm
        self._persist()
        return []

    def show_shortcuts(self):
        dialog = QDialog(self)
        dialog.setWindowTitle('Keyboard Shortcuts')
        layout = QVBoxLayout(dialog)
        intro = QLabel(
            'Window shortcuts. Click a field and press a new combination to '
            'rebind it, or clear it to unbind. Terminal control keys (Ctrl+C, '
            'Ctrl+U, Ctrl+R and the rest) are always sent to the running program '
            'and are not remappable here.')
        intro.setWordWrap(True)
        layout.addWidget(intro)
        locked = 'keybindings' in self._locked
        if locked:
            note = QLabel('These are locked by the system administrator and shown '
                          'for reference only.')
            note.setWordWrap(True)
            layout.addWidget(note)
        grid = QGridLayout()
        edits = {}
        for row, ident in enumerate(sorted(self._shortcuts,
                                            key=lambda i: self._shortcuts[i][2])):
            action, _default, label = self._shortcuts[ident]
            grid.addWidget(QLabel(label), row, 0)
            edit = QKeySequenceEdit(action.shortcut())
            # one combination only: a multi-stroke sequence's toString() carries a
            # space, which the space-separated `keybindings` config cannot round-trip
            if hasattr(edit, 'setMaximumSequenceLength'):
                edit.setMaximumSequenceLength(1)
            edit.setEnabled(not locked)
            edits[ident] = edit
            grid.addWidget(edit, row, 1)
        layout.addLayout(grid)
        buttons = QHBoxLayout()
        reset = QPushButton('Reset to defaults')

        def _do_reset():
            for ident, edit in edits.items():
                edit.setKeySequence(QKeySequence(self._shortcuts[ident][1]))
        reset.clicked.connect(_do_reset)
        reset.setEnabled(not locked)
        buttons.addWidget(reset)
        buttons.addStretch(1)
        cancel = QPushButton('Close' if locked else 'Cancel')
        cancel.clicked.connect(dialog.reject)
        buttons.addWidget(cancel)
        save = QPushButton('Save')
        save.setDefault(True)
        save.setEnabled(not locked)

        def _do_save():
            mapping = {i: e.keySequence().toString() for i, e in edits.items()}
            problems = self._set_shortcuts(mapping)
            if problems:
                QMessageBox.warning(
                    dialog, 'Cannot save shortcuts',
                    'Fix these before saving:\n\n  ' + '\n  '.join(problems))
                return
            dialog.accept()
        save.clicked.connect(_do_save)
        buttons.addWidget(save)
        layout.addLayout(buttons)
        _select_labels(dialog, self._ui_scale)
        dialog.exec()

    def show_about(self):
        dialog = _ZoomDialog(self)      # Ctrl+wheel live-zooms the dialog (below)
        dialog.setWindowTitle('About secure-terminal')
        outer = QVBoxLayout(dialog)
        # The body scales with the Ctrl+wheel zoom, so at a large scale (or a small
        # screen) it can exceed the dialog; host it in a scroll area so it SCROLLS
        # rather than overflowing/overlapping the fixed frame (the reported zoom bug) --
        # same pattern as the settings dialog. The Close button stays pinned below.
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        content = QWidget()
        layout = QVBoxLayout(content)
        icon = _app_icon()
        if not icon.isNull():
            logo = QLabel()
            logo.setPixmap(icon.pixmap(64, 64))
            logo.setAlignment(Qt.AlignmentFlag.AlignHCenter)
            layout.addWidget(logo)
        title = QLabel('secure-terminal ' + APP_VERSION)
        # Heading emphasis via a scaled QFont, NOT a fixed px: a stylesheet font-size
        # would override the dialog font and refuse to zoom. Base captured once so
        # re-scaling never compounds; a pixel-size font reports pointSizeF() <= 0.
        _tpt = title.font().pointSizeF()
        _title_base = _tpt if _tpt > 0 else 10.0
        title.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        layout.addWidget(title)
        body = QLabel(
            'A terminal where paste is safe by design.<br><br>'
            'In CLI mode there is no escape parser, so every escape '
            'sequence in program output is removed and a printed or pasted lie '
            'cannot redraw, reorder or hide what you see -- and merely viewing a '
            'file cannot run code. (The opt-in TUI mode interprets escapes in an '
            'isolated grid to run full-screen programs.) Non-ASCII characters are '
            'stripped, revealed or shown as you choose. Pasting is sanitized and '
            'warned on. It is written in a memory-safe language.<br><br>'
            '<a href="https://secure-terminal.github.io">secure-terminal.github.io</a>'
            '<br><a href="https://output-lies.github.io">output-lies.github.io</a>'
            ' &ndash; the problem it removes<br><br>'
            'Licensed under the GNU Affero General Public License v3 or later.')
        body.setTextFormat(Qt.TextFormat.RichText)
        body.setWordWrap(True)
        body.setOpenExternalLinks(True)
        body.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextBrowserInteraction)
        layout.addWidget(body)
        # Base body size captured once (like the title): a RichText QLabel does NOT
        # re-lay-out from the dialog font that _select_labels propagates, so the body
        # would not zoom while the explicitly-sized title did. Scale it explicitly below.
        _bpt = body.font().pointSizeF()
        _body_base = _bpt if _bpt > 0 else 10.0
        scroll.setWidget(content)
        outer.addWidget(scroll)
        buttons = QHBoxLayout()
        buttons.addStretch(1)
        close = QPushButton('Close')
        close.clicked.connect(dialog.accept)
        buttons.addWidget(close)
        outer.addLayout(buttons)

        def _fit_about(_dlg=dialog, _scroll=scroll, _content=content, _outer=outer,
                       _close=close):
            # Resize to the scaled content, capped to the screen; beyond that the scroll
            # area engages. Mirrors the settings dialog's open-to-fit sizing so a zoomed
            # (or maximized-parent) About never overlaps its own text.
            _screen = QApplication.primaryScreen()
            if _screen is None:
                return
            _avail = _screen.availableGeometry()
            _chint = _content.sizeHint()
            _m = _outer.contentsMargins()
            _need_h = (_chint.height() + _close.sizeHint().height()
                       + _m.top() + _m.bottom() + _outer.spacing() + 8)
            _need_w = _chint.width() + 2 * _scroll.frameWidth() + 24
            _dlg.resize(min(_avail.width(), max(_dlg.width(), _need_w)),
                        min(int(_avail.height() * 0.9), _need_h))

        def _apply_about_scale(scale, _dlg=dialog, _title=title, _base=_title_base,
                               _body=body, _bbase=_body_base):
            _select_labels(_dlg, scale)             # selectable labels + dialog font
            tf = _title.font()
            tf.setBold(True)
            tf.setPointSizeF(_base * 1.45 * scale / 100.0)   # heading tracks the zoom
            _title.setFont(tf)
            bf = _body.font()
            bf.setPointSizeF(_bbase * scale / 100.0)   # body tracks the zoom too
            _body.setFont(bf)
            _fit_about()                            # re-fit the dialog to the scaled content

        # Ctrl+wheel zoom is LOCAL to this dialog (does not change the global menu size
        # or persist), so reading the About box never mutates a setting.
        _about_scale = [self._ui_scale]

        def _about_zoom(direction):
            new = max(UI_SCALE_MIN,
                      min(UI_SCALE_MAX, _about_scale[0] + direction * UI_SCALE_STEP))
            if new != _about_scale[0]:
                _about_scale[0] = new
                _apply_about_scale(new)
        dialog.on_zoom = _about_zoom

        _apply_about_scale(self._ui_scale)
        dialog.exec()

    _COMMAND_HELP = (
        'Slash commands (the leading / is optional):\n\n'
        '  /theme dark|light\n'
        '  /mode state|box|show|reveal|detail\n'
        '  /colors on|off\n'
        '  /tui on|off\n'
        '  /title on|off\n'
        '  /freeze [on|off]      (pause or resume the live view for reading -- toggles if bare)\n'
        '  /zoom <25-400>\n'
        '  /scrollback <lines, 0 = unlimited>\n'
        '  /paste-delay <seconds>\n'
        '  /escape-limit <chars suppressed before a notice, 0 = never>\n'
        '  /terminate            (terminate the foreground program, like the button)\n'
        '  /terminate-debug      (why Terminate did or did not act -- copyable)\n'
        '  /dump-state           (write the full grid+attributes state dump, show path)\n'
        '  /help')

    def show_command_palette(self):
        text, ok = QInputDialog.getText(self, 'Command', 'Command (try /help):')
        if ok and text.strip():
            self.run_command(text)

    def run_command(self, line):
        """Apply a slash command to the current tab. Returns True when the command
        was recognized and valid. A separate palette (not the shell line), so a
        leading / never collides with an absolute-path program."""
        parts = line.strip().lstrip('/').split()
        if not parts:
            return False
        cmd = parts[0].lower()
        arg = parts[1] if len(parts) > 1 else ''
        low = arg.lower()
        on = low in ('on', 'true', '1', 'yes')
        off = low in ('off', 'false', '0', 'no')
        if cmd == 'help':
            QMessageBox.information(self, 'Commands', self._COMMAND_HELP)
        elif cmd == 'theme' and low in THEMES:
            self.set_theme(low)
        elif cmd == 'mode' and low in DISPLAY_MODES:
            self.set_mode(low)
        elif cmd == 'colors' and (on or off):
            self.set_colors(on)
        elif cmd == 'tui' and (on or off):
            self.set_tui(on)
        elif cmd == 'title' and (on or off):
            self.set_allow_title(on)
        elif cmd == 'freeze':
            # Freeze/unfreeze the live view (parity with the toolbar toggle). Bare /freeze
            # toggles; /freeze on|off is explicit.
            self.set_frozen(on if (on or off) else None)
        elif cmd == 'terminate':
            # The Terminate action as a command (parity with the toolbar/menu button).
            term = self.current()
            if term is not None and not term.terminate_foreground():
                self.statusBar().showMessage(
                    'Terminate: nothing was terminated -- run /terminate-debug for why',
                    6000)
        elif cmd == 'terminate-debug':
            # Diagnoses the foreground-kill decision AND performs the real Terminate,
            # reporting its result -- one correlated attempt, for a field report where the
            # button is enabled yet the program survives.
            term = self.current()
            if term is None:
                self.statusBar().showMessage('No terminal tab is current', 5000)
                return False
            box = QMessageBox(self)
            box.setWindowTitle('Terminate (diagnostic + result)')
            box.setIcon(QMessageBox.Icon.Information)
            box.setText('Ran Terminate; decision path + result (select all, copy, send it over):')
            box.setInformativeText(term.terminate_debug())
            box.setTextInteractionFlags(
                Qt.TextInteractionFlag.TextSelectableByMouse
                | Qt.TextInteractionFlag.TextSelectableByKeyboard)
            box.exec()
        elif cmd == 'dump-state':
            # Write the full grid+attributes state dump and show its path (parity with the
            # menu action) -- the file to hand a reviewer for a render bug.
            self.copy_state_dump_path()
        # All-ASCII digits AND a bounded length: str.isdigit() also accepts non-ASCII
        # digit-likes (superscripts) that int() rejects, and an all-ASCII-digit string
        # over CPython's int_max_str_digits (~4300) makes int() ITSELF raise ValueError
        # -- both would escape the Qt slot uncaught and abort. The bound is generous (20
        # digits dwarfs any real setting -- even int64 is 19 -- yet is far under that
        # limit, so int() cannot raise); a >int32 value is fine, the sinks clamp it. An
        # over-long or odd arg falls through to the invalid-command branch below.
        elif cmd in ('zoom', 'scrollback', 'paste-delay', 'escape-limit') \
                and arg.isascii() and arg.isdigit() and len(arg) <= 20:
            value = int(arg)
            if cmd == 'zoom':
                self.set_zoom(value)
            elif cmd == 'scrollback':
                self.set_scrollback(value)
            elif cmd == 'paste-delay':
                self.set_paste_delay(value)
            else:
                self.set_escape_limit(value)
        else:
            self.statusBar().showMessage(
                'Unknown or invalid command: ' + line.strip() + '  (try /help)',
                5000)
            return False
        return True

    def show_global_settings(self):
        """One dialog for the defaults of every tab. On accept the choices apply to every
        open tab and become the default for new ones."""
        dialog = _ZoomDialog(self)      # Ctrl+wheel live-zooms the chrome (below)
        dialog.setWindowTitle('Global settings')
        outer = QVBoxLayout(dialog)
        # Scroll the sections so a large Menu-size scale (or a small screen) scrolls
        # rather than overflowing off-screen; the buttons stay pinned below.
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        # Both bars stay AsNeeded. The dialog opens wide enough below to need no sideways
        # scroll, unless the screen is narrower than the content: then the bar is the only
        # way to reach the controls on the right.
        content = QWidget()
        content_layout = QVBoxLayout(content)
        content_layout.setSpacing(12)

        # Grouped sections instead of one long flat list: each QGroupBox holds a
        # right-aligned form so related settings read as a unit.
        def _section(title):
            box = QGroupBox(title)
            sub = QFormLayout(box)
            sub.setLabelAlignment(Qt.AlignmentFlag.AlignRight)
            sub.setContentsMargins(12, 8, 12, 10)
            sub.setSpacing(8)
            content_layout.addWidget(box)
            return sub

        # Every settings row carries an explanation. A trailing "(i)" marker makes
        # it VISIBLE that help is there; the marker is a click target (reliable and
        # re-openable) that shows the selectable/copyable InfoTip, and the tip is set
        # on BOTH the label and the field so a plain hover surfaces it too.
        def _tip_row(form, label_text, widget, tip):
            lbl = _InfoLabel(
                '%s <span style="color:#5b9bd5">(i)</span>' % label_text, tip, self)
            widget.setToolTip(tip)
            form.addRow(lbl, widget)

        appearance = _section('Appearance')
        theme = QComboBox()
        for label, key in THEME_LABELS:
            theme.addItem(label, key)
        theme.setCurrentIndex(theme.findData(self._default_theme))
        _tip_row(appearance, 'Theme', theme,
                 'Colour theme for the terminal background and text. Applies to '
                 'every open tab and to new ones.')

        font_family = QFontComboBox()
        try:
            font_family.setFontFilters(QFontComboBox.FontFilter.MonospacedFonts)
        except AttributeError:            # pragma: no cover - older Qt has no filter
            pass                          # allow all families (fixed-pitch fallback holds)
        font_family.setEditable(False)
        font_family.setCurrentFont(QFont(self._default_font_family))
        _tip_row(appearance, 'Font', font_family,
                 'Monospaced font family for the terminal. A fixed-pitch face keeps '
                 'columns aligned; the default (Hack) also disambiguates confusable '
                 'glyphs and has no ligatures. Applies to every open tab and new ones.')

        font_size = QSpinBox()
        font_size.setRange(FONT_SIZE_MIN, FONT_SIZE_MAX)
        font_size.setSuffix(' pt')
        font_size.setValue(self._default_font_size)
        _tip_row(appearance, 'Font size', font_size,
                 'Base font size in points; the zoom below scales this. Applies to '
                 'every open tab and to new ones.')

        ui_scale = QSpinBox()
        ui_scale.setRange(UI_SCALE_MIN, UI_SCALE_MAX)
        ui_scale.setSingleStep(UI_SCALE_STEP)
        ui_scale.setSuffix('%')
        ui_scale.setValue(self._ui_scale)
        _tip_row(appearance, 'Menu size', ui_scale,
                 'Enlarge this and the other dialogs for readability, independent '
                 'of the terminal text zoom above. Takes effect the next time a '
                 'dialog is opened.')

        zoom = QSpinBox()
        zoom.setRange(ZOOM_MIN, ZOOM_MAX)
        zoom.setSingleStep(ZOOM_STEP)
        zoom.setSuffix('%')
        zoom.setValue(self._default_zoom)
        _tip_row(appearance, 'Zoom', zoom,
                 'Text size as a percent of the base font. Applies to every open '
                 'tab and to new ones.')

        scrollback = QComboBox()
        for label, lines in SCROLLBACK_CHOICES:
            scrollback.addItem(label, lines)
        sidx = scrollback.findData(self._scrollback)
        if sidx < 0:
            # a custom /scrollback value (any int) is not a preset; add it so the combo
            # shows the REAL current value instead of a blank -- a blank selection makes
            # OK read currentData()=None, so _apply_global writes scrollback=None and the
            # next launch's int('None') crashes, silently resetting to Unlimited.
            scrollback.addItem('{:,} lines'.format(self._scrollback), self._scrollback)
            sidx = scrollback.count() - 1
        scrollback.setCurrentIndex(sidx)
        _tip_row(appearance, 'Scrollback', scrollback,
                 'How many lines of past output each tab keeps for scrolling back.')

        rendering = _section('Text rendering')
        mode = QComboBox()
        for label, key in (('State (codepoint + attributes)', 'state'),
                           ('Box', 'box'), ('Reveal unicode', 'reveal'),
                           ('Detail (named)', 'detail'), ('Show unicode', 'show')):
            mode.addItem(label, key)
        mode.setCurrentIndex(mode.findData(self._default_mode))
        _tip_row(rendering, 'Unicode', mode,
                 'How characters are shown: State (EVERY character as its <U+XXXX> badge tinted by '
                 'the program\'s own attributes -- CLI live, TUI freezes the frame), Box (a safe '
                 'placeholder), Reveal (the codepoint), Detail (the named codepoint), or Show (the '
                 'real glyph, tinted by risk class).')

        colors = QCheckBox()
        colors.setChecked(self._default_colors)
        _tip_row(rendering, 'Colours', colors,
                 "Honour a program's ANSI colour escapes. Off shows plain text; "
                 'risk-class markings still apply either way.')

        markings = QCheckBox()
        markings.setChecked(self._default_markings)
        _tip_row(rendering, 'Colored markings', markings,
                 'Tint characters by risk class (confusable, control, invisible) so a '
                 'disguised character stands out. On by default; the unicode display '
                 'mode above still applies. Off shows them untinted.')

        line_editing = QComboBox()
        for _key, _label, _color in _LINE_EDITING_ITEMS:
            line_editing.addItem(_dot_icon(_color), _label, _key)
        line_editing.setCurrentIndex(line_editing.findData(self._default_line_editing))
        _tip_row(rendering, 'Line editing', line_editing,
                 'CLI tabs only. This controls how much the line a program is CURRENTLY '
                 'writing can be redrawn. In TUI mode the whole visible screen is always '
                 'repaintable (full-screen apps like vim need that), so these levels do '
                 'not apply -- TUI is LESS contained, not more. Output that has scrolled '
                 'above the visible area is frozen (append-only) in both modes. Full '
                 'explanation: secure-terminal(1), CONFIGURATION.')

        tui = QCheckBox()
        tui.setChecked(self._default_tui)
        _tip_row(rendering, 'TUI mode (new tabs)', tui,
                 'Start new tabs in TUI mode (for full-screen programs like vim or '
                 'htop) instead of CLI mode. TUI mode interprets cursor/screen '
                 'escapes inside an isolated grid so full-screen programs can '
                 'redraw.')

        tui_autobox_notice = QCheckBox()
        tui_autobox_notice.setChecked(self._tui_autobox_notice)
        _tip_row(rendering, 'Notify on freeze', tui_autobox_notice,
                 'Show a dismissible banner when entering TUI mode FREEZES a tab in an '
                 'expanding mode (State/Reveal/Detail) -- the fixed grid cannot expand a '
                 '<U+XXXX> badge, so the frame is paused and the snapshot rendered as '
                 'badges. On by default; the program keeps running, only the view pauses.')

        # granular OSC feature toggles: each off by default, its risk coloured in
        # the label and its layman attack-surface hint as the tooltip.
        osc_section = _section('OSC escape features')
        osc_checks = {}
        _risk_html = {
            'low': '',
            'medium': ' <span style="color:#b06f00">[medium risk]</span>',
            'high': ' <span style="color:#d83933">[HIGH risk]</span>',
        }
        for _key, _label, _codes, _dflt, _risk, _hint in OSC_FEATURES:
            _cb = QCheckBox()
            _cb.setChecked(self._osc_defaults.get(_key, False))
            _cb.setToolTip(_hint)
            _lbl = _InfoLabel(
                'OSC ' + _label + _risk_html[_risk]
                + ' <span style="color:#5b9bd5">(i)</span>', _hint, self)
            osc_section.addRow(_lbl, _cb)
            osc_checks[_key] = _cb

        clip_read_always = QCheckBox()
        clip_read_always.setChecked(self._osc_clipboard_read_always)
        _tip_row(osc_section, 'Always allow clipboard read', clip_read_always,
                 'Let a program read the system clipboard (OSC 52) WITHOUT a per-request '
                 'prompt. OFF by default -- persisting this lets programs read your '
                 'clipboard silently every session.')

        # Notice controls: the master "All OSC notices" plus one toggle per type,
        # mirroring the OSC-features rows above. A type notifies when the master is on AND
        # its own box is ticked; the title/palette types are unticked by default (OSC_NOTICE_DEFAULT_OFF).
        notice_section = _section('Notify on OSC use')
        osc = QCheckBox()
        osc.setChecked(self._osc_notice)
        _tip_row(notice_section, 'All OSC notices', osc,
                 'Show a one-time notice when a program uses an OSC escape you '
                 'have not enabled, so a silent attempt does not go unseen. Untick '
                 'a single type below to mute just that one.')
        osc_notice_checks = {}
        for _key, _label, _codes, _dflt, _risk, _hint in OSC_FEATURES:
            _ncb = QCheckBox()
            _ncb.setChecked(_key not in self._osc_notice_off)   # ticked == notify
            _tip_row(notice_section, _label + '  (OSC ' + _codes + ')', _ncb,
                     'Notify when untrusted output uses this OSC escape (it stays '
                     'neutralized either way).')
            osc_notice_checks[_key] = _ncb

        session_box = _section('Paste and session')
        pdelay = QComboBox()
        for label, secs in PASTE_DELAY_CHOICES:
            pdelay.addItem(label, secs)
        pidx = pdelay.findData(self._paste_delay)
        if pidx < 0:
            # the stored delay (config allows any 0-60) is not one of the presets;
            # add it as its own item so the combo shows the REAL current value
            # instead of a blank selection.
            pdelay.addItem('%d second%s' % (self._paste_delay,
                                            '' if self._paste_delay == 1 else 's'),
                           self._paste_delay)
            pidx = pdelay.count() - 1
        pdelay.setCurrentIndex(pidx)
        _tip_row(session_box, 'Paste delay', pdelay,
                 'How long a pasted multi-line block is held for review before it '
                 'can run, so a hidden command cannot execute the instant you paste.')

        esc_limit = QComboBox()
        for label, nbytes in ESCAPE_LIMIT_CHOICES:
            esc_limit.addItem(label, nbytes)
        eidx = esc_limit.findData(self._escape_limit)
        if eidx < 0:
            # a custom config value (escape_limit allows any 0+) is not a preset;
            # add it so the combo shows the real current value, not a blank.
            esc_limit.addItem('After %d characters' % self._escape_limit,
                              self._escape_limit)
            eidx = esc_limit.count() - 1
        esc_limit.setCurrentIndex(eidx)
        _tip_row(session_box, 'Suppressed-output notice', esc_limit,
                 'An unterminated or over-long escape sequence makes the safe CLI '
                 'mode discard output (nothing after it shows until it ends) -- safe, '
                 'but it looks like a freeze. After this many characters are '
                 'suppressed, a one-time notice explains it. The output stays '
                 'suppressed either way; Never hides the notice.')

        _WARN_CHOICES = (('Always review', 'always'),
                         ('Only unicode / control', 'unicode'),
                         ('Never review', 'never'))
        paste_warn = QComboBox()
        for _wl, _wv in _WARN_CHOICES:
            paste_warn.addItem(_wl, _wv)
        paste_warn.setCurrentIndex(paste_warn.findData(self._paste_warn))
        _tip_row(session_box, 'Paste review', paste_warn,
                 'When to hold a paste for review before it reaches the shell: '
                 'Always, Only when it carries unicode/control characters (the '
                 'default -- the case worth a second look), or Never. A paste with '
                 'an embedded newline is always held for review whatever this is '
                 'set to.')
        copy_warn = QComboBox()
        for _wl, _wv in _WARN_CHOICES:
            copy_warn.addItem(_wl, _wv)
        copy_warn.setCurrentIndex(copy_warn.findData(self._copy_warn))
        _tip_row(session_box, 'Copy review', copy_warn,
                 'When to confirm before the selection is copied to the clipboard: '
                 'Always, Only when it carries unicode/control characters (the '
                 'default), or Never.')

        persist = QCheckBox()
        persist.setChecked(self._persist_session)
        _tip_row(session_box, 'Restore session on start', persist,
                 "Reopen the previous session's tabs and their scrollback (and "
                 'window size) when secure-terminal starts.')

        # Window-global settings (one per application, never per-tab) live only
        # here, not in the per-tab View menu.
        window_box = _section('Window')
        systray = QCheckBox()
        systray.setChecked(self._systray)
        _tip_row(window_box, 'System tray icon', systray,
                 'Show a system-tray icon with a few fixed actions (Show/Hide '
                 'window, New Tab, Quit) and enable the Tray-popup bell channel. '
                 'Off by default. The tray shows only fixed text -- never a '
                 'program-set title -- so untrusted output cannot deceive you '
                 'through it.')
        auto_tab_colors = QCheckBox()
        auto_tab_colors.setChecked(self._auto_tab_colors)
        _tip_row(window_box, 'Automatic tab colours', auto_tab_colors,
                 'Give each new tab a colour that differs from its neighbour, so '
                 'tabs are easy to tell apart at a glance. On by default; a colour '
                 'you set on a tab (right-click) overrides the automatic one.')

        from secure_terminal import clipboard_watch   # noqa: PLC0415
        clip_box = _section('Clipboard sanitizer')
        clip_warn_any = QCheckBox()
        clip_warn_any.setChecked(self._clip_warn_any)
        _tip_row(clip_box, 'Warn on any non-ASCII', clip_warn_any,
                 'The background clipboard sanitizer warns on ANY non-ASCII (accents, '
                 'CJK, emoji) too, not only hidden/deceptive characters. Off by '
                 'default. Also on the View > Clipboard sanitizer menu.')
        clip_autostart = QCheckBox()
        clip_autostart.setChecked(clipboard_watch.autostart_enabled())
        # Both gates: tray availability AND the admin lock (set_clip_autostart
        # refuses a locked change, so an editable-but-ignored control would mislead
        # -- matches the tray-menu control's gating).
        clip_autostart.setEnabled(self._clip_controls_enabled()
                                  and 'clip_autostart' not in self._locked)
        _tip_row(clip_box, 'Start sanitizer on login', clip_autostart,
                 'Start the tray clipboard sanitizer automatically at login. Needs the '
                 'system tray on -- it is a tray app, so turning the tray off turns '
                 'this off too.')

        # Bell: the four notification channels + the sound file, applied to every tab.
        # Channels are independent (any combination). The sound is an immediate action
        # (a sub-dialog), unlike the collect-then-apply checkboxes.
        bell_box = _section('Bell')
        bell_checks = {}
        for _blabel, _bchan, _btip in (
            ('Audible', 'audible',
             'Ring a short system beep (or the chosen sound file). Rate-limited.'),
            ('Visual', 'visual',
             'Flag the window for attention (window-manager urgency / taskbar '
             'flash). Rate-limited.'),
            ('Tray popup', 'tray',
             'Show a passive system-tray popup. Needs the system tray enabled '
             '(above); otherwise it has no effect. Rate-limited.'),
            ('Tab marker', 'tab',
             'Mark the tab that rang while in the background (a bell glyph + brief '
             'pulse), cleared when you focus it. On by default -- the least '
             'intrusive channel, no sound or window flash.'),
        ):
            _bcb = QCheckBox()
            _bcb.setChecked(_bchan in self._default_bell)
            _tip_row(bell_box, _blabel, _bcb, _btip)
            bell_checks[_bchan] = _bcb
        _bell_sound_lbl = QLabel(self._bell_sound_label())
        _bell_sound_lbl.setWordWrap(True)
        _bell_sound_choose = QPushButton('Choose...')
        _bell_sound_beep = QPushButton('Use system beep')
        _bell_sound_row = QWidget()
        _bsr = QHBoxLayout(_bell_sound_row)
        _bsr.setContentsMargins(0, 0, 0, 0)
        _bsr.addWidget(_bell_sound_lbl, 1)
        _bsr.addWidget(_bell_sound_choose)
        _bsr.addWidget(_bell_sound_beep)

        def _refresh_bell_sound(_lbl=_bell_sound_lbl):
            _lbl.setText(self._bell_sound_label())
        _bell_sound_choose.clicked.connect(
            lambda: (self._pick_bell_sound(), _refresh_bell_sound()))
        _bell_sound_beep.clicked.connect(
            lambda: (self.set_bell_sound(''), _refresh_bell_sound()))
        if self._bell_sound_locked():
            _bell_sound_choose.setEnabled(False)
            _bell_sound_beep.setEnabled(False)
        _tip_row(bell_box, 'Sound file', _bell_sound_row,
                 'The audible channel plays this file (restricted to the allowed '
                 'sound folders) or the plain system beep. Choosing / clearing applies '
                 'to every tab immediately.')

        # Size every dropdown to its own item count (capped): a Qt desktop theme
        # that reserves maxVisibleItems rows for the popup would otherwise leave
        # scrollable empty space below a short list -- most visibly the Font list,
        # which rarely has as many monospaced faces as the default cap.
        for _combo in (theme, font_family, scrollback, mode,
                       paste_warn, copy_warn, pdelay, esc_limit):
            _combo.setMaxVisibleItems(max(1, min(_combo.count(), 15)))

        # Every lockable control disables itself when its key is admin-locked: a
        # locked setting must not be editable into a value _apply_global then
        # silently discards -- an "edited but ignored" control misleads worse
        # than a greyed-out one. Table-driven for the same reason _GLOBAL_KEYS
        # is: a control added later without its guard would silently escape the
        # lock. (config key, not the dialog field: mode's key is unicode_mode.)
        for _w, _lock_key in (
            (theme, 'theme'), (font_family, 'font_family'),
            (font_size, 'font_size'), (ui_scale, 'ui_scale'), (zoom, 'zoom'),
            (scrollback, 'scrollback'), (mode, 'unicode_mode'),
            (colors, 'colors'), (markings, 'colored_markings'),
            (line_editing, 'line_editing'), (tui, 'tui'),
            (clip_read_always, 'osc_clipboard_read_always'),
            (tui_autobox_notice, 'tui_autobox_notice'), (osc, 'osc_notice'),
            (pdelay, 'paste_delay'), (esc_limit, 'escape_limit'),
            (paste_warn, 'paste_warn'),
            (copy_warn, 'copy_warn'), (persist, 'persist_session'),
            (systray, 'systray'), (auto_tab_colors, 'auto_tab_colors'),
            (clip_warn_any, 'clip_warn_any'),
        ):
            _w.setEnabled(_lock_key not in self._locked)
        # Bell channels are greyed together under the single 'bell' lock (the sound
        # buttons are gated by _bell_sound_locked where they are built).
        for _bcb in bell_checks.values():
            _bcb.setEnabled('bell' not in self._locked)
        # OSC feature checkboxes: _osc_locked, so a legacy allow_title lock also
        # greys osc_title/osc_notify (same reason _apply_global uses it).
        for _key, _cb in osc_checks.items():
            _cb.setEnabled(not self._osc_locked(_key))
        # Per-type notice checkboxes are all governed by the single osc_notice_off
        # key, so an admin lock on it greys every one (a per-type edit the apply
        # would discard would mislead worse than a greyed control).
        if 'osc_notice_off' in self._locked:
            for _ncb in osc_notice_checks.values():
                _ncb.setEnabled(False)

        scroll.setWidget(content)           # all sections scroll; buttons pinned below
        outer.addWidget(scroll)

        def _reset_defaults():
            # Repopulate each control with its shipped default (in-dialog only; nothing
            # persists until Apply). Skip a DISABLED control so a reset never flips a
            # setting the user is not allowed to change: an admin-locked key, or a
            # tray-gated clip_autostart, is already setEnabled(False) above -- one guard
            # covers both. Defaults mirror the constructor's fallbacks; the drift guard
            # is a test comparing this against a freshly-defaulted window.
            def _set(widget, apply_default):
                if widget.isEnabled():
                    apply_default()
            _set(theme, lambda: theme.setCurrentIndex(theme.findData('light')))
            _set(font_family,
                 lambda: font_family.setCurrentFont(QFont(DEFAULT_FONT_FAMILY)))
            _set(font_size, lambda: font_size.setValue(BASE_POINT_SIZE))
            _set(ui_scale, lambda: ui_scale.setValue(100))
            _set(zoom, lambda: zoom.setValue(100))
            _set(scrollback, lambda: scrollback.setCurrentIndex(scrollback.findData(0)))
            _set(mode, lambda: mode.setCurrentIndex(mode.findData('detail')))
            _set(colors, lambda: colors.setChecked(True))
            _set(markings, lambda: markings.setChecked(True))
            _set(clip_read_always, lambda: clip_read_always.setChecked(False))
            _set(line_editing, lambda: line_editing.setCurrentIndex(
                line_editing.findData('full')))
            _set(tui, lambda: tui.setChecked(False))
            _set(tui_autobox_notice, lambda: tui_autobox_notice.setChecked(True))
            _set(osc, lambda: osc.setChecked(True))
            for _rk, _rcb in osc_checks.items():
                # osc_title SHIPS on (title shown but quarantined to line 2); every other
                # OSC feature ships off. Reset to those shipped defaults, not all-off.
                _set(_rcb, lambda _rcb=_rcb, _rk=_rk: _rcb.setChecked(_rk == 'osc_title'))
            # Per-type notice toggles: ticked == notify, so reset to the shipped
            # default mute set (title/palette OFF, the rest ON). Missing here, Reset
            # left them as the user set them and a following Apply persisted a mute
            # set that was not the default.
            for _rk, _ncb in osc_notice_checks.items():
                _set(_ncb, lambda _ncb=_ncb, _rk=_rk:
                     _ncb.setChecked(_rk not in OSC_NOTICE_DEFAULT_OFF))
            _set(pdelay, lambda: pdelay.setCurrentIndex(pdelay.findData(3)))
            _set(esc_limit, lambda: esc_limit.setCurrentIndex(esc_limit.findData(4096)))
            _set(paste_warn,
                 lambda: paste_warn.setCurrentIndex(paste_warn.findData('unicode')))
            _set(copy_warn,
                 lambda: copy_warn.setCurrentIndex(copy_warn.findData('unicode')))
            _set(persist, lambda: persist.setChecked(True))
            _set(systray, lambda: systray.setChecked(False))
            _set(auto_tab_colors, lambda: auto_tab_colors.setChecked(True))
            _set(clip_warn_any, lambda: clip_warn_any.setChecked(False))
            _set(clip_autostart, lambda: clip_autostart.setChecked(False))
            # Bell channels: shipped default is 'tab' only (the least-intrusive
            # channel), every other channel off.
            for _rc, _rcb in bell_checks.items():
                _set(_rcb, lambda _rcb=_rcb, _rc=_rc: _rcb.setChecked(_rc == 'tab'))

        buttons = QHBoxLayout()
        reset = QPushButton('Reset to defaults')
        reset.clicked.connect(_reset_defaults)
        buttons.addWidget(reset)
        buttons.addStretch(1)
        cancel = QPushButton('Cancel')
        cancel.clicked.connect(dialog.reject)
        apply_all = QPushButton('Apply to all tabs')
        apply_all.setDefault(True)
        apply_all.clicked.connect(dialog.accept)
        buttons.addWidget(cancel)
        buttons.addWidget(apply_all)
        outer.addLayout(buttons)

        def _live_zoom(direction, _dlg=dialog, _spin=ui_scale):
            # Ctrl+wheel: step the chrome scale and re-apply it to the OPEN dialog.
            if 'ui_scale' in self._locked:
                return                      # admin-locked; not user-changeable
            new = max(UI_SCALE_MIN,
                      min(UI_SCALE_MAX, self._ui_scale + direction * UI_SCALE_STEP))
            if new != self._ui_scale:
                self._ui_scale = new
                _spin.setValue(new)         # keep the Menu-size field in step
                _select_labels(_dlg, new)   # live re-scale (base captured once)
                self._persist()
        dialog.on_zoom = _live_zoom

        _select_labels(dialog, self._ui_scale)
        # Open tall enough to show every section without a scrollbar by default; cap to
        # the screen so a large Menu-size scale (or a small display) still fits, and only
        # then does the scroll area engage. Width follows the content so nothing clips.
        _screen = QApplication.primaryScreen()
        if _screen is not None:
            _avail = _screen.availableGeometry()
            _chint = content.sizeHint()
            _m = outer.contentsMargins()
            _need_h = (_chint.height() + reset.sizeHint().height()
                       + _m.top() + _m.bottom() + outer.spacing() + 8)
            # Reserve the REAL vertical-scrollbar width plus the outer layout margins,
            # so when the height cap engages the vbar and Qt steals its width from the
            # viewport, the content still fits at its natural width -- no horizontal bar
            # unless the screen is too narrow.
            _sb = cast(QScrollBar, scroll.verticalScrollBar()).sizeHint().width()
            _need_w = (_chint.width() + _m.left() + _m.right()
                       + 2 * scroll.frameWidth() + _sb + 4)
            dialog.resize(min(_avail.width(), max(dialog.width(), _need_w)),
                          min(int(_avail.height() * 0.9), _need_h))
        prev_ui_scale = self._ui_scale
        if dialog.exec() != QDialog.DialogCode.Accepted:
            # Ctrl+wheel (_live_zoom) mutated self._ui_scale and _persist()ed it LIVE
            # during the dialog; Cancel must discard it like every other field. Revert
            # the in-memory scale and re-persist so neither the session nor the on-disk
            # config keeps a cancelled zoom.
            if self._ui_scale != prev_ui_scale:
                self._ui_scale = prev_ui_scale
                self._persist()
            return
        # Backstop the whole gather + apply: this runs inside the act_global
        # triggered slot, and under PyQt6 an uncaught exception in a slot calls
        # abort() -- a single bad setting would destroy the user's terminal
        # session and every program running in it. A settings apply must never
        # do that, so catch, log the full traceback (the bug stays diagnosable),
        # and tell the user; the session keeps running. The leaf setters remain
        # individually hardened -- this only guarantees no apply can ever be fatal.
        try:
            self._apply_global({
                'theme': theme.currentData(), 'zoom': zoom.value(),
                'font_family': font_family.currentFont().family(),
                'font_size': font_size.value(),
                'ui_scale': ui_scale.value(),
                'mode': mode.currentData(), 'colors': colors.isChecked(),
                'markings': markings.isChecked(),
                'osc_clipboard_read_always': clip_read_always.isChecked(),
                'line_editing': line_editing.currentData(),
                'tui': tui.isChecked(),
                'osc': {k: cb.isChecked() for k, cb in osc_checks.items()},
                'osc_notice': osc.isChecked(),
                'osc_notice_types': {k: cb.isChecked()      # True == notify
                                     for k, cb in osc_notice_checks.items()},
                'tui_autobox_notice': tui_autobox_notice.isChecked(),
                'scrollback': scrollback.currentData(), 'paste_delay': pdelay.currentData(),
                'escape_limit': esc_limit.currentData(),
                'paste_warn': paste_warn.currentData(), 'copy_warn': copy_warn.currentData(),
                'persist': persist.isChecked(),
                'systray': systray.isChecked(),
                'auto_tab_colors': auto_tab_colors.isChecked(),
                'clip_warn_any': clip_warn_any.isChecked(),
                'clip_autostart': clip_autostart.isChecked(),
                'bell': {c: cb.isChecked() for c, cb in bell_checks.items()},
            })
        except Exception:
            import traceback as _tb
            sys.stderr.write('secure-terminal: applying settings failed:\n'
                             + _tb.format_exc())
            QMessageBox.warning(
                self, 'Settings',
                'Some settings could not be applied; your session is '
                'unaffected. Details are on the terminal output.')

    def _apply_global(self, opts):
        """Apply the global-settings choices to every open tab and store the new
        defaults. TUI mode changes only the default for new tabs -- switching it
        would restart the shell in each existing tab, throwing away running work,
        which a settings dialog must not do."""
        # ONE guarded pass over every key this dialog can set, driven by the
        # _GLOBAL_KEYS table. A locked key keeps its admin value -- written back
        # into `opts` so the per-tab apply below uses the admin value too -- and an
        # unlocked one is stored. Previously the lock list covered six keys while
        # the assignments below covered fourteen, so paste_warn/copy_warn (and the
        # rest) were settable from here even when an administrator had locked them,
        # although their menu setters correctly refused. A table keyed off the
        # persisted set means a NEW key is guarded by default rather than by
        # remembering to extend a second list.
        for key, field, attr in self._GLOBAL_KEYS:
            if key in self._locked:
                opts[field] = getattr(self, attr)
            elif field in opts:
                setattr(self, attr, opts[field])
        # granular OSC defaults: a locked feature keeps its current value.
        osc = dict(opts.get('osc', {}))
        for key in osc:
            # _osc_locked, not `in self._locked`: a legacy lock=allow_title also
            # locks osc_title/osc_notify, and checking the raw key let the dialog
            # apply them to every tab straight past that lock.
            if self._osc_locked(key):
                osc[key] = self._osc_defaults.get(key, False)
        if 'osc_notice' in opts:
            self.act_osc_notice.setChecked(self._osc_notice)
        # Per-type notice mutes (ticked == notify). A lock on osc_notice_off keeps
        # the current set (the dialog greyed the controls, so opts carries the old
        # values, but guard anyway to match every other locked-key path).
        if 'osc_notice_types' in opts and 'osc_notice_off' not in self._locked:
            off = {k for k, notify in opts['osc_notice_types'].items() if not notify}
            self._osc_notice_off = off
            for k, act in self._osc_notice_actions.items():   # keep the hidden actions in sync
                act.setChecked(k not in off)
            if off:
                self._clear_advisories('osc')   # drop a showing notice for a muted type
        if 'tui_autobox_notice' in opts:
            self.act_tui_autobox_notice.setChecked(self._tui_autobox_notice)
        for key, value in osc.items():
            self._osc_defaults[key] = value
            if key in self._osc_actions:
                self._osc_actions[key].setChecked(value)
        self._default_allow_title = (self._osc_defaults.get('osc_title')
                                     or self._osc_defaults.get('osc_notify'))
        # keep the two-line tab bar in step with the osc_title default: the line-2
        # quarantine band (untrusted program title) is reserved only while titles
        # are allowed. (Placed here, the sole global osc-apply site, so it survives
        # the removal of the per-tab set_osc menu handler.)
        self.tabs.tabBar().set_two_line(self._osc_defaults.get('osc_title', False))
        # Bell channels (all four): a 'bell' lock keeps the current set (the dialog
        # greyed the checkboxes, but guard like every other locked key); otherwise the
        # dialog's set becomes the new default. Tick the hidden state-holder actions so
        # _sync_chrome_to_tab / _apply_locks stay consistent. Applied per-tab below.
        bell_chans = None
        if 'bell' in opts:
            if 'bell' in self._locked:
                bell_chans = set(self._default_bell)
            else:
                bell_chans = {c for c, on in opts['bell'].items() if on}
                self._default_bell = bell_chans
            for _c, _act in self._bell_actions.items():
                _act.setChecked(_c in bell_chans)
        for term in self._real_terms():
            term.apply_theme(opts['theme'])
            term.apply_zoom(opts['zoom'])
            term.set_font_family(self._default_font_family)
            term.set_font_size(self._default_font_size)
            term.apply_mode(opts['mode'])
            term.apply_colors(opts['colors'])
            term.apply_markings(self._default_markings)   # _GLOBAL_KEYS resolved it (lock-aware)
            term.apply_line_editing(opts['line_editing'])
            for key, value in osc.items():
                term.apply_osc(key, value)
            self._refresh_tab_label(term)   # line-2 title visibility follows osc_title
            term.apply_scrollback(opts['scrollback'])
            term.apply_paste_delay(opts['paste_delay'])
            term.apply_escape_limit(opts['escape_limit'])
            term.apply_paste_warn(self._paste_warn)
            term.apply_copy_warn(self._copy_warn)
            if bell_chans is not None:
                term.apply_bell(bell_chans)   # bell now lives in this dialog (all tabs)
        self._apply_container_theme(opts['theme'])   # keep the container in step
        self._apply_app_palette(opts['theme'])        # chrome follows the applied theme
        # An OPEN review mirrors the reviewed tab's theme/mode/font/zoom, and this
        # global-settings apply just changed all of them on that tab -- so refresh the
        # mirror too, exactly as the per-tab setters do (a no-op when no review is open).
        self._review_bar.rerender_mirror()
        if 'auto_tab_colors' in opts:
            self.set_auto_tab_colors(opts['auto_tab_colors'])
        if 'systray' in opts:
            self.set_systray(opts['systray'])
        # AFTER set_systray, so its coupling (tray off -> autostart off) settles
        # first and set_clip_autostart then sees the applied tray state.
        # Only write clip_warn_any when the user actually toggled it in this dialog:
        # the clipboard-watch daemon may have changed it on disk since the dialog
        # opened, and re-writing the stale checkbox value would clobber that (and
        # push the stale value to a running daemon).
        if 'clip_warn_any' in opts and opts['clip_warn_any'] != self._clip_warn_any:
            self.set_clip_warn_any(opts['clip_warn_any'])
        from secure_terminal import clipboard_watch   # noqa: PLC0415
        if 'clip_autostart' in opts \
                and opts['clip_autostart'] != clipboard_watch.autostart_enabled():
            # Guard against the stale dialog snapshot, like clip_warn_any above: the
            # checkbox was seeded from autostart_enabled() at dialog-open time, so an
            # unconditional apply would re-write the OPEN-time value and clobber a change
            # made on disk since (e.g. the tray's login toggle). Re-read the live state
            # and apply only a genuine difference.
            self.set_clip_autostart(opts['clip_autostart'])
        if 'osc_clipboard_read_always' in opts:
            # Applied via its setter (pushes to every tab + honours its own admin lock),
            # like the other window-scoped toggles above; _persist() below stores it.
            self.set_clipboard_read_always(opts['osc_clipboard_read_always'])
        self._sync_paste_delay_menu()   # menu check reflects the applied delay
        self.set_persist_session(opts['persist'])
        self._sync_chrome_to_tab()
        self._persist()

    # A labelled, bordered group of mutually-exclusive chip buttons -- the
    # visible, self-explaining form of a setting (e.g. "unicode: Box Reveal
    # Show"). Makes the setting's NAME and its options obvious to a new user,
    # where a bare row of toggle icons did not. Returns (frame, {key: button}).
    # An inactive chip wears a RAISED (outset) 1px border over a top-lit
    # gradient, so an unselected option looks physically clickable; the active
    # chip (the per-key :checked rule below) flips to a PRESSED (inset) border
    # over a top-shadowed fill. Border WIDTH is 1px in both states -- only the
    # style flips -- and the padding drops by 1px per side to absorb it, so the
    # chip's size (hence the responsive toolbar's tier widths) is unchanged.
    _CHIP_CSS = (
        'QFrame#chip{border:1px solid palette(mid);border-radius:6px;'
        'background:palette(base)}'
        'QFrame#chip > QLabel{color:palette(mid);font-size:11px;'
        'padding:0 2px 0 4px;background:transparent}'
        'QFrame#chip QPushButton{border:1px solid palette(midlight);'
        'border-style:outset;padding:1px 4px;border-radius:4px;'
        'color:palette(text);background:qlineargradient(x1:0,y1:0,x2:0,y2:1,'
        'stop:0 palette(light),stop:1 palette(button))}'
        'QFrame#chip QPushButton:hover:!checked{'
        'background:qlineargradient(x1:0,y1:0,x2:0,y2:1,'
        'stop:0 palette(midlight),stop:1 palette(button))}'
    )

    def _chip_group(self, caption, specs, on_select):
        frame = _ChipFrame(self)
        frame.setObjectName('chip')
        row = QHBoxLayout(frame)
        row.setContentsMargins(1, 0, 2, 0)
        row.setSpacing(1)
        # kept as an attribute so the responsive toolbar can hide the caption in
        # icon-only compact mode (the chip labels and tooltips still identify it).
        frame.caption_label = QLabel(caption, frame)
        row.addWidget(frame.caption_label)
        group = QButtonGroup(frame)
        group.setExclusive(True)
        buttons = {}
        # Style the FRAME (so its border and every descendant chip is covered);
        # per-chip checked colour is an object-name rule in the same sheet, so each
        # chip keeps its class colour: green for the safe modes (Box, Reveal, Detail),
        # neutral grey for a chosen non-safe mode (Show, TUI).
        css = self._CHIP_CSS
        for key, label, colour, tip in specs:
            btn = QPushButton(label, frame)
            btn.setObjectName('chip_' + key)
            btn.setCheckable(True)
            btn.setToolTip(tip)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            # A toolbar chip must not steal keyboard focus from the terminal:
            # otherwise clicking it to change the mode stops the terminal's caret
            # from blinking (it looks like the cursor vanished).
            btn.setFocusPolicy(Qt.FocusPolicy.NoFocus)
            # A class-coloured dot (the old toolbar symbol) on the risk-bearing
            # chips: green for the safe modes, neutral grey for a chosen non-safe
            # mode (Show, TUI). It shows the class at a glance even when the chip is
            # not the selected one, without a saturated always-on alarm colour.
            if colour:
                btn.setIcon(_dot_icon(colour))
            checked = colour or '#3b7ddd'
            # active chip = PRESSED: an inset border plus a top-shadowed gradient
            # (a darker shade at the top edge fading to the class colour below)
            # recesses it, so the selected mode reads as pushed in while keeping
            # its class-colour fill and legible #fff text. `shadow` is the class
            # colour at ~72% brightness (integer math, no float).
            _ch = checked.lstrip('#')
            shadow = '#%02x%02x%02x' % tuple(
                int(_ch[i:i + 2], 16) * 46 // 64 for i in (0, 2, 4))
            css += ('QFrame#chip QPushButton#chip_%s:checked'
                    '{border-style:inset;border-color:%s;color:#fff;'
                    'font-weight:600;background:qlineargradient('
                    'x1:0,y1:0,x2:0,y2:1,stop:0 %s,stop:0.55 %s,stop:1 %s)}'
                    % (key, shadow, shadow, checked, checked))
            if colour:
                # hover previews the option's class colour (a light tint): green for
                # the safe modes, neutral grey for a chosen non-safe mode.
                h = colour.lstrip('#')
                tint = 'rgba(%d,%d,%d,0.22)' % (
                    int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16))
                css += ('QFrame#chip QPushButton#chip_%s:hover:!checked'
                        '{background:%s}' % (key, tint))
            btn.toggled.connect(
                lambda on, k=key: (on and not self._syncing) and on_select(k))
            group.addButton(btn)
            row.addWidget(btn)
            buttons[key] = btn
        frame.setStyleSheet(css)
        return frame, buttons

    def _set_chip(self, buttons, key):
        """Programmatically select a chip WITHOUT firing its handler (guarded by
        self._syncing), so reflecting state never loops back into a setter."""
        btn = buttons.get(key)
        if btn is None or btn.isChecked():
            return
        self._syncing = True
        try:
            btn.setChecked(True)
        finally:
            self._syncing = False

    def _build_toolbar(self):
        bar = QToolBar('Main', self)
        bar.setMovable(False)
        bar.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.addToolBar(bar)

        bar.addAction(self.act_new)
        # dropdown arrow on the New Tab button offers CLI vs TUI; the main button
        # still opens a default-mode tab.
        _new_btn = bar.widgetForAction(self.act_new)
        if isinstance(_new_btn, QToolButton):
            _new_menu = QMenu(_new_btn)
            _new_menu.addAction(self.act_new_cli)
            _new_menu.addAction(self.act_new_tui)
            _new_btn.setMenu(_new_menu)
            _new_btn.setPopupMode(QToolButton.ToolButtonPopupMode.MenuButtonPopup)
        bar.addSeparator()
        bar.addAction(self.act_copy)
        bar.addAction(self.act_paste)
        bar.addSeparator()
        bar.addAction(self.act_terminate)
        bar.addAction(self.act_freeze)

        spacer = QWidget(bar)
        spacer.setSizePolicy(QSizePolicy.Policy.Expanding,
                             QSizePolicy.Policy.Preferred)
        bar.addWidget(spacer)

        # unicode display mode: Box (green, lossy) / Reveal (green, lossless) /
        # Show (red, a glyph can deceive). Grouped and labelled so it is obvious
        # these three are one unicode setting.
        uni_frame, self._mode_buttons = self._chip_group('unicode:', (
            ('state', 'State', '#1f8a54', self.act_state.toolTip()),
            ('box', 'Box', '#1f8a54', self.act_box.toolTip()),
            ('reveal', 'Reveal', '#1f8a54', self.act_reveal.toolTip()),
            ('detail', 'Detail', '#1f8a54', self.act_detail.toolTip()),
            ('show', 'Show', MODE_NEUTRAL, self.act_show.toolTip()),
        ), self.set_mode)
        bar.addWidget(uni_frame)

        # rendering mode: CLI (line mode, the safe default) vs TUI (opt-in
        # full-screen). TUI is the riskier choice, so its chip is yellow.
        mode_frame, self._tui_buttons = self._chip_group('mode:', (
            ('cli', 'CLI', None,
             'CLI mode: program output is shown as safe display. Append-only and '
             'tamper-evident -- output can only be added, never moved or erased, '
             'so a hostile program cannot rewrite what you already saw.'),
            ('tui', 'TUI', MODE_NEUTRAL, TUI_TOOLTIP),
        ), lambda k: self.set_tui(k == 'tui'))
        self._tui_frame = mode_frame
        bar.addWidget(mode_frame)

        # ANSI colours on/off.
        col_frame, self._colors_buttons = self._chip_group('colours:', (
            ('on', 'On', None, self.act_colors.toolTip()),
            ('off', 'Off', None, 'Show program output without ANSI colours.'),
        ), lambda k: self.set_colors(k == 'on'))
        bar.addWidget(col_frame)

        # reflect the current defaults on the freshly-built chips
        self._set_chip(self._mode_buttons, self._default_mode)
        self._set_chip(self._colors_buttons,
                       'on' if self._default_colors else 'off')
        self._set_chip(self._tui_buttons, 'tui' if self._default_tui else 'cli')

        # neutral mode indicator, shown only while TUI mode is active. A toolbar
        # widget is shown/hidden through the QAction addWidget() returns.
        self.tui_dot = QLabel(bar)
        self.tui_dot.setFixedSize(14, 14)
        self.tui_dot.setStyleSheet(
            'background-color:%s; border-radius:7px;' % MODE_NEUTRAL)
        self.tui_dot.setToolTip(TUI_TOOLTIP)
        self.tui_dot_action = cast(QAction, bar.addWidget(self.tui_dot))
        self.tui_dot_action.setVisible(False)
        bar.addSeparator()

        bar.addWidget(QLabel('Zoom ', bar))
        self.zoom_box = QSpinBox(bar)
        self.zoom_box.setRange(ZOOM_MIN, ZOOM_MAX)
        self.zoom_box.setSingleStep(ZOOM_STEP)
        self.zoom_box.setSuffix('%')
        self.zoom_box.setValue(self._default_zoom)
        self.zoom_box.setToolTip('Text size of the current tab (Up/Down or type '
                                 'a value; Ctrl+wheel over the terminal)')
        self.zoom_box.valueChanged.connect(self.set_zoom)
        bar.addWidget(self.zoom_box)

        # A shorter toolbar label than the "Terminate Program" menu entry, to keep
        # the full layout narrow; the menu and tooltip keep the full wording.
        self.act_terminate.setIconText('Terminate')
        # Chip captions hidden ONLY in the narrowest (icons) tier; the chip labels
        # and every tooltip still identify each control. (Only frame-child widgets
        # are hidden here -- a widget added straight to the toolbar is re-shown by
        # the bar's own action-visibility management on relayout, so it would not
        # stay hidden.)
        self._compact_hide = [uni_frame.caption_label, mode_frame.caption_label,
                              col_frame.caption_label]
        # Learn, in the active font, the width each display tier needs, then relayout
        # for the current window width. Set _toolbar LAST so an early resizeEvent
        # (before this point) stays a no-op.
        self._toolbar = bar
        # Three display tiers, richest first, so no control ever folds behind the
        # ">>" overflow chevron while the labels stay as informative as the width
        # allows:
        #   full    -- text-beside-icon action buttons + chip captions
        #   labeled -- icon-only action buttons + chip captions
        #   icons   -- icon-only action buttons, chip captions hidden
        # Measure each in the WORST case -- TUI indicator visible. The dot shows
        # only while TUI is active; a threshold cached without it would let the bar
        # overflow near a boundary once TUI turns on, so account for it up front.
        _dot_visible = self.tui_dot_action.isVisible()
        self.tui_dot_action.setVisible(True)
        self._toolbar_tiers = []
        for _tier in ('full', 'labeled', 'icons'):
            self._set_toolbar_tier(_tier)
            cast(QLayout, bar.layout()).activate()
            self._toolbar_tiers.append((_tier, bar.sizeHint().width()))
        self._toolbar_full_width = self._toolbar_tiers[0][1]
        self.tui_dot_action.setVisible(_dot_visible)
        self._set_toolbar_tier('full')   # known state matching the hysteresis start
        self._relayout_toolbar()

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self._relayout_toolbar()
        # the overlay is not in the layout, so it must be re-placed by hand: its width
        # follows the terminal and its wrapped height follows that width.
        self._position_banner()

    def _relayout_toolbar(self):
        """Keep every toolbar control reachable at narrow widths by picking the
        richest display tier that fits the current width, so Qt never folds
        controls behind the ">>" overflow chevron. Stepping DOWN to a leaner tier
        happens immediately (a control would otherwise overflow); stepping UP waits
        for a hysteresis band past the tier's width so the switch does not oscillate
        at a boundary."""
        # getattr, not self._toolbar: a resizeEvent can be dispatched while the
        # window is still constructing, before the attribute is even bound.
        bar = getattr(self, '_toolbar', None)
        if bar is None:
            return
        tiers = self._toolbar_tiers
        width = self.width()
        # richest tier whose width fits; fall back to the leanest if none does
        # (below the minimum window width nothing fits -- unavoidable, as today).
        target = tiers[-1][0]
        for name, need in tiers:
            if width >= need:
                target = name
                break
        order = [t[0] for t in tiers]
        needs = dict(tiers)
        # a lower index is a richer tier: block the step UP until past the slack.
        if order.index(target) < order.index(self._toolbar_tier) \
                and width < needs[target] + TOOLBAR_COMPACT_SLACK:
            target = self._toolbar_tier
        if target != self._toolbar_tier:
            self._set_toolbar_tier(target)

    def _set_toolbar_tier(self, tier):
        self._toolbar_tier = tier
        # _toolbar is a QToolBar by the time a tier is applied (pyrefly types it Optional
        # from its None default in __init__).
        assert self._toolbar is not None   # a tier is applied only after the toolbar is built
        self._toolbar.setToolButtonStyle(
            Qt.ToolButtonStyle.ToolButtonTextBesideIcon if tier == 'full'
            else Qt.ToolButtonStyle.ToolButtonIconOnly)
        for label in self._compact_hide:
            label.setVisible(tier != 'icons')

    # -- session persistence --------------------------------------------------
    def _session_tabs(self):
        tabs = []
        # Real terminals only: a surviving restore placeholder (a bare QWidget) has none
        # of the toPlainText/current_* accessors below, so it would abort the save.
        for term in self._real_terms():
            text = session.cap_text(term.toPlainText(), term.current_scrollback())
            tabs.append({
                'uid': self._tab_ids[term],   # durable id: keys the log + save files
                'name': self._user_titles.get(term, ''),
                'color': self._tab_colors.get(term, ''),
                'theme': term.current_theme(),
                'zoom': term.current_zoom(),
                'mode': term.current_mode(),
                'font_family': term.current_font_family(),
                'colors': term.colors_enabled(),
            'line_editing': term.line_editing(),
                'markings': term.markings_enabled(),
                'tui': term.current_tui(),
                'allow_title': term.allow_title_enabled(),
                'osc': {_f[0]: term.osc_enabled(_f[0]) for _f in OSC_FEATURES},
                'bell': term.bell_spec(),
                'scrollback': term.current_scrollback(),
                'cwd': term.shell_cwd(),      # restore the tab in the same directory
                'text': text,
            })
        return tabs

    def set_persist_session(self, enabled):
        if 'persist_session' in self._locked:
            return                        # admin-locked; not user-changeable
        self._persist_session = bool(enabled)
        self.act_persist.setChecked(enabled)
        if not enabled:
            session.clear()
        self._persist()

    def set_confirm_close(self, enabled):
        if 'confirm_close' in self._locked:
            return                        # admin-locked; not user-changeable
        self._confirm_close = bool(enabled)
        self.act_confirm_close.setChecked(enabled)
        self._persist()

    def _confirm_running_close(self, title, question, terms):
        """True if it is OK to proceed with a close. When the confirm-on-close
        setting is on and any terminal in `terms` still runs a foreground program
        (something other than its shell), ask first; return False if the user
        declines. A no-op (returns True) when the setting is off or nothing is
        running, so the normal close path is untouched."""
        if not self._confirm_close:
            return True
        if not any(t is not None and t.has_foreground_program() for t in terms):
            return True
        reply = QMessageBox.question(
            self, title, question,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No)
        return reply == QMessageBox.StandardButton.Yes

    def clear_saved_session(self):
        session.clear()

    # -- settings / state locations -------------------------------------------
    def _open_path(self, path):
        # open the folder in the file manager; fall back to its parent when the
        # path itself does not exist yet (e.g. an unused drop-in dir).
        target = path if os.path.exists(path) else os.path.dirname(path)
        QDesktopServices.openUrl(QUrl.fromLocalFile(target))

    def show_locations(self):
        rows = [('Settings (written here)', settings.user_config_file())]
        labels = ['Built-in defaults', 'System drop-in', 'Local drop-in',
                  'User drop-in']
        for label, directory in zip(labels, settings.config_dirs()):
            rows.append((label, directory))
        rows.append(('Saved session', session.session_path()))
        # Where a saved / opened transcript is written (open_transcript, save on restore).
        rows.append(('Transcripts', session._state_dir()))

        dialog = QDialog(self)
        dialog.setWindowTitle('Folders & Files')
        grid = QGridLayout(dialog)
        grid.addWidget(QLabel(
            'Settings are read from these .conf drop-in directories (later '
            'overrides earlier); the app writes to the first file. Session state '
            'is separate.'), 0, 0, 1, 4)
        for row, (label, path) in enumerate(rows, start=1):
            grid.addWidget(QLabel(label), row, 0)
            field = QLineEdit(path)
            field.setReadOnly(True)
            field.setMinimumWidth(380)
            grid.addWidget(field, row, 1)
            copy = QPushButton('Copy')
            copy.clicked.connect(
                lambda _checked, p=path: cast(QClipboard, QApplication.clipboard()).setText(p))
            grid.addWidget(copy, row, 2)
            open_button = QPushButton('Open')
            open_button.clicked.connect(
                lambda _checked, p=path: self._open_path(p))
            grid.addWidget(open_button, row, 3)
        close = QPushButton('Close')
        close.clicked.connect(dialog.accept)
        grid.addWidget(close, len(rows) + 1, 3)
        _select_labels(dialog, self._ui_scale)
        dialog.exec()

    @staticmethod
    def _activation_should_claim_focus(fw):
        # Focus is "loose" -- claim it for the terminal -- only when NO input child holds it:
        # None (nothing focused) or the tab bar (arrow keys would step tabs, not type). Any
        # real input child keeps its focus -- the terminal, the find bar, the paste/copy
        # review editor, the zoom box, a dialog -- so reactivation cannot drop a pending
        # review on the next Enter/Esc or misroute a half-typed value.
        return fw is None or isinstance(fw, QTabBar)

    def changeEvent(self, event):
        # On window activation (alt-tab back, a fresh open-all launch, a raise) Qt may leave
        # focus loose -- the tab looks active but typing needs an extra click. Claim focus
        # for the current terminal only then (the tab-switch path, which always focuses the
        # new terminal, is separate).
        if event.type() == QEvent.Type.ActivationChange and self.isActiveWindow() \
                and self._activation_should_claim_focus(QApplication.focusWidget()):
            self._focus_current_terminal()
        super().changeEvent(event)

    # -- lifecycle ------------------------------------------------------------
    def closeEvent(self, event):
        # Finish any deferred session restore first, so a tab that had not yet been
        # re-created is not dropped from the saved session (its log would otherwise
        # be pruned by session.save).
        while self._deferred_restore:
            self._swap_placeholder(self._deferred_restore.pop(0))
        # Close-to-tray: when the tray icon is on AND the in-process clipboard sanitizer
        # is running in the background, a window close HIDES to tray and keeps the process
        # (and the sanitizer) alive rather than quitting -- the "background" in "run in the
        # background" means it outlives the window. An explicit Quit (tray menu -> sets
        # _really_quit) tears down instead. A signal-driven quit (SIGTERM/SIGINT/SIGHUP,
        # e.g. logout/shutdown) sets _force_close and must ALSO tear down and save, never
        # hide -- else the process lingers through shutdown with the session unsaved.
        # Guarded on a live tray, so there is always somewhere to hide from.
        if (self._systray and self._tray is not None
                and self._clip_bg_watcher is not None
                and not self._really_quit and not self._force_close):
            event.ignore()
            self.hide()
            return
        # Real terminals only: a restore placeholder can survive the drain above (an
        # unknown placeholder is a safe swap no-op), and has_foreground_program /
        # shutdown are SecureTerminal methods a bare QWidget placeholder has neither of
        # -- an AttributeError here escapes closeEvent and aborts the process.
        terms = self._real_terms()
        running = sum(1 for t in terms if t.has_foreground_program())
        # A signal-driven / programmatic quit skips the interactive confirmation:
        # there is no user to answer it, and a modal opened during XCB teardown
        # segfaults (see _install_signal_quit).
        if running and not self._force_close and not self._confirm_running_close(
                'Quit?',
                ('A program is still running in %d tab%s. Quit anyway?'
                 % (running, '' if running == 1 else 's')),
                terms):
            event.ignore()
            return
        if self._throwaway:
            # An unnamed --new-instance is not restorable (a fresh id each launch), so
            # leaving its isolated subtree behind is pure orphan -- remove it whole.
            session.remove_instance()
        elif self._persist_session:
            session.save(self._session_tabs(), self._window_state(),
                         self.tabs.currentIndex())
        else:
            session.clear()
        if self._clip_bg_watcher is not None:   # real quit: stop the in-process sanitizer
            self._clip_bg_watcher.stop()
            self._clip_bg_watcher = None
        # RE-DERIVE the live terms rather than reuse the `terms` snapshot: a tab whose shell
        # exited DURING the confirm modal's nested event loop was already closed and
        # deleteLater()'d by close_tab, so the snapshot now holds a freed C++ object --
        # shutdown() on it raises RuntimeError, aborting closeEvent before the later tabs
        # hang up their PTYs (an fd/child leak). Guard each with _tab_is_live too, matching
        # _save_capture, in case a deletion is mid-flight.
        for t in self._real_terms():
            if self._tab_is_live(t):
                t.shutdown()
        super().closeEvent(event)


def _confirm_terminate(windows):
    """True if it is OK to terminate. Asked ONCE, aggregated across every window:
    when confirm-on-close is on and any terminal still runs a foreground program,
    prompt. Returns True (proceed) when nothing is running or the setting is off.
    A single decision is what makes a signal atomic -- a veto must keep EVERY
    window, so the count and the prompt span all of them, not one at a time."""
    terms = [t for window in windows for t in window._real_terms()]
    running = sum(1 for t in terms if t.has_foreground_program())
    host = next((w for w in windows if w._confirm_close), windows[0])
    return host._confirm_running_close(
        'Quit?',
        'A program is still running in %d tab%s. Quit anyway?'
        % (running, '' if running == 1 else 's'),
        terms)


def _signal_close_windows(app):
    """Crash-safe, ATOMIC terminate on a signal, run on the LIVE event loop. A
    signal is one decision for the whole app: confirm ONCE across all windows (see
    _confirm_terminate), and a veto keeps EVERY window -- never close some (an idle
    tab) while another's prompt is still unanswered, which would apply the terminate
    only partly. On confirm, force every window closed (the decision is made, so no
    per-window re-prompt); Qt quits when the last closes and aboutToQuit tears the
    ptys down while the loop is up. The single modal thus opens while XCB is alive,
    never during the teardown a direct quit() would start (a modal run mid-teardown
    segfaults). app._signal_close_pending is cleared on return, so a vetoed
    terminate re-arms for the next signal."""
    try:
        windows = [w for w in app.topLevelWidgets() if isinstance(w, MainWindow)]
        if not windows:
            app.quit()                  # no window to confirm -- honor the signal
            return
        if not _confirm_terminate(windows):
            return                      # a running program, vetoed -> abort; nothing closes
        for window in windows:
            window._force_close = True  # decided once -> close without re-asking
            window.close()
    finally:
        app._signal_close_pending = False


def _install_signal_quit(app):
    """Confirm-then-terminate on the usual signals from the launching terminal:
    Ctrl+C (SIGINT), plus SIGTERM and SIGHUP. Qt's C++ event loop does not deliver
    Python signal handlers on its own, so a periodic no-op timer wakes it often
    enough for the handler to run.

    The close is QUEUED (QTimer.singleShot onto the live loop), never done in the
    handler: a signal can arrive after this is installed but before app.exec()
    starts, and the queued close is honored the moment the loop starts. Deferring
    it is also what makes the confirm crash-safe -- the "a program is still
    running" modal opens on the running loop with XCB up, not during the teardown
    a direct quit() would start (a modal run mid-teardown segfaults).

    Re-entrant-safe: a second signal while a close is already queued or its prompt
    is up is ignored (app._signal_close_pending), so prompts never stack."""
    app._signal_close_pending = False
    wake = QTimer(app)
    wake.timeout.connect(lambda: None)

    def handler(_signum, _frame):
        if app._signal_close_pending:
            return                      # a close is already queued / prompting
        app._signal_close_pending = True
        QTimer.singleShot(0, lambda: _signal_close_windows(app))
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        try:
            signal.signal(sig, handler)
        except (OSError, ValueError, AttributeError):
            pass        # a signal not settable here stays at its default
    wake.start(200)


def _is_font_noise(_category, message):
    """True for the harmless 'qt.text.font.db: OpenType support missing for ...'
    warnings Qt logs when show mode renders a codepoint from a complex script
    whose installed monospace font lacks shaping tables. A flood of decoded
    random bytes ("cat /dev/random" in show mode) emits thousands of these.

    Matched by the SPECIFIC message, not its whole category: a bare
    `category == 'qt.text.font.db'` also swallowed a font-SUBSTITUTION warning (Qt
    reaching for a fallback that may reintroduce the confusable glyphs Hack avoids) --
    exactly the kind of warning that must still reach stderr. (The category is unused
    now, but the handler still supplies it as the first positional argument.)"""
    return 'OpenType support missing' in message


# Set once crash diagnostics are wired (crashdiag.install); a one-element list so the
# already-installed Qt message handler closure can tee later without a global rebind.
_CRASH_LOG: list = []

# Opt-in IPC lifecycle tracing. The single-instance dispatch is where a concurrent
# --reuse burst (claude-rc-session open-all) stresses socket connect/serve/teardown --
# the on_ready use-after-free class. Tracing each connection's
# accept/wait-read/dispatch/reply/finish (monotonic-stamped, per-conn id) makes the
# interleaving visible when reproducing the burst. Off by default (zero footprint);
# appended to the same durable crash.log as a dense, banner-less line.
_IPC_DEBUG = os.environ.get('SECURE_TERMINAL_IPC_DEBUG') == '1'
_IPC_CONN_SEQ = [0]


def _ipc_next_conn_id():
    """Monotonic per-process connection id for IPC tracing. Single-threaded (the Qt
    main thread is the only caller), so a plain counter needs no lock."""
    _IPC_CONN_SEQ[0] += 1
    return _IPC_CONN_SEQ[0]


def _ipc_trace(event, cid):
    """Append one IPC-lifecycle trace line when SECURE_TERMINAL_IPC_DEBUG=1. A no-op
    otherwise, so the readyRead hot path pays nothing when tracing is off."""
    if not _IPC_DEBUG:
        return
    log = _CRASH_LOG[0] if _CRASH_LOG else None
    crashdiag.append_line(log, 'ipc t=%.6f conn=%d %s'
                          % (time.monotonic(), cid, event))


def _quiet_font_warnings():
    """Drop the font-shaping warnings (see _is_font_noise) and pass everything
    else through. They are emitted straight to the message handler and ignore
    QT_LOGGING_RULES, so a handler is the only thing that catches them."""
    def handler(mode, context, message):
        if _is_font_noise(getattr(context, 'category', '') or '', message):
            return
        # A Qt Critical/Fatal (qFatal aborts right after this) is a crash cause;
        # persist it to the durable log FIRST, so a broken/missing stderr -- the exact
        # GUI case this log exists for -- cannot lose the record. The fatal and
        # no-log-yet checks live in note_qt_message (a no-op otherwise), so this is
        # called unconditionally. stderr is best-effort and must never raise out.
        crashdiag.note_qt_message(_CRASH_LOG[0] if _CRASH_LOG else None,
                                  mode, message)
        crashdiag.echo_stderr(message)
    qInstallMessageHandler(handler)


def _reap_pty_children(_signum, _frame):
    """SIGCHLD handler: reap our exited pty shells (SecureTerminal owns the pid
    registry). Only our own children are touched, so a subprocess.run child keeps a
    truthful returncode rather than reading 0 under a blanket SIGCHLD=SIG_IGN."""
    SecureTerminal.reap_pty_children()


def _require_default_font():
    """Fail loud, like preflight.require, if the default font (Hack, the
    fonts-hack package -- a hard dependency in debian/control) is not installed.
    Qt would otherwise SILENTLY substitute a monospace fallback (DejaVu), and the
    substitute may carry the confusable glyphs and ligatures Hack is chosen to
    avoid -- the WYSIWYG guarantee degrading with no signal. fonts-hack is
    required UNCONDITIONALLY, like every other hard dependency and independent of
    any user-configured family (which is not additionally validated here) -- so
    the shipped default always renders safely. Needs a live QApplication, so it
    runs here rather than in the stdlib-only preflight. Returns True when present;
    on absence writes the message and returns False so the caller aborts."""
    if DEFAULT_FONT_FAMILY in QFontDatabase.families():
        return True
    sys.stderr.write(
        'secure-terminal: missing dependency: %s font\n'
        'if on debian, install all dependencies:\n'
        'sudo apt install fonts-hack\n' % DEFAULT_FONT_FAMILY)
    return False


def _require_confusables_data():
    """Fail loud, like _require_default_font, if the Unicode confusables data
    (python3-confusable-homoglyphs -- a hard dependency) is missing: the
    confusable/homoglyph detection, a core security guarantee, would otherwise
    silently degrade to nothing. Returns True when present; on absence writes the
    message and returns False so the caller aborts. Stdlib-only, so it runs before
    QApplication."""
    from secure_terminal import sanitize      # noqa: PLC0415
    try:
        sanitize.require_confusables_data()
    except Exception as exc:          # pylint: disable=broad-except
        sys.stderr.write('%s\n' % exc)
        return False
    return True


class _Launch:
    """The parsed launch command line: window identity, an optional session file,
    Qt pass-through args, and a list of tab specs to open."""

    def __init__(self):
        self.wm_class = None       # --class  -> WM_CLASS class / Wayland app-id
        self.wm_name = None        # --name   -> WM_CLASS instance (X11)
        self.new_instance = False  # --new-instance -> standalone, never the primary
        self.reuse = False         # --reuse -> hand off to the group's primary
        self.if_absent = False     # --if-absent -> dedup tabs by command on reuse
        self.instance_group = 'default'   # --instance-group NAME
        self.qt_args = []          # unrecognized args, handed to Qt
        self.tabs = []             # [{title, tui, mode, command}]
        self.test_canary = False   # --test-canary -> headless positive control, exit
        self.tray = False          # --tray -> start hidden-to-tray with the sanitizer armed
        self.terminate_verbose = False  # --terminate-verbose -> dump a max Terminate diagnostic
        self.solid_cursor = False  # --solid-cursor -> always-on, non-blinking caret (screenshots)


def _launch_parser(with_globals):
    """The per-tab option parser; the first group also carries the global options
    (window identity, session, --version)."""
    p = argparse.ArgumentParser(
        prog='secure-terminal', add_help=with_globals,
        description='A terminal that shows untrusted output safely.',
        epilog="Run a command with '-- PROGRAM ARGS' (a real argv, no shell "
               'reparse). Open several tabs by repeating --tab. '
               "Remote-control a running instance with 'secure-terminal ctl --help' "
               "(list tabs, send text, dump a tab's rendered text or full grid state, "
               'zoom); requires remote_control=true set by an admin in '
               '/etc/secure-terminal.d. Environment: SECURE_TERMINAL_TRANSCRIPT_FILE=PATH '
               "writes the tab's transcript to PATH on output-settle -- on a confined "
               'install PATH must be under ~/.local/state/secure-terminal/ (the AppArmor '
               'profile denies writes elsewhere; a denied write is silently skipped).')
    if with_globals:
        p.add_argument('--version', action='version',
                       version='secure-terminal ' + APP_VERSION)
        p.add_argument('--class', dest='wm_class', metavar='CLASS',
                       help='window WM_CLASS / Wayland app-id (for WM rules)')
        p.add_argument('--name', dest='wm_name', metavar='NAME',
                       help='window WM_CLASS instance name (X11)')
        # Instance model: three mutually exclusive dispositions. A launch opens its
        # OWN window+process by DEFAULT (konsole/qterminal convention); --window is
        # the explicit spelling of that default. --reuse opts INTO handing the launch
        # to the group's primary as a new tab. --new-instance is a standalone new
        # window that never becomes the primary. --reuse + --new-instance directly
        # contradict, so the group rejects any two together.
        instance = p.add_mutually_exclusive_group()
        instance.add_argument('--reuse', dest='reuse', action='store_true',
                              help='open a new tab in the group\'s running (primary) '
                                   'instance instead of a new window; starts one if '
                                   'none is running')
        instance.add_argument('--window', dest='reuse', action='store_false',
                              help='open a new independent window+process (the '
                                   'default)')
        instance.add_argument('--new-instance', dest='new_instance',
                              action='store_true',
                              help='force a standalone, server-less process: like the '
                                   'default new window, but it never becomes the group '
                                   'primary and answers no ctl/--reuse')
        p.set_defaults(reuse=False)
        p.add_argument('--if-absent', dest='if_absent', action='store_true',
                       help='with --reuse: skip any tab whose command already runs '
                            'in a tab of the target window (idempotent open)')
        p.add_argument('--instance-group', dest='instance_group',
                       metavar='NAME', default='default',
                       help='the instance group whose primary --reuse and ctl target '
                            '(default: "default")')
        # Read from this parser's namespace and dispatched in main() before Qt: the
        # grammar (not a raw argv scan) decides when it is the flag vs an option value.
        # See CANARY_TOKEN / _test_canary.
        p.add_argument('--test-canary', action='store_true',
                       help='fire the safe EICAR-style test canary and exit '
                            '(positive control for security-test harnesses)')
        # The login-autostart mode: run the app HIDDEN with only the tray icon + the
        # in-process clipboard sanitizer (no window shown). Becomes the group primary
        # or defers to an existing one. See main()'s tray handling.
        p.add_argument('--tray', dest='tray', action='store_true',
                       help='start hidden to the system tray with the clipboard '
                            'sanitizer watching (no terminal window opens); used by '
                            'the login autostart entry')
        p.add_argument('--terminate-verbose', dest='terminate_verbose',
                       action='store_true',
                       help='on every Terminate, dump a maximum diagnostic (which tab '
                            'current() resolved, each tab foreground state, the kill '
                            'decision + result) to a copyable box and the state-dir file '
                            'terminate-debug.txt, to debug a Terminate that does nothing')
        p.add_argument('--solid-cursor', dest='solid_cursor', action='store_true',
                       help='draw the text cursor always-on and NON-BLINKING (useful for '
                            'deterministic screenshots -- the blinking caret is otherwise '
                            'hidden in capture mode); applies to EVERY tab this window '
                            'process opens for its whole lifetime, including tabs added '
                            'later by --reuse; not inherited by child processes')
    p.add_argument('--title', help='initial tab title')
    p.add_argument('--tui', action='store_true', default=None,
                   help='start this tab in TUI mode')
    p.add_argument('--no-tui', dest='tui', action='store_false',
                   help='start this tab in CLI mode')
    p.add_argument('--mode', choices=list(DISPLAY_MODES),
                   help='initial unicode display mode')
    p.add_argument('-e', '--command', dest='cmd_string', metavar='STRING',
                   help='run STRING (shell-split, no shell); prefer -- for a real argv')
    # per-tab overrides of the window defaults (an admin lock still wins). None is
    # the "not passed" sentinel that inherits the window default, so the store_true
    # / store_false pairs deliberately default to None rather than False.
    p.add_argument('--colors', action='store_true', default=None,
                   help='enable ANSI colours for this tab')
    p.add_argument('--no-colors', dest='colors', action='store_false',
                   help='disable ANSI colours for this tab')
    p.add_argument('--line-editing', dest='line_editing',
                   choices=LINE_EDITING_MODES, default=None,
                   help='line-editing level for this tab (CLI mode): full (tab '
                        'completion + redraws), read-safe (no escape redraws), or '
                        'append-only (nothing can redraw a line it already wrote)')
    p.add_argument('--bell', metavar='CHANNELS',
                   help='bell channels for this tab, e.g. "audible,visual" (empty = silent)')
    p.add_argument('--osc', dest='osc', metavar='FEATURE', action='append',
                   help='enable an OSC feature for this tab (repeatable), e.g. '
                        '--osc osc_clipboard_read --osc osc_title')
    return p


def _parse_launch_args(argv):
    """Parse the launch CLI into a _Launch. Grammar:
        secure-terminal [GLOBAL] [TABOPTS] [--tab [TABOPTS]]... [-- PROGRAM ARGS]
    Everything after the first '--' is a real argv command for the LAST tab;
    '--tab' before that starts an additional tab. argparse handles --help/--version
    and errors (exit) itself, which is correct for a CLI (before Qt starts)."""
    launch = _Launch()
    command = None
    if '--' in argv:
        cut = argv.index('--')
        command = list(argv[cut + 1:])       # verbatim argv, no shell reparse
        argv = argv[:cut]
    groups: list = []
    current: list = []
    for token in argv:
        if token == '--tab':
            groups.append(current)
            current = []
        else:
            current.append(token)
    groups.append(current)
    for index, group in enumerate(groups):
        parser = _launch_parser(index == 0)
        if index == 0:
            namespace, leftover = parser.parse_known_args(group)
            launch.qt_args = leftover         # e.g. Qt's -platform / -style
            launch.wm_class = namespace.wm_class
            launch.wm_name = namespace.wm_name
            launch.new_instance = namespace.new_instance
            launch.reuse = namespace.reuse
            launch.if_absent = namespace.if_absent
            launch.instance_group = namespace.instance_group
            # Global headless modes, resolved by the grammar (so '--test-canary' as a
            # VALUE to --title/-e does not set them, and an argparse abbreviation still
            # does); dispatched from main() before Qt.
            launch.test_canary = namespace.test_canary
            launch.tray = namespace.tray
            launch.terminate_verbose = namespace.terminate_verbose
            launch.solid_cursor = namespace.solid_cursor
        else:
            namespace = parser.parse_args(group)
        launch.tabs.append({
            'title': namespace.title, 'tui': namespace.tui,
            'mode': namespace.mode, 'command': namespace.cmd_string,
            'colors': namespace.colors, 'line_editing': namespace.line_editing,
            'bell': namespace.bell, 'osc': namespace.osc})
    if command is not None:
        launch.tabs[-1]['command'] = command

    # --tray (the login-autostart, hidden-to-tray SINGLETON that owns the one tray icon
    # + the in-process clipboard sanitizer and defers to a running primary) and
    # --new-instance (a standalone process that never becomes the group primary and never
    # binds the group socket) contradict: --new-instance skips the peer_owns dedup entirely,
    # so the pair would spawn a SECOND tray icon + ClipboardWatcher next to a running primary
    # -- the exact duplication the single-process --tray design forbids. Reject the combo.
    if launch.tray and launch.new_instance:
        sys.stderr.write('secure-terminal: --tray cannot be combined with --new-instance '
                         '(--tray is the single tray/sanitizer owner and defers to a '
                         'running primary)\n')
        raise SystemExit(2)

    # Fail CLOSED on a malformed -e STRING, before Qt starts: a locked-down launch
    # (run ONLY this program) must not silently drop to a login shell on a bad quote.
    # A LIST command (-- prog args) is verbatim (never shlex'd) EXCEPT its first element
    # must still name a program -- `-- ""` (['']) fails closed too; empty/None is the
    # deliberate 'no command -> shell'. Mirrors _argv_for_command.
    for spec in launch.tabs:
        cmd = spec.get('command')
        if isinstance(cmd, str) and cmd:
            try:
                parsed = shlex.split(cmd)
            except ValueError as exc:
                sys.stderr.write('secure-terminal: malformed -e command: %s\n' % exc)
                raise SystemExit(2)
            if not parsed or not parsed[0]:
                sys.stderr.write('secure-terminal: -e command names no program '
                                 '(empty / whitespace only)\n')
                raise SystemExit(2)
        elif isinstance(cmd, str):
            # An EXPLICIT but empty -e ("") names no program. A locked-down launcher
            # (run ONLY this program) must fail closed here -- exactly like the `-- ""`
            # list form below -- rather than let _argv_for_command drop to a LOGIN SHELL.
            # An ABSENT -e is command=None (the deliberate 'no command -> shell'); only
            # the explicit empty STRING, uniquely from `-e ""`, fails closed.
            sys.stderr.write('secure-terminal: -e command names no program (empty)\n')
            raise SystemExit(2)
        elif isinstance(cmd, (list, tuple)) and cmd and not str(cmd[0]).strip():
            # A `-- PROGRAM` list whose FIRST element is empty/whitespace ('' from
            # `-- ""`) names no program: fail closed like the string path, rather than
            # let _argv_for_command's list path silently drop to a login shell.
            sys.stderr.write('secure-terminal: -- command names no program '
                             '(empty / whitespace only)\n')
            raise SystemExit(2)

    def _empty(spec):
        # A spec carries content only if some field is set. `command` is special: an
        # EMPTY list ([] from a bare trailing `--` with nothing after it) names no
        # program and is content-free -- treat it like an absent command so a lone `--`
        # collapses to bare-invocation startup (restore the session) instead of taking
        # the launch branch, skipping restore, and then OVERWRITING the saved session
        # with one blank tab on close. (`-- ""` / `-e ""`, an explicit empty program
        # NAME, already fail closed above; they never reach here.)
        def _set(k):
            v = spec.get(k)
            if k == 'command' and isinstance(v, (list, tuple, str)) and not v:
                return False
            return v is not None
        return not any(_set(k)
                       for k in ('title', 'tui', 'mode', 'command',
                                 'colors', 'line_editing', 'bell', 'osc'))

    # A leading '--tab' means the first tab IS that group; drop the empty
    # placeholder for tokens before it (its globals were already read).
    if len(launch.tabs) > 1 and _empty(launch.tabs[0]):
        launch.tabs.pop(0)
    # A bare "secure-terminal" (one empty group, no command/session) specifies no
    # tabs -> normal startup (restore session or a default tab).
    if len(launch.tabs) == 1 and _empty(launch.tabs[0]):
        launch.tabs = []
    return launch


def _launch_to_request(launch):
    """Serialize a launch spec into an IPC 'open' request for a running instance."""
    return {'op': 'open', 'wm_class': launch.wm_class, 'tabs': launch.tabs,
            'if_absent': launch.if_absent}


def _sanitize_tab_spec(spec):
    """Type-validate a tab spec received over IPC (owner-only, but defensive)."""
    title, tui = spec.get('title'), spec.get('tui')
    mode, command = spec.get('mode'), spec.get('command')
    colors, line_editing = spec.get('colors'), spec.get('line_editing')
    bell, osc = spec.get('bell'), spec.get('osc')
    return {
        'title': title if isinstance(title, str) else None,
        'tui': tui if isinstance(tui, bool) else None,
        'mode': mode if mode in DISPLAY_MODES else None,
        'command': command if isinstance(command, (str, list)) else None,
        'colors': colors if isinstance(colors, bool) else None,
        'line_editing': line_editing if line_editing in LINE_EDITING_MODES else None,
        'bell': bell if isinstance(bell, str) else None,
        'osc': [f for f in osc if isinstance(f, str)] if isinstance(osc, list) else None,
    }


def _ctl_main(argv):
    """The `secure-terminal ctl ...` client: send a remote-control request to a
    running instance and print the reply. Pure Python (no Qt). Remote control must
    be enabled by an admin on the running instance, or it refuses."""
    parser = argparse.ArgumentParser(
        prog='secure-terminal ctl',
        description='Remote-control a running secure-terminal instance. Requires '
                    'remote_control=true set by an admin in /etc/secure-terminal.d.')
    parser.add_argument('--instance-group', default='default',
                        help='which running instance (default: "default")')
    sub = parser.add_subparsers(dest='cmd', required=True)
    sub.add_parser('ls', help='list tabs (id and title)')
    send = sub.add_parser('send-text', help='send text to a tab (as if typed, '
                                            'sanitized)')
    send.add_argument('--tab', required=True, metavar='MATCH',
                      help='target tab: id:N or title:NAME')
    send.add_argument('text', help='text to send (sanitized; waits at the prompt '
                                   'unless --submit)')
    send.add_argument('--submit', action='store_true',
                      help='press Enter after the text so the single-line command '
                           'runs (multiline is still refused)')
    title = sub.add_parser('set-tab-title', help='rename a tab')
    title.add_argument('--tab', required=True, metavar='MATCH')
    title.add_argument('title')
    dump = sub.add_parser('dump-tab',
                          help="print a tab's current rendered text (for tests)")
    dump.add_argument('--tab', required=True, metavar='MATCH')
    dump.add_argument('--lines', type=int, metavar='N',
                      help='only the last N lines (0 = none)')
    state = sub.add_parser('dump-state',
                           help="print a tab's deterministic full terminal state "
                                "(grid cells, modes, cursor, alt-screen; for tests)")
    state.add_argument('--tab', required=True, metavar='MATCH')
    state.add_argument('--format', choices=('text', 'json'), default='text',
                       help='text (human + diffable, default) or json (machine)')
    state.add_argument('--file', metavar='PATH',
                       help='write the dump to PATH instead of stdout')
    zoom = sub.add_parser('zoom',
                          help='live font-zoom a tab (no restart)')
    zoom.add_argument('--tab', required=True, metavar='MATCH')
    zoom.add_argument('level', metavar='LEVEL',
                      help='in | out | reset | a percent (25-400)')
    args = parser.parse_args(argv)

    request = {'op': 'ctl-' + args.cmd}
    if args.cmd in ('send-text', 'set-tab-title', 'dump-tab', 'dump-state', 'zoom'):
        request['tab'] = args.tab
    if args.cmd == 'dump-state':
        request['format'] = args.format
    if args.cmd == 'zoom':
        request['level'] = args.level
    if args.cmd == 'send-text':
        request['text'] = args.text
        if args.submit:
            request['submit'] = True
    if args.cmd == 'set-tab-title':
        request['title'] = args.title
    if args.cmd == 'dump-tab' and args.lines is not None:
        request['lines'] = args.lines      # forward 0 too (falsy): 0 means zero lines

    reply = ipc.send_request(args.instance_group, request)
    if reply is None:
        sys.stderr.write('secure-terminal ctl: no running instance in group %r\n'
                         % (args.instance_group,))
        return 1
    if not reply.get('ok'):
        sys.stderr.write('secure-terminal ctl: ' + reply.get('error', 'failed')
                         + '\n')
        return 1
    output = ''
    if args.cmd == 'ls':
        for tab in reply.get('tabs', []):
            output += '%s\t%s%s\n' % (
                tab.get('id'), tab.get('title', ''),
                '  [tui]' if tab.get('tui') else '')
    elif args.cmd == 'dump-tab':
        output = reply.get('text', '')
    elif args.cmd == 'dump-state':
        text = reply.get('text', '')
        if args.file:
            # Atomic write via a UNIQUE mkstemp temp (O_CREAT|O_EXCL + 0o600) in the
            # target's own dir, then rename -- the same hardening as
            # _write_transcript_file. args.file may be a user-chosen path in a shared
            # dir (e.g. /tmp): a fixed, predictable <path>.tmp opened with plain open()
            # would let a co-resident attacker pre-plant a symlink there and redirect
            # the write onto an arbitrary victim file (or a world-readable file whose
            # mode is reused, leaking the dump). An unguessable O_EXCL name defeats
            # both; a reader also never sees a half-written file.
            directory = os.path.dirname(args.file) or '.'
            try:
                fd, tmp = tempfile.mkstemp(dir=directory, prefix='.st-dump-', suffix='.tmp')
                with os.fdopen(fd, 'w', encoding='utf-8') as handle:
                    handle.write(text)
                os.replace(tmp, args.file)      # atomic; replaces a symlink, not its target
            except OSError as exc:
                # A bad/unwritable --file dir must fail like the rest of ctl (stderr +
                # exit 1), not dump a traceback.
                sys.stderr.write('secure-terminal ctl: cannot write %r: %s\n'
                                 % (args.file, exc))
                return 1
        else:
            output = text
    elif args.cmd == 'zoom':
        output = '%s\n' % reply.get('zoom', '')
    # A command without output must succeed without a stdout.
    if output:
        try:
            write_stdout(output.encode('utf-8', 'replace'))
        except OSError as exc:
            # e.g. a full disk: a truncated dump must not read as success.
            sys.stderr.write('secure-terminal ctl: %s\n' % exc)
            return 1
    return 0


# EICAR-style positive control for adversarial security-test harnesses.
#
# secure-terminal is secure by design: nothing on the output path can write
# to the pty, so an attack payload fed as output can never inject a command. An
# adversarial corpus test therefore EXPECTS the canary to never fire against us.
# That creates a dangerous failure mode -- if the harness itself is broken (never
# feeds the payload, watches the wrong marker, cannot write its temp dir), EVERY
# payload silently "passes" and a genuinely vulnerable terminal would look just as
# clean as we do. A green run would then mean nothing.
#
# `--test-canary` closes that gap: it makes secure-terminal DELIBERATELY perform
# the exact safe action a successful injection would (drop a marker file + emit a
# token), so the harness can confirm end to end that it can actually SEE a fired
# canary. The harness must run this positive control first and FAIL LOUD if the
# canary is not observed, before trusting any "not vulnerable" verdict.
#
# Two properties keep the control itself harmless and confinable:
#  - The action is benign -- a fixed ASCII token, never a real command -- so it
#    cannot hurt a tester.
#  - The marker goes to a single PREDEFINED, owner-only location
#    (<runtime>/secure-terminal/canary/canary), NOT an arbitrary caller-supplied
#    path, so the write can never be aimed elsewhere and the AppArmor profile
#    grants write to exactly that subtree and nothing else.
# The token is a stable protocol constant shared with the harness.
CANARY_TOKEN = 'SECURE-TERMINAL-TEST-CANARY-POSITIVE-CONTROL-V1'


def canary_marker_path():
    """The single PREDEFINED path the --test-canary positive control writes:
    <runtime>/secure-terminal/canary/canary. Fixed (never a caller-supplied path)
    so the action cannot be aimed elsewhere, owner-only, and confinable -- the
    AppArmor profile grants write to exactly this subtree. Reuses the same runtime
    base as the single-instance IPC socket, so (like the socket) it follows
    XDG_RUNTIME_DIR; the profile authorizes the standard /run/user/<uid> location,
    which is what an enforcing host uses. Test harnesses run in CI without the
    profile enforcing, so they may redirect the runtime dir freely."""
    return os.path.join(ipc.socket_dir(), 'canary', 'canary')


def _test_canary():
    """Perform the safe canary action and exit (see CANARY_TOKEN). Writes the fixed
    token to the predefined, owner-only marker and echoes it on stdout. Headless:
    no Qt, no shell, no window. Fails LOUD (exit 1) if the marker cannot be written,
    so a harness can tell a real machinery fault from a clean run."""
    marker = canary_marker_path()
    try:
        # ensure_socket_dir owns the socket dir's 0700 mode. os.makedirs applies `mode`
        # to the LEAF only, so letting it create socket_dir() as an intermediate here
        # would leave that control-socket dir at umask (0755), breaking the same-UID-only
        # invariant ipc.ensure_socket_dir enforces. Create it there, then the leaf.
        ipc.ensure_socket_dir()
        os.makedirs(os.path.dirname(marker), mode=0o700, exist_ok=True)
        # 0600 + O_NOFOLLOW, matching copy_transcript_path / _open_capture: a planted
        # symlink at the marker fails the open rather than redirecting the write, even
        # though the marker lives in a same-UID 0700 subtree.
        fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w', encoding='ascii') as handle:
            handle.write(CANARY_TOKEN + '\n')
    except OSError as exc:
        sys.stderr.write('secure-terminal: --test-canary: cannot write the canary '
                         'marker %s: %s\n' % (marker, exc))
        return 1
    sys.stdout.write(CANARY_TOKEN + '\n')
    sys.stdout.flush()
    return 0


def _shot_mode():
    """SECURE_TERMINAL_SHOT=1 -> deterministic screenshot mode: stop the app-wide
    caret blink so no captured frame depends on the caret phase (SecureTerminal
    also hides its caret and renders synchronously). A startup capture MODE for
    byte-reproducible comparison shots, NOT a persisted user setting."""
    return os.environ.get('SECURE_TERMINAL_SHOT') == '1'


def _acquire_group_lock(group):
    """Blocking exclusive flock that serializes the claim of a group's socket across
    processes (a lock file beside the socket). Held only for the brief
    check-then-bind, released by the caller closing the fd; flock auto-releases if
    the holder dies, so a crash mid-claim cannot deadlock the next claimant.

    Returns the held fd, or None if the lock cannot be acquired -- the caller then
    claims WITHOUT serialization (the rare TOCTOU race) rather than CRASHING. The
    lock is an OPTIMISATION, never a hard dependency: a mis-owned lock file left by
    a root-context launch, or an unwritable runtime dir, must degrade the
    single-instance claim, not take the whole app down. A mis-owned stale file is
    self-healed by unlinking it (the socket dir is our own 0700, so we may unlink
    any file in it) and retrying once before giving up."""
    path = ipc.socket_path(group) + '.lock'
    for attempt in (1, 2):
        try:
            fd = os.open(path,
                         os.O_CREAT | os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
        except OSError:
            # A stale lock file with the wrong owner/mode (e.g. from a root-context
            # launch), or a symlink planted at the predictable path (O_NOFOLLOW makes
            # it an ELOOP here, matching the canary marker in this same dir), blocks
            # os.open. Our socket dir is 0700 and ours, so we may unlink any entry in
            # it; drop the bad one (unlink removes the symlink itself, not its target)
            # and retry once, else degrade.
            if attempt == 1:
                try:
                    os.unlink(path)
                    continue
                except OSError:
                    # Cannot even unlink the bad lock (the runtime dir lost its
                    # perms/ownership): stop self-healing and fall through to
                    # degrade -- the caller claims without serialization rather
                    # than crash. Swallow is deliberate best-effort.
                    pass
            return None
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
        except OSError:
            os.close(fd)
            return None
        return fd
    return None                              # pragma: no cover - loop always returns


def _bind_instance_server(group):
    """Claim the group's owner-only socket. Returns (server, status): a listening
    QLocalServer + 'claimed', or (None, 'peer_owns'), or (None, 'failed').

    QLocalServer.listen() is NOT a safe arbiter -- on an occupied path it silently
    removes and REBINDS (it steals a live peer). So the claim is a check-then-bind:
    a raw liveness probe (socket_is_live, which the kernel answers the instant a peer
    has bound, even before its event loop can reply) gates the bind, and a crashed
    primary's stale file is cleared first. That check-then-bind is serialized across
    processes by an flock, closing the TOCTOU where two racing launches both saw the
    socket free, both bound, and the second's rebind orphaned the first -- the state
    that left a group with windows but ZERO listeners. A genuine bind failure is
    reported on stderr, never swallowed silently. QtNetwork is imported here so a
    launch that only hands off (never claims) does not pay the import cost."""
    try:
        ipc.ensure_socket_dir()
    except OSError:
        return None, 'failed'               # no runtime dir -> no single instance
    from PyQt6.QtNetwork import QLocalServer   # noqa: PLC0415
    path = ipc.socket_path(group)
    # None when the lock cannot be taken (a mis-owned lock file / unwritable dir):
    # claim WITHOUT serialization (best-effort, the rare TOCTOU race) rather than
    # crash -- the single-instance lock is an optimisation, not a hard dependency.
    lock_fd = _acquire_group_lock(group)
    try:
        # Under the lock (if held): a live peer owns the group -> never disturb it.
        if ipc.socket_is_live(group):
            return None, 'peer_owns'
        QLocalServer.removeServer(path)     # clear a crashed primary's stale file
        server = QLocalServer()
        server.setSocketOptions(
            QLocalServer.SocketOption.UserAccessOption)   # 0700, same-UID only
        if server.listen(path):
            return server, 'claimed'
        # listen() failing here (a free, non-stale path just cleared by removeServer)
        # is a rare OS bind fault, not a live peer -- that returned 'peer_owns' above.
        # Report it rather than leave a window silently unreachable.
        sys.stderr.write('secure-terminal: could not bind instance socket %s; '  # pragma: no cover
                         '--reuse and ctl cannot reach this window\n' % (path,))
        return None, 'failed'  # pragma: no cover
    finally:
        if lock_fd is not None:
            os.close(lock_fd)               # release the flock (also frees on death)


def _handoff(group, request, timeout=8.0):
    """Hand a --reuse launch to the group's primary, RETRYING while the socket is
    live: a primary that has bound the socket but whose Qt event loop is not up yet
    accepts a raw connect (socket_is_live) but cannot answer send_request, so a
    single ping would spuriously fail and the caller would open a redundant window.
    Returns the reply dict once the primary answers, or None if the socket goes
    away first (the primary died -> the caller opens its own window)."""
    end = time.monotonic() + timeout
    while True:
        reply = ipc.send_request(group, request)
        if reply is not None:
            return reply
        if not ipc.socket_is_live(group) or time.monotonic() >= end:
            return None
        time.sleep(0.15)


def main(cg_base=None):
    _quiet_font_warnings()
    if sys.argv[1:2] == ['ctl']:
        return _ctl_main(sys.argv[2:])
    # Parse the launch grammar FIRST (pure argparse, no display), then dispatch the
    # headless global modes from the RESOLVED namespace. A raw '--test-canary' in argv
    # scan cannot tell the FLAG from '--test-canary' sitting as the VALUE of --title/-e
    # (a false fire), and misses an argparse abbreviation like '--test-can' (a
    # security-test harness's positive control would then silently no-op). Anything
    # after a '--' is the child's argv and never sets a global flag.
    launch = _parse_launch_args(sys.argv[1:])
    # --solid-cursor is process-wide: export it so the SecureTerminal ctor picks it up (mirrors
    # SECURE_TERMINAL_SHOT), and every tab this process opens draws an always-on, non-blinking
    # caret. Set before any terminal is created. (A --reuse launch opens tabs in ANOTHER process,
    # which this env does not reach; the flag is documented as per-process.)
    if launch.solid_cursor:
        os.environ['SECURE_TERMINAL_SOLID_CURSOR'] = '1'
    # Headless positive control for security-test harnesses; before Qt (no display).
    # See CANARY_TOKEN.
    if launch.test_canary:
        return _test_canary()

    # Durable crash diagnostics BEFORE any window work. A GUI launch has no visible
    # stderr, so a Python exception escaping a Qt slot (PyQt aborts after excepthook)
    # or a native fault (SIGSEGV/SIGABRT from Qt's C++ layer, e.g. a bad paint at
    # extreme zoom) would else vanish with no trace. Tee both to a fixed crash.log
    # under the state root and to stderr. Best-effort throughout (never blocks a
    # launch); the Qt message handler installed above tees a captured qFatal too.
    _CRASH_LOG[:] = [crashdiag.install_best_effort(session.ensure_instances_root())]

    # New INDEPENDENT instance per launch (konsole/qterminal model): every launch
    # opens its own window+process. Reuse is opt-IN via --reuse, which hands the
    # launch to the group's PRIMARY instance to open there as a new tab; if none
    # answers we fall through and become that primary ourselves. Without --reuse we
    # never hand off -- we build our own window below (and, unless --new-instance,
    # claim the group socket if it is free, per start_instance_server).
    if launch.reuse:
        request = _launch_to_request(launch)
        reply = ipc.send_request(launch.instance_group, request)
        # A peer that is bound but did not answer in time (a briefly-busy primary)
        # reads as absent to a single 1.5s ping. Give it one more, longer chance
        # before we take over and open a redundant window.
        if reply is None and ipc.socket_is_live(launch.instance_group):
            reply = _handoff(launch.instance_group, request)
        if reply is not None:
            if not reply.get('ok'):
                sys.stderr.write('secure-terminal: %s\n'
                                 % reply.get('error', 'the running instance '
                                             'refused the request'))
                return 1
            return 0

    qt_argv = [sys.argv[0]] + launch.qt_args
    if launch.wm_name:
        qt_argv += ['-name', launch.wm_name]     # Qt X11 resource/instance name
    # Give THIS process a UTF-8 ctype before QApplication, or Qt prints a warning to
    # (an often-invisible) stderr on a C/POSIX ambient locale: 'Detected locale "C" ...
    # not UTF-8 ... switched to "C.UTF-8"'. Same rule the pty child uses -- override
    # ONLY when the ambient locale is not already UTF-8, so a real user locale is kept.
    from secure_terminal import sanitize      # noqa: PLC0415
    sanitize.ensure_utf8_ctype()
    if not _require_confusables_data():
        return 1
    app = QApplication(qt_argv)
    if not _require_default_font():
        return 1
    if _shot_mode():
        app.setCursorFlashTime(0)     # no caret blink -> no frame depends on its phase
    app.setApplicationName('secure-terminal')
    # Associate with the shipped .desktop by default so a WM resolves the window's
    # titlebar/taskbar icon (Wayland app-id / X11 WM_CLASS -> secure-terminal.desktop ->
    # Icon= -> icon theme); without it the window shows the WM's generic fallback. --class
    # overrides it below.
    app.setDesktopFileName('secure-terminal')
    _icon = _app_icon()
    if not _icon.isNull():
        app.setWindowIcon(_icon)
    if launch.wm_class:
        # Wayland app-id and, on Qt6/XCB, the WM_CLASS class part.
        app.setDesktopFileName(launch.wm_class)

    # Auto-reap exited shells so closing a tab (which hangs up the child
    # asynchronously) cannot leave a defunct process behind. A TARGETED handler reaps
    # only OUR pty children (SecureTerminal tracks their pids); a blanket
    # SIGCHLD=SIG_IGN would auto-reap EVERY child, making each subprocess.run return
    # code read 0 -- a fail-open (e.g. terminfo `tic ... check=True` would never raise).
    # Delivery rides the same wake QTimer _install_signal_quit uses for its handlers.
    try:
        signal.signal(signal.SIGCHLD, _reap_pty_children)
    except (OSError, ValueError, AttributeError):
        pass            # if we cannot auto-reap, tabs simply reap on exit

    # Claim the group's primary socket BEFORE building the window (which spawns its
    # tabs). A successful claim makes us the primary; if a --reuse launch whose own
    # initial ping found no primary now LOSES the atomic bind to a peer that became
    # primary in the meantime, hand off to that peer here rather than open a
    # redundant window. --new-instance opts out entirely (never the primary).
    server = None
    if not launch.new_instance:
        server, status = _bind_instance_server(launch.instance_group)
        if launch.tray and status == 'peer_owns':
            # A primary already owns the group -- it already provides the single tray
            # icon and the in-process sanitizer, so a second --tray must NOT start a
            # second hidden process (that was the second-icon class). Defer + exit.
            return 0
        if launch.reuse and status == 'peer_owns':
            reply = _handoff(launch.instance_group, request)
            if reply is not None:
                return 0 if reply.get('ok') else 1
            # The peer we deferred to became unreachable (it died mid-handoff -- a
            # RESTART is exactly this: the old primary is still bound when we launch,
            # so we defer, then it exits). Its socket is now free, so RE-CLAIM it and
            # become the new primary; otherwise we would open a server-less window and
            # leave the group with NO primary, so every later --reuse opens yet
            # another window (the reported duplicate-window regression).
            server, status = _bind_instance_server(launch.instance_group)

    # --tray needs a system tray to live in; check BEFORE building a window so a
    # tray-less session exits cleanly instead of running hidden with no icon (a
    # peer_owns --tray already deferred + exited above).
    if launch.tray:
        from PyQt6.QtWidgets import QSystemTrayIcon   # noqa: PLC0415
        if not QSystemTrayIcon.isSystemTrayAvailable():
            sys.stderr.write('secure-terminal: no system tray is available; '
                             '--tray needs one.\n')
            return 1
        # Honor an admin systray lock: a tray locked OFF must NOT be force-enabled by
        # the autostart --tray (every in-app setter checks this lock too). There is
        # nothing to run hidden for, so exit cleanly rather than bypass the policy.
        _cfg = settings.load()
        if 'systray' in _cfg.locked and _cfg.get('systray') != 'true':
            sys.stderr.write('secure-terminal: the system tray is disabled by policy; '
                             '--tray has nothing to do.\n')
            return 0

    # is_primary: this window OWNS its group's single-instance socket (claimed above).
    # A secondary window (peer_owns / bind failed) and a --new-instance are NOT primary,
    # so they get an isolated throwaway state subtree rather than the group's persistent
    # one -- they can never restore or clobber the primary's session (konsole model:
    # every launch is its own window+process).
    window = MainWindow(launch=launch, cg_base=cg_base, is_primary=server is not None)
    # Install the terminate-on-signal handler only now, after the window exists:
    # its handler queues a normal close of every top-level window (see
    # _install_signal_quit), so the window must already be built and shown for a
    # signal-driven close to find and confirm it. Before this point a signal takes
    # its default disposition (terminate) -- correct for startup.
    _install_signal_quit(app)

    # Adopt the group socket claimed above so --reuse/ctl can target this window
    # (wiring its handler; a later window close frees the socket for a successor).
    # A server-less coexisting instance leaves `server` None and never adopts.
    if server is not None:
        window.adopt_instance_server(server, launch.instance_group)
    # Only the group PRIMARY shows the single tray icon; a coexisting non-primary
    # window suppresses it. --tray is always the tray owner here (a peer_owns launch
    # already deferred + exited above), even if the socket bind degraded.
    window._apply_primary(server is not None or launch.tray)
    if launch.tray:
        # Login autostart: run hidden-to-tray with the sanitizer armed (no window
        # shown; close-to-tray keeps the process + sanitizer alive).
        window._enter_tray_mode()
    else:
        window.show()

    # On ANY quit -- a SIGTERM/SIGHUP from the launching terminal (via
    # _install_signal_quit -> app.quit()), an explicit app.quit(), or the last
    # window closing -- detach every tab's pty notifier, close its fd and hang up
    # its child WHILE the Qt event loop is still up. Without this, a
    # SIGTERM->app.quit() leaves app.exec() and the pty QSocketNotifiers are then
    # destroyed uncontrolled during interpreter teardown, which segfaults under
    # XCB. shutdown() is idempotent, so a normal window close (whose closeEvent
    # already shut its tabs down) re-running here is harmless.
    def _shutdown_all_tabs():
        for widget in app.topLevelWidgets():
            if isinstance(widget, MainWindow):
                for i in range(widget.tabs.count()):
                    try:
                        cast(SecureTerminal, widget.tabs.widget(i)).shutdown()
                    except Exception:      # pylint: disable=broad-except
                        pass               # best-effort teardown; never block quit
    app.aboutToQuit.connect(_shutdown_all_tabs)

    # Always-on hang detector. A wedged event loop emits no signal and raises no
    # exception, so crash.log stays empty and the on-demand SIGUSR1 dumper needs a
    # human -- useless for an unattended freeze. A daemon thread watches a heartbeat
    # this main-thread QTimer advances; when the loop stops servicing it, the thread
    # (still alive while the main thread is wedged) dumps every thread's stack to the
    # crash log. Armed HERE, as the loop is about to run -- not during startup, whose
    # synchronous window/tab build can legitimately exceed the threshold under load.
    # A nested modal loop still ticks this timer, so a modal is never mis-flagged.
    _crash_log = _CRASH_LOG[0] if _CRASH_LOG else None
    if _crash_log is not None:
        crashdiag.start_hang_watchdog(_crash_log)
        _heartbeat_timer = QTimer(app)
        _heartbeat_timer.timeout.connect(crashdiag.heartbeat)
        _heartbeat_timer.start(crashdiag.HANG_HEARTBEAT_MS)

    rc = app.exec()
    # Stop the hang watchdog now the loop it watches has returned (it is a daemon
    # thread, so this is cleanup, not correctness -- but it keeps a main()-driving
    # test, where app.exec is mocked, from leaving a thread that would later dump).
    crashdiag.stop_hang_watchdog()
    # Delete the window -- and with it every child widget and its native XCB
    # handle -- explicitly WHILE the QApplication and its XCB connection are still
    # alive, then flush the deferred deletion now. Otherwise Python GCs the widgets
    # during interpreter teardown, AFTER Qt has torn the XCB connection down, and
    # the native-handle destructors talk to a dead connection -> SIGSEGV on quit
    # (only under XCB; offscreen/Wayland do not hit it).
    window.deleteLater()
    app.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    return rc


if __name__ == '__main__':  # pragma: no cover - module entry guard
    sys.exit(main())
