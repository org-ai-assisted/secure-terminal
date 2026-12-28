#!/usr/bin/python3 -Bsu
## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
The secure-terminal widget.

Design (see https://secure-terminal.github.io):

- DISPLAY is printable-ASCII by default. Program output is passed through
  render_output(): ANSI/OSC escape sequences are removed and, in the default
  'box' mode, every character that is not printable ASCII (plus tab and
  newline) becomes a box placeholder (the U+25A1 white square, exported as ASCII
  '_' on copy), the way sanitize-string/stcat neutralize a log. There is
  no escape parser, so a hostile filename, a forged status line or a Trojan-
  Source comment cannot redraw or reorder what you read. Two optional display
  modes trade some of that for readability, per tab: 'show' renders a non-ASCII
  character as its glyph when it is printable (str.isprintable() excludes the
  invisible, bidi and format characters that make unicode deceptive), so a log
  with legitimate unicode is readable while the dangerous classes still collapse
  to the box; 'reveal' shows every non-ASCII character as a <U+XXXX> badge so you can
  inspect exactly what is there. Two cursor controls are honored, and both are
  necessary: the interactive shell echoes its line editing with backspace and
  carriage return (readline sends "\b \b" to rub out a character and redraw after
  tab-completion/history; zsh returns to column 0 with a carriage return to draw
  its prompt) regardless of the pty's echo flag, so a terminal that dropped them
  could not display line editing at all. Terminal overwrite semantics apply on
  the current line: backspace moves the cursor one cell left, a bare carriage
  return moves it to column 0, and a printable character overwrites the cell
  under the cursor (never inserting-and-shifting). "\r\n" is collapsed to "\n"
  first, since the pty maps every newline to CRLF and that carriage return is
  only a line ending. BOTH controls are bounded to the current line and can
  never reach an earlier line or the scrollback. The residual is that a program
  which prints its own backspaces or carriage returns can rewrite text WITHIN
  the line it is on (e.g. "bad\b\b\bok" shows "ok"); this is far narrower than
  cursor addressing and cannot touch already-committed lines, but it is the one
  lie this terminal cannot fully refuse without breaking interactive editing.

- PASTE is sanitized the same way before it reaches the shell, so invisible or
  bidi characters copied from a web page never enter your command line.

- INPUT forwards printable characters and the control keys, each sent as its
  control byte exactly as a real terminal does (Ctrl+C -> 0x03, Ctrl+\\ -> 0x1c,
  readline's Ctrl+A/R/U ...): a cooked shell's line discipline turns 0x03 into
  SIGINT, while a raw-mode program reads the byte itself (so an app's own "press
  Ctrl+C again to exit" works). Still one-directional. terminate_foreground() is
  the guaranteed panic button (SIGTERM then SIGKILL) for a program that ignores
  all of the above.

This is a deliberately minimal, line-oriented terminal by default: no escape
parser at all -- every escape sequence in the output is stripped in the renderer
(safety does not rest on TERM -- CLI mode advertises the restricted
`secure-terminal` entry, TUI mode xterm-256color -- but on that unconditional
stripping). An opt-in TUI mode (apply_tui) instead interprets
escapes through a pyte screen model so full-screen programs (ssh, vim, htop,
tmux) work; mode is only a rendering choice over the same byte stream, so it
switches without restarting the shell and a running program survives the switch.
Even in TUI mode every cell is still character-filtered and pyte only builds a
screen model, so program output cannot drive it to set the title or touch the
clipboard the way a real terminal's escape handling can (the programs you run
still have your normal user access). The window flags TUI mode with a visible
risk indicator; the strict line mode remains the safe-by-design default.
"""

import os
import pty
import re
import copy
import select
import shutil
import subprocess
import tempfile
import time
import base64
import bisect
import collections
import urllib.parse
import fcntl
import signal
import codecs
import struct
import termios
import shlex
import types
import unicodedata
import inspect
from contextlib import contextmanager
from typing import TYPE_CHECKING, Any, NamedTuple, cast

import pyte
import pyte.charsets
import pyte.graphics
import pyte.modes
import pyte.screens
# pyte's own hard dependency, so no new package: it is what pyte's draw() uses to
# decide a character's cell width, and _SafeHistoryScreen.draw has to agree with
# that decision to know which characters pyte would silently drop.
from wcwidth import wcwidth

# Per base cell; Unicode UAX #15 stream-safe format allows at most 30
# combining marks, so any conformant text stays untouched.
_TUI_COMBINE_CAP = 32


class _TabStops:
    """Tab stops, by default every 8 columns at any width. Kept sorted: a program can send
    tens of thousands of tabs in one read, so finding the next stop must not scan the row."""

    def __init__(self):
        self._stops = []
        self._filled = 8                 # the default stops below this column are in _stops
        self._default = True

    def _find(self, column):
        """The index of the first stop at or after `column`."""
        if self._default and column >= self._filled:
            end = (column // 8 + 1) * 8
            self._stops.extend(range(self._filled, end, 8))
            self._filled = end
        return bisect.bisect_left(self._stops, column)

    def __contains__(self, column):
        index = self._find(column)
        return self._stops[index:index + 1] == [column]

    def add(self, column):
        if column not in self:
            self._stops.insert(self._find(column), column)

    def discard(self, column):
        if column in self:
            del self._stops[self._find(column)]

    def clear(self):
        self._stops = []
        self._default = False

    def after(self, column, last):
        """The first stop after `column`, at most `last`."""
        self._find(last)
        index = self._find(column + 1)
        return min(self._stops[index], last) if index < len(self._stops) else last


class _SafeHistoryScreen(pyte.HistoryScreen):
    """pyte's stream dispatches a private ("?"-prefixed) CSI by calling the mapped
    handler with private=True (streams.py: csi_dispatch[char](*params, private=True)).
    Most pyte.Screen CSI handlers -- cursor moves, insert/delete lines+chars, margins,
    DSR, clear_tab_stop, DECSED erase-in-display, and SGR -- take neither private= nor
    **kwargs, so a private-marked variant (ESC[?4L, ESC[?2J, a private SGR from vim /
    htop / tmux, ...) raises TypeError inside pyte's parser; _Utf8CharsetByteStream.feed
    has no guard, so the REST of that PTY read chunk is silently dropped from the screen.

    A private marker on these operations has no defined meaning for us, so run the
    handler and ignore the marker instead of crashing. select_graphic_rendition and
    erase_in_display below absorb private= explicitly (they carry other custom logic);
    every remaining crashing handler is wrapped generically by
    _install_private_tolerant_csi (keyed off pyte's OWN csi table + signatures, so it
    tracks upstream and never shadows a handler pyte already made private-aware). None of
    this weakens the cell filter: it only governs how pyte parses, never what reaches the
    screen."""

    # Declare the pyte Screen size attrs for the static checker: pyte is an unresolved import
    # under mypy --ignore-missing-imports, so reassigning self.lines / self.columns in
    # resize_preserving_scrollback would otherwise leave them untyped and flag has-type on every
    # read. Annotation only (no value) -- pyte's __init__ still sets the instance values.
    lines: int
    columns: int
    tabstops: _TabStops

    # Rows pushed into history.top since the last render, and those of them its bound has
    # already dropped. The renderer appends both, so neither a burst between two renders nor
    # one large read loses output. Bounded as well: rendering may be paused for long.
    unrendered_rows: int
    evicted: collections.deque

    def _reset_history(self):
        super()._reset_history()
        self.unrendered_rows = 0
        self.evicted = collections.deque(maxlen=self.history.size)

    def scrolled_rows(self):
        """Every row above the grid that is still held, oldest first."""
        return [*self.evicted, *self.history.top]

    def _before_scroll_off(self):
        top = self.history.top
        if len(top) == top.maxlen and self.unrendered_rows >= top.maxlen:
            self.evicted.append(top[0])
        self.unrendered_rows += 1

    def index(self):
        if self.cursor.y == (self.margins.bottom if self.margins else self.lines - 1):
            self._before_scroll_off()
        super().index()

    def select_graphic_rendition(self, *attrs, private=False, **kwargs):
        if private:
            return
        # pyte encodes AIXTERM bright FOREGROUND (SGR 90-97) and bright BACKGROUND
        # (SGR 100-107) as a base-name colour PLUS bold=True, conflating "bright" with
        # "bold": the colour then renders DIM (the base palette index, not the +8 bright
        # entry) and the phantom bold bolds the font (and brightens the fg via
        # _pyte_format's bright=cell.bold). Real terminals show bright, NOT bold (DECRQSS:
        # xterm reports 0;91m, not 0;1m). Handle both here: strip the bright code from what
        # pyte parses (so no phantom bold is set) and point the fg/bg at the matching BRIGHT
        # palette name, which _pyte_qcolor renders from ANSI_PALETTE[8..15] (OSC-palette
        # aware). Scan in order so a later reset / normal / 256 colour still wins over an
        # earlier bright one.
        passthrough: list[Any] = []
        bright_bg = None
        bright_fg = None
        it = iter(attrs)
        for attr in it:
            if attr in (38, 48, 58):
                # 38/48/58 introduce an EXTENDED colour (5;<idx> or 2;<r>;<g>;<b>); the params
                # that follow are colour DATA, not opcodes, so CONSUME them -- else a component
                # in 90-107 (e.g. the index in 38;5;91) is misread as a bright code and
                # corrupts the 256/truecolour sequence. 38 (fg) / 48 (bg) pass through to pyte,
                # which renders them; 58 (set underline colour) is NOT rendered by pyte, so its
                # payload is consumed but DROPPED -- appending it would leak the sub-parameters
                # as standalone SGR at the pyte layer (the same 58;2;r;g;b corruption a zero
                # channel causes by hitting pyte's SGR-0 full reset).
                mode = next(it, None)
                # Consume the colour DATA per the ITU T.416 colour-space id, so a data
                # component (e.g. the 90 in 38;3;90) can never fall through to the outer loop
                # and be misread as a top-level bright SGR: 0/1 carry no data, 2 (RGB) and
                # 3 (CMY) three, 4 (CMYK) four, 5 (indexed) one. An unknown id carries none.
                need = ({0: 0, 1: 0, 2: 3, 3: 3, 4: 4, 5: 1}.get(mode, 0)
                        if isinstance(mode, int) else 0)
                comps = []
                for _ in range(need):
                    comp = next(it, None)
                    if comp is None:
                        break
                    comps.append(comp)
                # Only 38;2/38;5 (fg) and 48;2/48;5 (bg) are rendered by pyte -- emit a COMPLETE
                # one intact so it overrides an earlier bright fg/bg. 58 (underline colour) and
                # every other/unknown colour space are consumed and DROPPED so their sub-params
                # never leak as standalone SGR; an incomplete/bare/bad-mode selector likewise
                # emits nothing and leaves a preceding bright colour untouched (e.g. 91;38).
                if mode in (2, 5) and len(comps) == need and attr in (38, 48):
                    passthrough.extend((attr, mode, *comps))
                    if attr == 38:
                        bright_fg = None
                    else:
                        bright_bg = None
                continue
            if attr in _FG_AIXTERM_BRIGHT:
                bright_fg = _FG_AIXTERM_BRIGHT[attr]
            elif attr in _BG_AIXTERM_BRIGHT:
                bright_bg = _BG_AIXTERM_BRIGHT[attr]
            else:
                passthrough.append(attr)
                if attr in _FG_OVERRIDE_CODES:
                    bright_fg = None
                if attr in _BG_OVERRIDE_CODES:
                    bright_bg = None
        # Skip super when the ONLY codes were bright colours: an empty *passthrough would hit
        # pyte's reset-all fast path. A genuine ESC[m (no attrs) must still reach it.
        if passthrough or not attrs:
            super().select_graphic_rendition(*passthrough)
        if bright_fg is not None:
            self.cursor.attrs = self.cursor.attrs._replace(fg=bright_fg)
        if bright_bg is not None:
            self.cursor.attrs = self.cursor.attrs._replace(bg=bright_bg)

    def linefeed(self):
        # A line that fills the EXACT width leaves the cursor "past" the last column (pyte's
        # deferred-wrap / last-column-flag state, cursor.x == columns); pyte then performs the
        # wrap only on the NEXT printable char, with its own CR+LF. A bare LF here would advance
        # a SECOND line, leaving a blank row between every full-width line (a full-screen `cat`
        # of a width-filling board rendered as row, blank, row, blank ...). The usual ONLCR
        # \r\n already reset the column with its CR, so this only fires for a BARE LF at full
        # width: consume the deferred wrap. Purely a cursor fix -- no cell and no filtering change.
        #
        # Match a real terminal exactly: xterm clears the last-column flag on a line feed but
        # KEEPS the column, so the next char lands at the LAST column of the new line (a
        # staircase), NOT column 0 -- proven with an ESC[6n (DSR) cursor probe. A truth-telling
        # terminal must render what a real one does, so drop the cursor onto the last real column
        # rather than normalising to column 0. Distribution pyte (which we pin) lacks this; the
        # fork fixes it in every cursor-move primitive, matching what cursor_back already did.
        #
        # pyte last-column-flag bug -- fork fix: https://github.com/org-ai-assisted/pyte/pull/7 ;
        # report: https://github.com/org-ai-assisted/pyte-audit/blob/master/reports/bug-H-linefeed-pending-wrap.md
        if self.cursor.x == self.columns:
            self.cursor.x -= 1
        # Soft-wrap continuation flag. draw() sets _autowrapping while it runs, and draw() only
        # ever receives PRINTABLE text (the Stream dispatches control chars separately), so a
        # linefeed reached from there is an AUTOWRAP: the row being LEFT continues onto the next.
        # Flag it BEFORE super().linefeed() (which may scroll it into history.top), so the flag
        # rides the row OBJECT through the scroll -- a retroactive index range would miss a
        # row that scrolled off mid-batch. _grid_text rejoins flagged rows into one logical line
        # so a later reflow / CLI replay re-wraps at the current width, not the write-time wrap.
        if getattr(self, '_autowrapping', False):
            _wrapped_row = self.buffer.get(self.cursor.y)
            if _wrapped_row is not None:
                _wrapped_row.wrapped = True
        super().linefeed()

    def delete_lines(self, count=None, *_extra, **_kwargs):
        # pyte moves a row up only if it EXISTS in the sparse buffer, else it leaves the
        # deleted row in place: text the program removed stays on screen. Rendering creates
        # every row, so it shows only when nothing rendered in between (a hidden tab).
        for y in range(self.lines):
            self.buffer[y]                        # pylint: disable=pointless-statement
        super().delete_lines(count)

    def insert_characters(self, count=None, *_extra, **_kwargs):
        # ICH discards what it shifts past the right edge. pyte keeps one such cell in the
        # column after the last, from where a later delete_characters would bring it back.
        super().insert_characters(count)
        self.buffer[self.cursor.y].pop(self.columns, None)

    def set_margins(self, top=None, bottom=None, *_extra, private=False, **_kwargs):
        # DECSTBM: an omitted or zero parameter means the screen edge, so ESC[r resets the
        # region. pyte keeps the PREVIOUS bottom instead, and stores a full-screen region as a
        # region -- which also disables the scrollback-preserving shrink below. CSI ? r is
        # XTRESTORE, not a region.
        if private:
            return
        if top is None and bottom is None:
            super().set_margins()                 # pyte's own reset: does not home the cursor
            return
        top, bottom = top or 1, bottom or self.lines
        if top == 1 and bottom >= self.lines:
            self.margins = None
            self.cursor_position()
        else:
            super().set_margins(top, bottom)

    @contextmanager
    def _explicit_margins(self):
        # With origin mode on, pyte reads margins.top without checking that a region is set:
        # the AttributeError would drop the rest of the PTY chunk.
        implicit = self.margins is None
        if implicit:
            self.margins = pyte.screens.Margins(0, self.lines - 1)
        try:
            yield
        finally:
            if implicit:
                self.margins = None

    def cursor_to_line(self, line=None, *_extra, **_kwargs):
        with self._explicit_margins():
            super().cursor_to_line(line)

    def report_device_status(self, mode=0, *_extra, private=False, **_kwargs):
        if private:
            return
        with self._explicit_margins():
            super().report_device_status(mode)

    def reset(self):
        super().reset()
        self.reset_tabstops()

    def reset_tabstops(self):
        # Kept independent of the grid width, as in xterm: a resize neither loses a stop nor
        # brings a cleared one back. tab() clamps to the grid.
        self.tabstops = _TabStops()

    def tab(self, *_extra, **_kwargs):
        self.cursor.x = self.tabstops.after(self.cursor.x, self.columns - 1)

    # With a wrap pending, pyte's cursor.x is one past the last column it stands on.
    def set_tab_stop(self, *_extra, **_kwargs):
        self.tabstops.add(min(self.cursor.x, self.columns - 1))

    def clear_tab_stop(self, how=0, *_extra, **_kwargs):
        if how == 0:
            self.tabstops.discard(min(self.cursor.x, self.columns - 1))
        elif how == 3:
            self.tabstops.clear()

    def resize(self, lines=None, columns=None):
        super().resize(lines, columns)
        self._clamp_cursor()

    def _clamp_cursor(self):
        # pyte leaves the cursor past a shrunk grid, where text is stored but not shown until
        # the window grows back. x == columns is its pending wrap: kept, so the next
        # character wraps instead of overwriting the last column.
        self.cursor.y = min(self.cursor.y, self.lines - 1)
        if self.cursor.x > self.columns:
            self.cursor.x = self.columns - 1

    def resize_preserving_scrollback(self, lines, columns):
        """Resize the PRIMARY screen the way real terminals do a HEIGHT SHRINK, instead of
        stock pyte Screen.resize (cursor to 0,0 + delete_lines from the top), which drops the
        TOP rows outright -- destroying the output above the prompt on a transient shrink (the
        copy/paste review bar opening then closing, a window drag). The canonical rule
        (xterm ScreenResize/saveEditBufLines, alacritty shrink_lines, VTE screen_set_size)
        ANCHORS THE CURSOR: scroll only as many TOP rows into history as are needed to keep the
        cursor row on screen -- `max(0, cursor.y + 1 - new_lines)` -- and drop the rest from the
        BOTTOM (the program repaints below-cursor rows on SIGWINCH). The cursor follows its
        content up. Consequences: real scrollback above the cursor is NEVER lost; and a shrink
        that still fits the cursor scrolls NOTHING into history, so a no-scrollback full-screen
        frame (a primary-buffer fixed canvas) stays one -- scrollback appears only when the
        cursor genuinely cannot fit, exactly as every mainstream terminal behaves. A grow, a
        width-only change, a scroll region (margins set) and the identical-size fast path defer
        to pyte. NOT for the alt screen -- caller gates.
        (A DECSTBM region defers to pyte: its delete_lines is margin-clamped, so a region past
        row 0 drops nothing and preserving would duplicate; such a program repaints on SIGWINCH.
        RESIDUAL: a region starting at row 0 still has its top rows dropped by pyte.)"""
        old_lines, old_columns = self.lines, self.columns
        if lines < old_lines and self.margins is None:
            # Rows [0, scroll_off) scroll into scrollback (kept); rows [scroll_off, +lines) are
            # the new grid; rows below drop from the bottom. scroll_off == 0 for a small shrink
            # that still fits the cursor -- nothing is promoted, so a fixed canvas stays one.
            scroll_off = max(0, (self.cursor.y + 1) - lines)
            for y in range(scroll_off):
                self._before_scroll_off()
                self.history.top.append(self.buffer[y])
            # Shift the kept rows up by scroll_off; the membership test avoids materialising a
            # phantom blank for a never-written (sparse) source row.
            kept = {y: self.buffer[y + scroll_off]
                    for y in range(lines) if (y + scroll_off) in self.buffer}
            self.buffer.clear()
            self.buffer.update(kept)
            self.cursor.y = max(0, min(self.cursor.y - scroll_off, lines - 1))
            if columns < old_columns:
                for line in self.buffer.values():
                    for x in range(columns, old_columns):
                        line.pop(x, None)
            self.lines, self.columns = lines, columns
            self.dirty.update(range(lines))
            self.set_margins()
            self._clamp_cursor()
        else:
            self.resize(lines, columns)

    def draw(self, data):
        # New glyphs make any no-trailing-newline flag on the cursor row STALE (a
        # cursor-addressed rewrite of a flagged row must not keep the old row's gutter
        # marker -- the "no output lies" guarantee). Drop it before the write; the flag
        # is re-set from a fresh structural detection when the case recurs.
        _row = self.buffer.get(self.cursor.y)
        if _row is not None and getattr(_row, 'no_newline', False):
            _row.no_newline = False
        # draw() only ever receives PRINTABLE text (the Stream dispatches control chars
        # separately), so every linefeed pyte fires while _autowrapping is set is an AUTOWRAP
        # -- linefeed() flags the wrapped row, scroll-safe by OBJECT (see linefeed()). Marking
        # here by a post-draw index range would miss a row that scrolled off mid-batch.
        self._autowrapping = True
        try:
            self._draw(data)
        finally:
            self._autowrapping = False
            # NB: do NOT clear the resting row's `wrapped` here. A cursor-addressed overwrite of
            # a row that is STILL a wrap continuation (its next row belongs to the same logical
            # line) leaves the flag correctly set; clearing it would split the line on reflow.
            # A row that genuinely stops being a continuation is cleared where that happens --
            # erase_in_line / erase_in_display (a blanked row) -- not here.

    def _draw(self, data):
        # Bound a Zalgo flood. pyte merges each zero-width combining mark into
        # the cell before the cursor via unicodedata.normalize("NFC",
        # cell.data + mark) -- O(len) per mark -- so a base plus thousands of
        # marks, OR a cursor that steers many chunks back onto ONE cell, reshapes
        # in O(n^2) and freezes the render for seconds. Drop a mark once its
        # TARGET cell already holds the Unicode stream-safe maximum: cell-accurate,
        # so neither read boundaries nor cursor moves can bypass it. Lossless for
        # real decomposed text (never nears the cap). Fast path: a printable-ASCII
        # chunk (the common case) batches through at C speed, since ASCII can
        # never be a combining mark. It must ALSO be printable: stock pyte draw
        # breaks its whole batch on the first wcwidth==-1 byte (screens.py `else:
        # break`), so a C0 control in an all-ASCII chunk would drop the C0 AND the
        # rest of the chunk unmarked -- the per-char loop below instead marks the
        # C0 (via _merge_invisible/_mark_own_cell) and keeps going.
        if data.isascii() and data.isprintable():
            super().draw(data)
            return
        for ch in data:
            combining = ord(ch) >= 0x0300 and unicodedata.combining(ch)
            if combining or wcwidth(ch) < 1:
                x = self.cursor.x
                if x:
                    target = self.buffer[self.cursor.y].get(x - 1)
                elif self.cursor.y:
                    target = self.buffer[self.cursor.y - 1].get(self.columns - 1)
                else:
                    target = None
                if target is not None and len(target.data) >= _TUI_COMBINE_CAP:
                    continue                  # target cell already at the cap
                if target is None:
                    # Nothing precedes the cursor (the very screen origin, 0,0), so there
                    # is no cell to attach to -- and pyte's draw() drops BOTH a leading
                    # combining mark (its x and y merge branches both fail at the origin)
                    # and a zero-width non-combining char (`else: break`) outright, marking
                    # nothing. A leading zero-width is exactly the spoofing position that
                    # must not go unmarked, so occupy THIS cell instead; tui_cell renders
                    # the placeholder.
                    self._mark_own_cell(ch)
                    continue
                if not combining:
                    # pyte's draw() takes `else: break` for a character that is
                    # zero-width but NOT a combining mark -- U+200D, U+FE0F, the
                    # emoji modifiers -- so it writes no cell and the character
                    # VANISHES: nothing shown, nothing marked. CLI mode names the
                    # same byte inline, so TUI mode was the one place an invisible
                    # reached the user unmarked, which is the guarantee every mode
                    # is supposed to keep. Merge it into the preceding cell the way
                    # pyte does for a combining mark, so tui_cell sees a cell whose
                    # data is not purely printable and renders the placeholder.
                    self._merge_invisible(target, ch)
                    continue
                # A genuine combining mark: merge it in place ourselves rather than via
                # super().draw(), whose top-of-loop deferred-wrap resolution would eat a
                # width-filling line's pending wrap and leave a spurious blank row (see
                # _merge_combining). super().draw() below is now reached only by a real
                # printable (wcwidth >= 1) char.
                self._merge_combining(target, ch)
                continue
            super().draw(ch)

    def _mark_own_cell(self, ch):
        """Mark a zero-width character in the cell AT the cursor. Reached whenever the
        PRECEDING cell has no glyph to merge into -- the true screen origin (0,0), but also
        any never-written cell (rows are sparse, so `.get()` returns None at a mid-row gap
        after a CUP). If the cell already holds a character (the cursor was repositioned
        back onto an already-drawn cell), APPEND the invisible to that cell's data so the
        base character is preserved and merely marked -- NEVER overwritten: only-mark-never-
        destroy holds even here. An empty cell is occupied outright. tui_cell renders any
        non-purely-printable cell as the placeholder, so the character is marked rather than
        silently dropped."""
        row = self.buffer[self.cursor.y]
        # With a wrap pending the cursor is one past the last column: mark the last cell, since
        # a cell off the grid is never shown and the character would go unmarked.
        x = min(self.cursor.x, self.columns - 1)
        existing = row.get(x)
        if existing is not None:
            if len(existing.data) < _TUI_COMBINE_CAP:
                row[x] = existing._replace(data=existing.data + ch)
                self.dirty.add(self.cursor.y)
            return                       # merged (or at the cap): the cell is not re-occupied
        row[x] = self.cursor.attrs._replace(data=ch)
        self.dirty.add(self.cursor.y)
        # A zero-width character never advances the cursor. Step past ONLY at the true
        # origin (0,0), where the lone mark is shown as a placeholder occupying that cell
        # -- at a MID-ROW gap, advancing shifted every later glyph one column right of a
        # real terminal (the reported off-by-one), so mark in place and leave the cursor.
        if self.cursor.x == 0 and self.cursor.y == 0:
            self.cursor.x = min(self.cursor.x + 1, self.columns)

    def _merge_invisible(self, target, ch):
        """Append a zero-width character to `target`'s data so the cell is marked.
        No NFC normalization: this is not a combining mark and must not compose
        with the base -- the point is that the cell stops being purely printable,
        which is what tui_cell keys the placeholder on."""
        x = self.cursor.x
        if x:
            row, col = self.cursor.y, x - 1
        else:
            row, col = self.cursor.y - 1, self.columns - 1
        self.buffer[row][col] = target._replace(data=target.data + ch)
        self.dirty.add(row)

    def _merge_combining(self, target, ch):
        """Merge a real combining mark into `target` (the cell before the cursor)
        with NFC normalization -- exactly what pyte's draw() does for a zero-width
        combining char -- but WITHOUT routing through super().draw().

        pyte's draw() resolves a pending deferred wrap (cursor.x == columns ->
        carriage_return()+linefeed()) at the TOP of its per-char loop, BEFORE it looks
        at char width. For a combining mark on a width-filling line that consumes the
        pending wrap onto a fresh row, so the real \\n that follows no longer sees
        cursor.x == columns and linefeed()'s compensation is bypassed -- leaving a
        spurious blank row (the row/blank/row artifact that linefeed() exists to
        prevent). A combining mark is zero-width and never occupies a new cell, so it
        must NOT trigger the wrap: merge it in place and leave cursor.x untouched, so
        the pending wrap resolves on the next real printable char or linefeed, as a
        real terminal does. Target selection matches pyte (this line's x-1, else the
        previous line's last cell); the cap check upstream still bounds a Zalgo flood."""
        x = self.cursor.x
        if x:
            row, col = self.cursor.y, x - 1
        else:
            row, col = self.cursor.y - 1, self.columns - 1
        data = unicodedata.normalize('NFC', target.data + ch)
        self.buffer[row][col] = target._replace(data=data)
        self.dirty.add(row)

    def erase_in_line(self, how=0, *args, **kwargs):
        # Ignore an out-of-spec selector. Stock pyte.Screen.erase_in_line handles only
        # how in (0, 1, 2); any other value leaves its local `interval` unbound and raises
        # UnboundLocalError, which propagates out of feed() and drops the rest of the PTY
        # chunk (the exact "one malformed CSI must not drop the chunk" failure this class
        # guards against). A real terminal ignores an unknown EL parameter -- no-op here
        # (nothing erased, so no gutter flag change either).
        if how not in (0, 1, 2):
            return
        # Erasing the cursor row's content clears its no-trailing-newline flag (the
        # gutter must not mark a row whose old content is gone).
        row = self.buffer.get(self.cursor.y)
        if row is not None and getattr(row, 'no_newline', False):
            row.no_newline = False
        # An erase that blanks the END of the line (how 0 = cursor->end, 2 = whole line) ends
        # any soft-wrap continuation: the row no longer flows into the next, so drop its wrapped
        # flag -- else _grid_text would glue the blanked row onto the following logical line.
        if how in (0, 2) and row is not None and getattr(row, 'wrapped', False):
            row.wrapped = False
        # Forward ONLY `how`, like the sibling erase_in_display: stock pyte's
        # erase_in_line(self, how=0, private=False) has just two slots, so
        # forwarding the captured *args (a multi-param CSI, ESC[1;2;3K -> how=1,
        # args=(2,3)) would TypeError out of feed() and drop the rest of the PTY
        # chunk. A real terminal ignores the extra EL params; DECSEL (ESC[?K,
        # private selective erase) collapses to a plain erase here, the same safe
        # choice erase_in_display documents for DECSED.
        super().erase_in_line(how)
        # With a wrap pending the cursor is one past the last column, and pyte blanks up to
        # and including the cursor.
        self.buffer[self.cursor.y].pop(self.columns, None)

    def erase_in_display(self, how=0, *args, private=False, **kwargs):
        # Ignore an out-of-spec selector, same as erase_in_line: stock
        # pyte.Screen.erase_in_display handles only how in (0, 1, 2, 3) and raises
        # UnboundLocalError otherwise, crashing the parser and dropping the rest of the
        # chunk. A real terminal ignores an unknown ED parameter (private ESC[?9J included).
        if how not in (0, 1, 2, 3):
            return
        # Clear the flag on exactly the rows this erase blanks (whole screen for how
        # 2/3, cursor->end for 0, start->cursor for 1) so no stale gutter marker rides
        # a cleared region -- e.g. `clear` (ESC[H ESC[2J) after un-terminated output.
        # `private` (DECSED, ESC[?nJ) is dispatched by pyte with private=True, but base
        # erase_in_display takes only `how`; absorb the marker so a private ED does not
        # TypeError out of the parser and drop the rest of the chunk (see the class
        # docstring). Selective-erase collapses to a plain erase here, which is safe --
        # cell neutralization is unchanged.
        if how in (2, 3):
            ys = range(self.lines)
        elif how == 1:
            ys = range(self.cursor.y + 1)
        else:
            ys = range(self.cursor.y, self.lines)
        for y in ys:
            row = self.buffer.get(y)
            if row is None:
                continue
            if getattr(row, 'no_newline', False):
                row.no_newline = False
            # A blanked row is no longer a soft-wrap continuation (see erase_in_line); drop the
            # flag so _grid_text does not glue the cleared region onto the next logical line.
            if getattr(row, 'wrapped', False):
                row.wrapped = False
        super().erase_in_display(how)

    def _scroll_margins(self):
        m = self.margins
        return (m.top, m.bottom) if m is not None else (0, self.lines - 1)

    def scroll_up(self, count=None, *args, private=False, **kwargs):
        # SU (CSI Ps S): scroll the region UP `count` lines -- top lines lost, blanks at the
        # bottom; cursor unmoved (unlike delete_lines/index); region-local (no scrollback,
        # as a full-screen program that scrolls its own canvas wants a fixed view, not
        # history). pyte ships NEITHER SU nor SD, so a program that scrolls a region to open
        # space -- editors do this on a paste/insert via DECSTBM + SD -- had its scroll
        # SILENTLY DROPPED, leaving stale text (the nano/paste corruption).
        if self._reject_scroll(private, args):
            return
        # SU/SD are fork-added CSI handlers absent from pyte's Stream.events, so
        # HistoryScreen.__getattribute__ never wraps them with before_event. Snap the
        # view to the live bottom explicitly -- else scrolling a region while paged into
        # history mutates the live buffer under a stale frame (history/live divergence).
        self.before_event('scroll_up')
        count = count or 1
        top, bottom = self._scroll_margins()
        count = min(count, bottom - top + 1)
        self.dirty.update(range(top, bottom + 1))
        for y in range(top, bottom + 1):
            if y + count <= bottom and (y + count) in self.buffer:
                self.buffer[y] = self.buffer[y + count]
            else:
                self.buffer.pop(y, None)

    def scroll_down(self, count=None, *args, private=False, **kwargs):
        # SD (CSI Ps T): scroll the region DOWN `count` lines -- bottom lines lost, blanks at
        # the top; cursor unchanged (unlike insert_lines). See scroll_up.
        if self._reject_scroll(private, args):
            return
        # See scroll_up: SU/SD skip pyte's before_event wrapper, so snap the view to the
        # live bottom before mutating, else a paged-in-history view diverges from the buffer.
        self.before_event('scroll_down')
        count = count or 1
        top, bottom = self._scroll_margins()
        count = min(count, bottom - top + 1)
        self.dirty.update(range(top, bottom + 1))
        for y in range(bottom, top - 1, -1):
            if y - count >= top and (y - count) in self.buffer:
                self.buffer[y] = self.buffer[y - count]
            else:
                self.buffer.pop(y, None)

    @staticmethod
    def _reject_scroll(private, args):
        # Only the PLAIN one-parameter CSI Ps S / CSI Ps T is SU/SD. pyte dispatches by
        # FINAL BYTE, so several unrelated sequences would else be misrouted here and move
        # the screen: CSI ? ... S is XTSMGRAPHICS (a sixel/ReGIS query, private=True) and a
        # 5-parameter CSI ... T is XTHIMOUSE (highlight mouse tracking). Reject a private or
        # multi-parameter dispatch. RESIDUAL: pyte silently drops '>' / SP intermediates
        # (SP_OR_GT: pass), so CSI > Ps T (XTRMTITLE) / CSI Ps SP T (DECSWBV) with a single
        # parameter are indistinguishable from SD here -- only a pyte-parser change (the
        # fork, which would have to surface the intermediate) can close that.
        return private or bool(args)


def _make_private_tolerant(base):
    """A private-CSI-tolerant wrapper: run pyte's base handler with its positional params,
    truncate excess params to the handler's arity, and forward the private= marker only to a
    handler that actually accepts it (else drop it). A CSI carrying more numeric params than the
    handler accepts (a non-private ESC[1;2A -> cursor_up, which takes one; ESC[1;2;3H ->
    cursor_position, two; ESC[1;2@; ESC[1;2;3r; ESC[1;2c -> report_device_attributes, one) would
    else raise TypeError out of feed() and drop the rest of the PTY chunk -- the same 'malformed
    CSI must not drop the chunk' failure the shim exists to close. A real terminal ignores the
    extra params, so keep the leading ones the handler accepts.

    private= is meaningless to a plain movement/erase handler (cursor_up etc.) and forwarding it
    would itself TypeError, so it is dropped there. A handler that DOES take private (an explicit
    private= param, or a **kwargs catch-all like report_device_attributes) keeps it: a private DA
    (ESC[?c) must still do nothing, not fall through to the primary-DA reply."""
    sig = inspect.signature(base)
    params_sig = sig.parameters
    accepts_private = ('private' in params_sig
                       or any(p.kind == p.VAR_KEYWORD for p in params_sig.values()))
    if any(p.kind == p.VAR_POSITIONAL for p in params_sig.values()):
        maxpos = None                          # *args handler -> no cap
    else:
        pos = [p for p in params_sig.values()
               if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)]
        maxpos = max(0, len(pos) - 1)          # minus `self`

    def _wrapped(self, *params, private=False, **_ignored):
        if maxpos is not None and len(params) > maxpos:
            params = params[:maxpos]
        if accepts_private:
            return base(self, *params, private=private)
        return base(self, *params)
    return _wrapped


def _install_private_tolerant_csi(cls):
    # Wrap every pyte CSI handler that could TypeError on a private ("?"-prefixed) dispatch OR on
    # a multi-parameter CSI (positional overflow). Skip ONLY the handlers that cannot suffer
    # positional overflow -- those with *args/*modes (VAR_POSITIONAL: set_mode/reset_mode/
    # select_graphic_rendition absorb any param count and keep their own private handling) -- and
    # the ones this class overrides itself (erase_in_line/erase_in_display, which absorb private=
    # on their own). A **kwargs catch-all is NOT enough to skip: it absorbs excess KEYWORD args
    # but never excess POSITIONAL, so report_device_attributes(self, mode=0, **kwargs) still
    # overflows on ESC[1;2c -- the wrapper truncates the extra positionals and forwards private=
    # so the private-DA semantics survive. Driven by pyte's OWN csi table + live signatures.
    for name in set(pyte.Stream.csi.values()):
        if name in cls.__dict__:
            continue
        base = getattr(pyte.HistoryScreen, name)
        params = inspect.signature(base).parameters
        if any(p.kind == p.VAR_POSITIONAL for p in params.values()):
            continue
        setattr(cls, name, _make_private_tolerant(base))


_install_private_tolerant_csi(_SafeHistoryScreen)


class _Utf8CharsetByteStream(pyte.ByteStream):
    """A pyte ByteStream that decodes UTF-8 itself yet still honours ISO-2022
    charset designation -- so DEC line-drawing (``ESC ( 0``, and SI/SO) renders as
    real box-drawing glyphs.

    pyte's stock ByteStream ties both behaviours to one flag: with ``use_utf8``
    True (its default) it UTF-8-decodes the bytes, but the parser then treats every
    ``ESC ( <F>`` designation as a no-op (``if self.use_utf8: continue``), so an
    ncurses/vt100 program's line-drawing borders arrive as literal ``lqqqk`` text.
    Turning use_utf8 off re-enables the designation but drops UTF-8 decoding to
    latin-1, corrupting every multi-byte character.

    We want both, so decode UTF-8 unconditionally in feed() (the terminal already
    knows its child speaks UTF-8) and keep use_utf8 False purely to arm the parser's
    charset path. The Screen still character-filters every resulting cell via
    tui_cell, so a translated glyph is subject to the same neutralization as any
    other output; this only lets a benign box-drawing designation reach the grid."""

    # pyte's CSI table lacks SU (CSI S) and SD (CSI T); add them so a scroll-region
    # scroll reaches _SafeHistoryScreen.scroll_up/scroll_down. Without this an editor's
    # paste/insert redraw (DECSTBM + SD) is dropped, leaving stale rows.
    csi = {**pyte.Stream.csi, 'S': 'scroll_up', 'T': 'scroll_down'}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.use_utf8 = False              # arm the parser's charset designation

    def feed(self, data):
        # Always UTF-8 (via the inherited incremental decoder, so a multi-byte
        # character split across reads still decodes), then parse the str directly
        # -- bypassing ByteStream.feed's use_utf8-gated latin-1 pass-through.
        pyte.Stream.feed(self, self.utf8_decoder.decode(data))

    def select_other_charset(self, code):
        # We ALWAYS UTF-8-decode in feed() and hold use_utf8 False solely to arm the
        # ISO-2022 charset-designation path. pyte's base flips use_utf8 back ON for a
        # child's ESC%G / ESC%8 (announce UTF-8 mode) -- which would make the parser skip
        # every ESC(0 designation again, so DEC line-drawing renders as literal 'lqqqk'
        # (the exact defect this class exists to fix, e.g. GNU screen announces UTF-8 that
        # way). We are unconditionally UTF-8, so ignore the mode select and keep the
        # charset path armed.
        return


from PyQt6.QtCore import (QSocketNotifier, Qt, QTimer, pyqtSignal, QEvent,
                          QMimeData, QRect, QSize)
from PyQt6.QtGui import (QFont, QTextCursor, QColor, QPalette, QTextCharFormat,
                         QTextFormat, QGuiApplication, QSyntaxHighlighter,
                         QTextBlockUserData, QPainter, QPen, QClipboard,
                         QFontMetricsF, QTextLayout, QStyleHints, QTextDocument)
from PyQt6.QtWidgets import (QPlainTextEdit, QToolTip, QDialog, QVBoxLayout,
                             QHBoxLayout, QLabel, QPushButton, QApplication,
                             QWidget, QMenu, QScrollBar)

# The pure, Qt-free sanitization core (also tested directly by dist-ai). Names
# are re-exported here so terminal.py stays the single import point for the rest
# of the package (main.py, review.py).
from secure_terminal.sanitize import (
    THEMES, BASE_POINT_SIZE, ANSI_PALETTE, DISPLAY_MODES, EXPANDING_MODES,
    colors_allowed, too_close, luminance, sanitize_paste,
    sanitize_paste_unicode, sanitize_clipboard, sanitize_clipboard_unicode,
    sanitize_clipboard_display,
    paste_findings, paste_is_multiline, paste_no_autosubmit, tui_cell,
    ensure_utf8_ctype, scrub_child_env,
    sanitize_title,
    feed_line_edits, cells_to_runs, cells_display_col, display_len,
    MARK_KEY, WRAP_NL, _NO_NEWLINE_KEY, _REDRAW_KEY, LINE_EDITING_MODES, BOX,
    SPACE_MARK,
    WS_ANOMALY, TAB_MARK, whitespace_anomaly_cols,
    render_output, render_cap_prefix, render_bounded_tail,
    wants_full_screen, leaves_full_screen, alt_screen_transitions, _safe_int,
    wants_screen_repaint, wants_clear, wants_line_clears,
    describe_codepoint, marking_class, marking_cp_for_cell, is_structural,
    PROMPT_START, _printable_follows,
    feed_chunk_carry, has_bell, OSC_FEATURES,
    tail_from_escape_boundary, split_trailing_escape, scan_mouse_modes,
    sgr_mouse_report,
    _MOUSE_BUTTON_MODES, _MOUSE_DRAG_MODE, _MOUSE_MOTION_MODE,
    _MOUSE_FOCUS_MODE, _MOUSE_SGR_MODE,
)
from secure_terminal import resource_isolation
from secure_terminal import state_dump

# Custom char-format property carrying a marked cell's SOURCE code point, so the
# widget can describe the real character on hover/click regardless of how it is
# displayed (the box placeholder, a reveal/detail badge, a control as a box).
# The default terminal font. Hack is a monospace face DESIGNED to disambiguate
# confusable glyphs (dotted zero distinct from O, tailed l, serifed 1 and I,
# rn kept apart from m) and -- crucially for a terminal that promises "what you
# see is the exact bytes" -- it ships NO ligature tables, so it can never merge
# characters (e.g. != into one glyph). Packaged in Debian as fonts-hack, a hard
# dependency; main._require_default_font fails loud at startup if it is absent
# rather than let Qt silently substitute a fallback that may reintroduce them.
DEFAULT_FONT_FAMILY = 'Hack'

# Base font point-size bounds (the zoom scales this); a stored or typed value is
# clamped so the glyph can never be made unreadably tiny or huge.
FONT_SIZE_MIN = 6
FONT_SIZE_MAX = 72


def route_ctrl_wheel_zoom(widget, event):
    """Ctrl+wheel -> one zoom step on the top-level window (the single owner of zoom
    state), event consumed. Returns True when handled so a wheelEvent can `return`
    early. Lets non-terminal chrome (advisory banner, review box) honour Ctrl+wheel
    zoom without each re-deriving it. Plain wheel is left to the caller's super()."""
    if not (event.modifiers() & Qt.KeyboardModifier.ControlModifier):
        return False
    delta = event.angleDelta().y()
    if delta:
        step = getattr(widget.window(), '_on_zoom_step', None)
        if callable(step):
            step(1 if delta > 0 else -1)
    event.accept()
    return True


# Bracketed-paste prompt-start marker as BYTES, for the SGR-reset injection on the TUI
# pyte feed (pyte is fed raw bytes; the CLI path resets on the str form in
# _reset_leftover_sgr). '\x1b[0m' clears any stuck program colour before the prompt.
_PROMPT_START_BYTES = PROMPT_START.encode('ascii')
_SGR_RESET_BYTES = b'\x1b[0m'

# Double-click "word" = a run of alphanumerics (Unicode-aware) plus this punctuation.
# Chosen so a whole path/URL/key=value/user@host selects as one word (as konsole/kitty
# do). Deliberately EXCLUDES ':' '\' ',' so host:port, HH:MM:SS, C:\ and comma/backslash
# lists do not over-grab (kitty's reasoning). A neutralized/marker glyph is NOT alnum and
# not here, so a word stops at it -- selection never runs across a boundary char.
_WORD_PUNCT = '@-./_~?&=%+#'
# Cells trimmed from a triple-click line tail (trailing blanks past the last glyph): plain
# space, tab, no-break space, and Qt's block/line separators between joined wrap rows.
_LINE_TRIM_CHARS = ' \t\u00a0\u2028\u2029'

_CP_PROP = QTextFormat.Property.UserProperty + 1

# Char-format flag on a whitespace-anomaly run (WS_ANOMALY): the run's text stays real
# U+0020 spaces (copy-safe), and paintEvent draws a faint dot over each of its cells. A
# non-SGR property a program's output can never set, in both render paths (CLI fragment
# char format, TUI grid _GridRow run format).
_WS_DOT_PROP = QTextFormat.Property.UserProperty + 2

# The glyph paintEvent overlays on a whitespace-anomaly cell: U+00B7 MIDDLE DOT, faint.
# Overlaid, never inserted into the document, so it does not affect copy/transcript.
_WS_DOT_GLYPH = chr(0x00B7)   # MIDDLE DOT

# Tab illustration (all modes): a flag on a real-'\t' run; paintEvent draws a faint arrow guide
# spanning the tab's rendered width. Distinct-but-similar to the space dot; overlay-only.
_TAB_MARK_PROP = QTextFormat.Property.UserProperty + 3
_TAB_MARK_GLYPH = chr(0x2192)   # RIGHTWARDS ARROW

# Per-block annotation bits kept in QTextBlock.userState() -- a small bitfield, and a
# general per-line channel (future: neutralized-escape, OSC-activity). Qt's unset default
# is -1, so read through _blk_flags (which floors it to 0) before masking.
_BLK_WRAP_CONT = 1     # soft-autowrap continuation: copy joins it onto the previous row
_BLK_NO_NEWLINE = 2    # the command output on this line ended without a trailing newline
_BLK_REDRAW = 4        # append-only: a \r/\b redraw of this line was neutralized

# Sentinel format appended by _grid_row_runs to a TUI row whose pyte row carries the
# no_newline flag. It rides the row SIGNATURE (so a pure-flag change re-renders the row)
# and is stripped by _gridrow_blockdata into _GridRow.no_newline -- it never becomes cell
# text. A distinct QTextCharFormat INSTANCE, matched by identity (`is`), so it keeps the
# runs list's (str, QTextCharFormat) element type while never colliding with a real format.
_NO_NL_SENTINEL = QTextCharFormat()


def _blk_flags(block):
    """QTextBlock.userState() as a non-negative bitfield. Qt returns -1 when the state was
    never set; -1 & bit is truthy in Python (arbitrary-precision two's complement), so an
    unset block would spuriously match every bit -- floor to 0 first."""
    st = block.userState()
    return st if st > 0 else 0


def _clipboard():
    """The clipboard: None in PyQt's types only for a process without a QApplication."""
    return cast(QClipboard, QGuiApplication.clipboard())


def _style_hints():
    """The style hints: never None once a QApplication exists."""
    return cast(QStyleHints, QApplication.styleHints())


class _RowRuns(NamedTuple):
    """One _row_sig_cache entry: a rendered row and everything its runs were built from.
    `row` is held so its id(), the cache key, cannot be reused by another row."""
    row: Any
    cells: dict
    default: Any
    no_newline: bool
    columns: int
    runs: list


class _GridRow(QTextBlockUserData):
    """The render model for one TUI-grid block, attached to the block so it
    survives scrollback promotion and relayout. `runs` is a list of
    (offset, length, fmt, cp): UTF-16 offset+length within the block, the
    QTextCharFormat to paint, and the SOURCE code point that region stands for
    (None for a plain cell). The grid stores its formats HERE rather than in the
    document's char formats -- inserting plain text once per row and letting a
    QSyntaxHighlighter paint the runs is dramatically cheaper than a per-cell
    cursor.insertText(text, fmt) on a full-viewport distinct-colour board. Layout
    formats are not readable via charFormat(), so the code point that hover / copy
    / transcript need is kept here too (see _run_cp_at / _block_runs)."""

    def __init__(self, runs, no_newline=False):
        super().__init__()
        self.runs = runs
        self.no_newline = no_newline


class _GridHighlighter(QSyntaxHighlighter):
    """Re-applies each grid block's stored formats. Qt drops layout formats on
    every relayout (resize, font change, wrap), and calls highlightBlock to
    rebuild them; painting from the block's own _GridRow makes the formats
    durable with no invalidation bookkeeping. A non-grid block (CLI line mode,
    whose formats live in the document via insertText) carries no _GridRow and is
    left untouched."""

    def highlightBlock(self, _text):
        data = self.currentBlockUserData()
        if isinstance(data, _GridRow):
            for offset, length, fmt, _cp in data.runs:
                self.setFormat(offset, length, fmt)


# Padding (px) on each side of the gutter glyph, so the strip stays narrow.
_GUTTER_PAD = 3


class _GutterArea(QWidget):
    """Left-margin per-line annotation strip (the standard QPlainTextEdit
    line-number-area pattern). It is CHROME, not document text: its glyphs are painted
    here and never enter the selectable/copyable document. Painting and hover
    hit-testing live on the editor; this widget only sizes itself and forwards events.
    Today it marks lines whose command output had no trailing newline; it is a general
    channel for future per-line markers (neutralized-escape, OSC-activity)."""

    def __init__(self, editor):
        super().__init__(editor)
        self._editor = editor
        self.setMouseTracking(True)   # hover -> tooltip with no button pressed

    def sizeHint(self):
        return QSize(self._editor._gutter_width_px(), 0)

    def paintEvent(self, event):
        self._editor._paint_gutter(event)

    def mouseMoveEvent(self, event):
        self._editor._gutter_hover(event)


# Human-readable gloss for each risk class (marking_class), for the click popup.
_RISK_LABELS = {
    'bidi':       'bidirectional control -- can reorder text (the worst deception)',
    'confusable': 'a look-alike of an ASCII character (homoglyph), e.g. Cyrillic a for Latin a',
    'invisible':  'invisible or blank -- zero-width, BOM, line/paragraph separator, or a non-ASCII space',
    'control':    'control character -- C0, DEL or C1',
    'combining':  'a combining mark -- stacks onto the preceding character (Zalgo)',
    'nonascii':   'other non-ASCII -- foreign text, not an ASCII look-alike',
}

# Both marking-format caches (line mode's _line_fmt_cache, the TUI grid's
# _grid_mark_cache) are keyed by SOURCE code point, so untrusted output cycling
# through distinct non-ASCII code points would grow them toward the whole ~1.1M
# code-point space for the life of the tab. Cap admission -- the same bound
# sanitize._is_mark uses -- so a flood cannot leak formats without limit; an
# over-cap format is still built and returned, just not retained.
_MARK_CACHE_MAX = 4096


def _cache_bounded(cache, key, fmt):
    """Store fmt under key only while cache is below the admission cap, then return
    it, so a code-point-keyed format cache cannot grow without bound."""
    if len(cache) < _MARK_CACHE_MAX:
        cache[key] = fmt
    return fmt


# Any numeric-code OSC: ESC ] <code> ; <params> (BEL | ST). The dispatcher acts on
# the codes for enabled OSC features and ignores the rest (still stripped). The advisory
# (_notice_osc) uses this SAME matcher on the SAME raw bytes as the enforcement path
# (_handle_osc), via the shared _osc_split carry -- so the two cannot diverge (no missed
# real OSC, no spurious advisory, no read<->write misclassification, no str-vs-bytes gap).
_OSC_ANY = re.compile(rb'\x1b\](\d{1,8});([^\x07\x1b]*)(?:\x07|\x1b\\)')
_OSC_CLIP_MAX = 64 * 1024        # cap a clipboard payload; no unbounded writes
# OSC 52 clipboard-WRITE flood: >= _CLIP_FLOOD_COUNT writes within _CLIP_FLOOD_WINDOW seconds.
# A time-throttle cannot tell a flood from legitimate rapid distinct writes (it would drop the
# latter), so the write always applies (sanitized ASCII) and instead a program flooding the
# clipboard is REPORTED once per tab.
_CLIP_FLOOD_WINDOW = 2.0
_CLIP_FLOOD_COUNT = 12
# OSC 52 clipboard-READ consent flood: each un-granted read query opens a BLOCKING modal
# consent dialog, so a flood freezes the UI behind thousands of dialogs and coerces the user
# toward "Always" just to escape. Bound the prompts tighter than writes (a read is modal, not
# silent): past this many in the window, auto-DENY the excess (never a reply -> no exfiltration)
# and advise once.
_CLIP_READ_FLOOD_COUNT = 4
# Whether an OSC body (the bytes after its "\x1b]") contains a terminator (BEL or
# ST). Used to decide if a trailing OSC introducer is incomplete and must be held
# back and prepended to the next read, so a sequence split across PTY reads (a
# full-size OSC 52 clipboard payload always spans the 64 KiB read) is not missed.
_OSC_TERMINATED = re.compile(rb'\x07|\x1b\\')
# OSC 8 hyperlink: ESC ] 8 ; <params> ; <URI> BEL <text> ESC ] 8 ; ; BEL. Captures
# the real target URI and the visible text, so the true destination can be shown
# (the display text can differ from the target -- the phishing risk).
# The visible text is BOUNDED ({0,8192}): an unbounded lazy `.*?` backtracks O(n^2)
# scanning to end-of-buffer for every unclosed OSC 8 opener a hostile stream plants
# (~1s per 64KB), a main-thread DoS. A real hyperlink label is short; a longer one just
# does not get the phishing-notice treatment (the sequence is still stripped by ANSI_RE).
# URI group is `+` (non-empty), matching _OSC8_OPEN's discipline below: an empty-URI OSC 8
# is a spec-legal CLOSER (ESC]8;;BEL), never an opener. With `*` a bare closer matched as an
# opener with an empty URI, and the lazy text group then swallowed a following REAL opener --
# so a `ESC]8;;BEL` planted before a phishing link (display text != target) silently bypassed
# the anti-phishing notice. `+` cannot match the empty-URI closer, so the real link is caught.
_OSC8 = re.compile(rb'\x1b\]8;[^;\x07\x1b]*;([^\x07\x1b]+)(?:\x07|\x1b\\)'
                   rb'(.{0,8192}?)\x1b\]8;;(?:\x07|\x1b\\)', re.DOTALL)
# An OSC 8 hyperlink is TWO separately-terminated OSCs (opener ESC]8;;<uri>BEL + text,
# then closer ESC]8;;BEL). When the opener+text lands in one read and the closer in the
# next, the opener alone is already terminated, so the plain carry below would NOT hold
# it and _OSC8 never sees the pair -- the anti-phishing notice is evaded. Match an OPEN
# opener (non-empty URI) vs a bare closer so an unclosed opener can be carried until its
# closer arrives; the non-empty-URI class means a closer never matches _OSC8_OPEN, and an
# opener never matches _OSC8_CLOSE, so the two cannot be confused.
_OSC8_OPEN = re.compile(rb'\x1b\]8;[^;\x07\x1b]*;[^\x07\x1b]+(?:\x07|\x1b\\)')
_OSC8_CLOSE = re.compile(rb'\x1b\]8;;(?:\x07|\x1b\\)')
# OSC numeric code -> feature key, so a CLI-mode notice can name the exact type.
_OSC_CODE_KEY: dict = {}
for _k, _lbl, _codes, *_rest in OSC_FEATURES:
    for _c in _codes.replace(' ', '').split(','):
        _OSC_CODE_KEY.setdefault(int(_c), _k)


def _trim_blank_wrap_fill(completed, wraps):
    """Drop a wrapped line's TRAILING all-blank autowrap continuation rows.

    A shell pads its prompt to the terminal width with trailing spaces; re-wrapped at a
    NARROWER width on a reflow that fill lands on phantom blank continuation rows, so
    repeated zoom scattered a screen of prompts with blank lines. Runs on feed_line_edits'
    POST-overwrite cells (a `\\r`/`\\b`/CSI-G wipe is already applied, so a blanked
    password stays blank -- never resurrected), and only removes a continuation that is
    ENTIRELY blank AND trailing (a blank MIDDLE continuation, which shifts later text, and
    a genuine standalone blank line are both kept; at least one row of an all-blank line
    survives). Linear in the number of rows.

    `completed` is a list of cell-lists (a cell is (char, sgr_state)); `wraps[i]` is True
    when row i ended by a soft autowrap (continues onto row i+1). A blank fill cell is a
    space with a DEFAULT background carrying no sentinel: fg/bold do not render on a space
    glyph, so only a background colour makes a trailing space visible; a space cell that
    carries any NON-display sentinel key (the no-trailing-newline marker _NO_NEWLINE_MARK,
    sgr `(('_no_newline', True),)`, whose gutter glyph must survive a reflow) is content,
    not fill. So a coloured bar and a marker row are kept; plain fill is dropped."""
    def _blank(cl):
        for char, sgr in cl:
            if char != ' ':
                return False
            for k, v in sgr:
                if k in ('fg', 'bold'):
                    continue                 # invisible on a blank space glyph
                if k == 'bg' and v is None:
                    continue                 # default background
                return False                 # coloured bg, or a sentinel (e.g. _no_newline)
        return True
    out_c, out_w, line = [], [], []
    for cl, w in zip(completed, wraps):
        line.append((cl, w))
        if not w:                            # a wraps=False row ends a logical line
            while len(line) > 1 and _blank(line[-1][0]):
                line.pop()                   # trailing blank continuation -> drop
            last = len(line) - 1
            for j, (seg, _w) in enumerate(line):
                out_c.append(seg)
                out_w.append(j < last)       # only non-last rows still wrap
            line = []
    for seg, w in line:                      # dangling (unfinished) line: leave untouched
        out_c.append(seg)
        out_w.append(w)
    return out_c, out_w


def _drop_prompt_sp_frames(completed, wraps, width):
    """Drop zsh PROMPT_SP end-of-line-marker frames in CLI line mode.

    zsh (PROMPT_SP + PROMPT_CR, both on by default, in EVERY shell config) precedes each
    prompt with a frame that fills the line to the full width -- the PROMPT_EOL_MARK char
    ('%' for a user, '#' for root) then spaces, or, after its own erase step, all spaces --
    then returns via CR to overwrite it in place. In the common single-read case the prompt
    overwrites it cleanly (no completed line); but when a following Enter's newline flushes
    the frame BEFORE the prompt has redrawn over it, the full-width space/marker row is left
    behind. Mashing Enter then fills the buffer with these rows (observed: ~24 blank rows for
    25 Enters). They carry no information secure-terminal does not already show -- a missing
    final newline has its own left-gutter glyph -- so they are pure redundant noise here.

    Drop a COMPLETED line that is EXACTLY the terminal width and holds only spaces, or a
    single leading '%'/'#' then spaces. Keying on the full width is what keeps a program's
    genuine blank line (which is EMPTY, width 0) and ordinary short output: only the
    full-width all-space / marker row -- the PROMPT_SP signature -- is removed. (A program
    that deliberately prints a full line of spaces plus a newline in line mode is the one
    accepted false positive; vanishingly rare, and the redundant-marker removal is the
    deliberate trade.) Width 0 (pre-winsize) disables the trim, so nothing matches by
    accident before the real column count is known."""
    if width <= 0:
        return completed, wraps
    out_c, out_w = [], []
    for cl, w in zip(completed, wraps):
        if len(cl) == width:
            text = ''.join(c for c, _s in cl)
            body = text[1:] if text[:1] in ('#', '%') else text
            if body.strip() == '':
                continue                     # a PROMPT_SP marker frame -> drop
        out_c.append(cl)
        out_w.append(w)
    return out_c, out_w

# Bytes twin of sanitize.alt_screen_transitions: a private-mode CSI that sets/resets an
# alt-screen mode, COMBINED forms included (ESC[?1047;1049h). Exact-substring markers missed
# those, so _feed_stream never snapshotted the primary screen and full-screen frames polluted
# scrollback -- the unbounded-growth condition the snapshot machinery exists to prevent.
_ALT_MODES_BYTES = frozenset((47, 1047, 1049))
_ALT_CSI_RE_BYTES = re.compile(rb'\x1b\[\?([0-9;]+)([hl])')


def _alt_transitions_bytes(data):
    """Yield (end, 'enter'|'leave') for each alt-screen private-mode CSI in `data`, in order.
    Params are parsed as INTEGERS (via _safe_int on the decoded digits, which also caps a
    hostile digit-run so int() cannot raise), so a numeric-equivalent form -- ESC[?01049h, a
    redundant leading zero -- is unified with 1049 and cannot bypass the snapshot boundary."""
    for m in _ALT_CSI_RE_BYTES.finditer(data):
        if _ALT_MODES_BYTES & {_safe_int(p.decode('ascii')) for p in m.group(1).split(b';') if p}:
            yield (m.end(), 'enter' if m.group(2) == b'h' else 'leave')
# A marker SPLIT across an os.read() boundary is reunited by carrying its incomplete HEAD to
# the next read, so _alt_transitions_bytes / alt_screen_transitions then see the WHOLE marker
# and fire the snapshot / flag at the right point. The carried head is a trailing INCOMPLETE
# private-mode CSI (ESC / ESC[ / ESC[? / ESC[?<params>, no final byte yet), bounded by
# _ALT_PARTIAL_MAX -- long enough for every alt-screen and bracketed-paste marker INCLUDING the
# combined (ESC[?47;1049h) and numeric-equivalent (ESC[?01049h) forms, so the byte-feed carry
# and the str text-scan carry recognize the SAME split markers and cannot disagree. A run longer
# than the bound is not a legit marker and is NOT held (fail-safe: the frame goes un-snapshotted,
# bounded, never a leak). A COMPLETE marker (final h/l already present) does NOT match, so its
# snapshot/restore is never delayed -- the whole point of feeding.
_ALT_PARTIAL_MAX = 64
_ALT_PARTIAL_RE_BYTES = re.compile(rb'\x1b(?:\[(?:\?[0-9;]*)?)?\Z')
_ALT_PARTIAL_RE_STR = re.compile(r'\x1b(?:\[(?:\?[0-9;]*)?)?\Z')


def _alt_partial_tail(data):
    """Length of the trailing incomplete private-mode CSI in `data` (bytes) -- the possible
    START of an alt-screen or bracketed-paste (PROMPT_START) marker split across an os.read()
    boundary -- else 0. Held back so the WHOLE marker is seen next read: _alt_transitions_bytes
    fires _alt_enter/_alt_leave at the right point and _feed_prompt_aware sees a split
    PROMPT_START whole. Recognizes the combined (ESC[?47;1049h) and numeric-equivalent
    (ESC[?01049h) forms, matching _alt_transitions_bytes' in-read parser and the str sibling
    _alt_scan_partial_tail so the byte-feed and text-scan paths AGREE. Bounded by
    _ALT_PARTIAL_MAX; a COMPLETE marker is not matched (its snapshot must not be delayed)."""
    m = _ALT_PARTIAL_RE_BYTES.search(data[-_ALT_PARTIAL_MAX:])
    return len(m.group()) if m else 0


def _alt_scan_partial_tail(text):
    """str twin of _alt_partial_tail: length of the trailing incomplete private-mode CSI in
    `text`, so the CLI-mode alt-screen text scan carries the SAME split-marker head the
    byte-feed path does -- the two must not disagree on a combined/numeric split marker."""
    m = _ALT_PARTIAL_RE_STR.search(text[-_ALT_PARTIAL_MAX:])
    return len(m.group()) if m else 0
# Synchronized output (DECSET private mode 2026): a program brackets a screen
# update so the terminal shows the completed frame, never a half-drawn one. It is
# a SET-mode with no reply -- purely a rendering hint -- so it is safe to honour
# unconditionally; a watchdog bounds an update that is never closed.
_SYNC_BEGIN = '\x1b[?2026h'
_SYNC_END = '\x1b[?2026l'
# Bracketed paste is DECSET *private* mode 2004. pyte stores private modes in
# screen.mode shifted left by 5 (so they cannot collide with ANSI modes), so the
# program's `\x1b[?2004h` lands as 2004 << 5 -- test for that, not the bare 2004.
_BRACKETED_PASTE_MODE = 2004 << 5

# The DEC private modes a FRESH pyte screen carries (autowrap + cursor visible). Used to
# reset a REUSED screen's modes on restart_as_shell(keep_screen) so no per-child mode --
# above all the bracketed-paste bit -- leaks from the exited program into the new shell.
_DEFAULT_DEC_MODES = frozenset((pyte.modes.DECAWM, pyte.modes.DECTCEM))


def tui_available():
    # python3-pyte is a hard dependency (see debian/control), so TUI mode is
    # always available. Retained as a stable capability query for callers/tests.
    return True


def _argv_for_command(command):
    """Build the child's argv from `command`, distinguishing three cases so a broken
    command NEVER silently becomes a login shell:
      - a list/tuple -> used verbatim (the "-- prog args" CLI form, no shell reparse);
      - a string -> split like a shell word list ("ssh -p 22 host");
      - none/empty -> [] (the deliberate "no command" case; caller substitutes shell);
      - a MALFORMED string (unbalanced quote), a whitespace-only string (" " -> no
        words), or one whose FIRST word is empty ('""' -> ['']) -> None (FAIL CLOSED);
      - a list/tuple whose FIRST element is empty/whitespace-only (`-- ""` -> ['']) ->
        None too (FAIL CLOSED), mirroring the string path -- a list names no program.
    None is distinct from [] on purpose: a locked-down launch (run ONLY this program)
    must not drop to a shell on a typo, a whitespace command, or an empty program name.
    The caller exits the child rather than spawn a shell for None; raising here instead
    would traceback in the pty.fork child, which the parent masks as a normal exit."""
    if isinstance(command, (list, tuple)):
        argv = [str(a) for a in command]
        # An empty list is the deliberate "no command" case ([] -> shell); but a list
        # whose FIRST element is empty/whitespace ('' from `-- ""`) names no program and
        # must fail closed, exactly like the string path -- else it drops to a shell.
        if argv and not argv[0].strip():
            return None
        # An embedded NUL can never be a valid program/arg -- os.execvp raises ValueError
        # on it. Reject pre-fork (fail closed) rather than rely on the child catching it.
        if any('\x00' in a for a in argv):
            return None
        return argv
    if not command:
        return []
    try:
        parsed = shlex.split(command)
    except ValueError:
        return None
    # A non-empty string that shell-splits to no words (whitespace only) or whose first
    # word is empty ('""') names no program: a command WAS given but is unrunnable, so
    # fail closed rather than fall through to the shell. A NUL in any word is unrunnable
    # too (execvp ValueError), so fail closed on it as well.
    if not (parsed and parsed[0].strip()):   # .strip(): a whitespace-only first word ('"   "'
        return None                          # -> ['   ']) names no program, like the list path
    return None if any('\x00' in w for w in parsed) else parsed


def _command_display(command):
    """A faithful one-line rendering of a launch command for the running-banner:
    a `-e STRING` verbatim, a `-- argv` list joined with shell quoting. Display
    only -- never fed to exec; the exec path is _argv_for_command."""
    if isinstance(command, str):
        return command
    if isinstance(command, (list, tuple)):
        return shlex.join(str(a) for a in command)
    return ''


# Directories a bell sound file may live in. Restricting to these keeps the
# AppArmor profile enforceable (it grants read only here), so a user cannot point
# the bell at an arbitrary path the sandbox would then have to be widened for.
BELL_SOUND_DIRS = (
    '/usr/share/sounds',
    '/usr/share/secure-terminal/sounds',
    os.path.join(os.path.expanduser('~'), '.local/share/sounds'),
)


_MODULE_DIR = os.path.dirname(os.path.abspath(__file__))


def _terminfo_source():
    """Locate the shipped `secure-terminal.ti` terminfo source (installed tree or
    a source checkout), or None."""
    candidates = (
        os.path.join(_MODULE_DIR, *(['..'] * 4),
                     'share', 'secure-terminal', 'terminfo', 'secure-terminal.ti'),
        '/usr/share/secure-terminal/terminfo/secure-terminal.ti',
    )
    for path in candidates:
        if os.path.isfile(path):
            return os.path.abspath(path)
    return None


def cli_terminfo_dir():
    """Return a terminfo directory containing the compiled `secure-terminal` entry
    (CLI mode's restricted TERM), compiling the shipped source into the user cache
    on demand when it is not already compiled, or None if it cannot be produced
    (caller then falls back to xterm-256color). Pure lookup + at most one `tic`."""
    src = _terminfo_source()

    def _fresh(directory):
        """True when `directory` holds BOTH compiled entries and neither is OLDER
        than the shipped source.

        Both, because _child_term hands the child `secure-terminal-noedit` purely
        on the strength of this probe: a directory carrying only the older single
        entry gave the shell a TERM with no compiled entry at all ("unknown
        terminal type" -- ncurses programs refuse to start).

        Not older, because the cache otherwise outlived every .ti change: an
        upgrade that cancelled a capability left existing users on the stale
        compilation, so the terminal kept advertising what the renderer no longer
        matched -- the source-vs-artifact drift these entries exist to prevent."""
        def _owned_regular(path):
            # Trust a compiled entry only if it is a REGULAR file (not a symlink to an
            # attacker-chosen target) owned by root (the packaged /usr copy) or us (our own
            # cache) -- never a foreign-owned or symlinked entry planted in a shared or poisoned
            # cache dir, which the child would then load via TERMINFO_DIRS. Open with O_NOFOLLOW
            # and fstat the FD -- one atomic check, so a co-located attacker cannot swap the
            # regular file for a symlink between an islink() test and a later stat() (the TOCTOU
            # a separate-syscall check left open); O_NOFOLLOW makes the open itself fail on a
            # symlinked final component.
            try:
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            except OSError:                       # ELOOP (symlink), ENOENT, EACCES -> not trusted
                return False
            try:
                st = os.fstat(fd)
            except OSError:  # pragma: no cover - defensive
                return False
            finally:
                os.close(fd)
            return ((st.st_mode & 0o170000) == 0o100000     # S_IFREG: a regular file
                    and st.st_uid in (0, os.getuid()))
        compiled = [os.path.join(directory, 's', name)
                    for name in ('secure-terminal', 'secure-terminal-noedit')]
        if not all(_owned_regular(path) for path in compiled):
            return False
        if not src:
            return True
        try:
            return min(os.path.getmtime(p) for p in compiled) >= os.path.getmtime(src)
        except OSError:
            return False

    if src and _fresh(os.path.dirname(src)):
        return os.path.dirname(src)       # compiled at build time next to the source
    cache = os.path.join(
        os.environ.get('XDG_CACHE_HOME') or os.path.join(
            os.path.expanduser('~'), '.cache'),
        'secure-terminal', 'terminfo')
    if _fresh(cache):
        return cache
    if src:
        try:
            # 0700 on a freshly-created cache dir; an EXISTING dir's mode is left
            # as-is (exist_ok), so _owned_regular -- not this mode -- is the real
            # guard against a poisoned entry handed to the child via TERMINFO_DIRS.
            os.makedirs(cache, mode=0o700, exist_ok=True)
            # tic -o opens its output path with NO O_NOFOLLOW, so a symlink planted at the
            # compiled-entry path (or the 's/' subdir) by anyone who can write into the
            # cache dir would be FOLLOWED and its target file clobbered with terminfo bytes
            # on every launch. Compile into a FRESH private staging dir just made inside the
            # (0700, owned) cache -- no attacker can have pre-planted a symlink there -- then
            # MOVE each entry into place with os.replace relative to O_NOFOLLOW directory
            # FDs, so neither the 's/' traversal nor the final component can be redirected
            # through a swapped-in symlink. _fresh() (O_NOFOLLOW + owner) stays the read gate.
            names = ('secure-terminal', 'secure-terminal-noedit')
            stage = tempfile.mkdtemp(dir=cache, prefix='.tic-')
            try:
                subprocess.run(['tic', '-x', '-o', stage, src],
                               check=True, capture_output=True, timeout=15)
                # A real 's/' subdir under our cache, never a symlink swapped in for it.
                tdir = os.path.join(cache, 's')
                if os.path.islink(tdir) or (os.path.exists(tdir)
                                            and not os.path.isdir(tdir)):
                    os.unlink(tdir)
                os.makedirs(tdir, mode=0o700, exist_ok=True)
                sfd = os.open(os.path.join(stage, 's'),
                              os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    dfd = os.open(tdir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                    try:
                        for _name in names:
                            # Atomic rename via dir FDs: the entry a co-located attacker
                            # cannot redirect (O_NOFOLLOW opened the real 's/' dir).
                            os.replace(_name, _name, src_dir_fd=sfd, dst_dir_fd=dfd)
                    finally:
                        os.close(dfd)
                finally:
                    os.close(sfd)
            finally:
                shutil.rmtree(stage, ignore_errors=True)
            # the same both-entries test: a tic that produced only one of them is
            # not a usable result, because _child_term may ask for either.
            if _fresh(cache):
                return cache
        except (OSError, subprocess.SubprocessError):
            pass   # tic missing / build failed -> no cached terminfo; caller uses None
    return None


def sound_file_allowed(path):
    """The resolved REAL path of `path` if it is a real file inside one of
    BELL_SOUND_DIRS (symlinks resolved), else None -- truthy exactly when allowed.
    Callers store and play the RETURNED realpath, never the original `path`:
    validating the realpath but then using the original leaves a validate-then-use
    TOCTOU -- a symlink inside an allowed dir, repointed after this check, would be
    followed to its new target at play time. Returning the resolved path closes that
    at the app layer (the AppArmor profile is the outer boundary)."""
    if not path:
        return None
    try:
        real = os.path.realpath(path)
    except (OSError, ValueError):
        # ValueError: an embedded NUL (or a lone surrogate) in a persisted/hand-edited
        # bell_sound reaches os.lstat inside realpath -- disallow it (fall back to the
        # system beep) rather than crashing the caller.
        return None
    if not os.path.isfile(real):
        return None
    if any(real == base or real.startswith(base + os.sep)
           for base in (os.path.realpath(p) for p in BELL_SOUND_DIRS)):
        return real
    return None


def _rgb(color):
    return (color.red(), color.green(), color.blue())


# pyte colour name -> ANSI_PALETTE index (base 0-7; bold promotes to the +8 bright
# variant). The bright NAMES map straight to 8-15 so a bright background (set by
# _SafeHistoryScreen from an AIXTERM SGR 100-107) renders from the bright palette
# without the bold flag pyte otherwise overloads for it.
_PYTE_COLOR = {
    'black': 0, 'red': 1, 'green': 2, 'brown': 3,
    'blue': 4, 'magenta': 5, 'cyan': 6, 'white': 7,
    'brightblack': 8, 'brightred': 9, 'brightgreen': 10, 'brightbrown': 11,
    'brightblue': 12, 'brightmagenta': 13, 'brightcyan': 14, 'brightwhite': 15,
}

# AIXTERM bright-background SGR code (100-107) -> the bright palette name above.
_BG_AIXTERM_BRIGHT = {code: 'bright' + name
                      for code, name in pyte.graphics.BG_AIXTERM.items()}
# AIXTERM bright-FOREGROUND SGR code (90-97) -> the bright palette name above. pyte
# stores 90-97 as a BASE name plus bold=True, so a bright fg would render BOLD (real
# terminals show bright, not bold: verified via DECRQSS, xterm reports 0;91m not 0;1m).
# Rewrite it exactly like the bright bg so pyte sets no phantom bold.
_FG_AIXTERM_BRIGHT = {code: 'bright' + name
                      for code, name in pyte.graphics.FG_AIXTERM.items()}
# Codes that re-select or reset the background; any AFTER a bright-bg code overrides it:
# normal/default bg (40-47/49) and reset-all (0). The 256/truecolor bg selector (48) is
# handled in select_graphic_rendition (it consumes its own colour params there).
_BG_OVERRIDE_CODES = frozenset(pyte.graphics.BG) | {0}
# Foreground analog: normal/default fg (30-37/39) and reset-all (0) override a bright fg.
# The 256/truecolor fg selector (38) is handled in select_graphic_rendition.
_FG_OVERRIDE_CODES = frozenset(pyte.graphics.FG) | {0}


def _build_tui_keys():
    """Qt.Key -> the VT byte sequence a TUI program expects. Built lazily since
    it references Qt.Key values."""
    k = Qt.Key
    return {
        k.Key_Return: b'\r', k.Key_Enter: b'\r',
        k.Key_Backspace: b'\x7f', k.Key_Tab: b'\t', k.Key_Escape: b'\x1b',
        k.Key_Up: b'\x1b[A', k.Key_Down: b'\x1b[B',
        k.Key_Right: b'\x1b[C', k.Key_Left: b'\x1b[D',
        k.Key_Home: b'\x1b[H', k.Key_End: b'\x1b[F',
        k.Key_PageUp: b'\x1b[5~', k.Key_PageDown: b'\x1b[6~',
        k.Key_Insert: b'\x1b[2~', k.Key_Delete: b'\x1b[3~',
        k.Key_F1: b'\x1bOP', k.Key_F2: b'\x1bOQ', k.Key_F3: b'\x1bOR',
        k.Key_F4: b'\x1bOS', k.Key_F5: b'\x1b[15~', k.Key_F6: b'\x1b[17~',
        k.Key_F7: b'\x1b[18~', k.Key_F8: b'\x1b[19~', k.Key_F9: b'\x1b[20~',
        k.Key_F10: b'\x1b[21~', k.Key_F11: b'\x1b[23~', k.Key_F12: b'\x1b[24~',
    }


def _build_line_edit_keys():
    """Qt.Key -> VT byte sequence for the keys line mode forwards to the shell's
    own line editor: history recall (Up/Down), intra-line movement (Left/Right/
    Home/End), forward delete, and PageUp/PageDown. Built lazily (references Qt.Key).

    Plain PageUp/PageDown go to the PROGRAM (konsole/gnome-terminal convention);
    Shift+PageUp/Down scroll the local buffer (see _scroll_key). A shell that binds
    \\e[5~/\\e[6~ (e.g. history-search-backward/forward) then reaches history from
    PageUp; Up/Down stay the default history keys regardless."""
    k = Qt.Key
    return {
        k.Key_Up: b'\x1b[A', k.Key_Down: b'\x1b[B',
        k.Key_Right: b'\x1b[C', k.Key_Left: b'\x1b[D',
        k.Key_Home: b'\x1b[H', k.Key_End: b'\x1b[F',
        k.Key_Delete: b'\x1b[3~',
        k.Key_PageUp: b'\x1b[5~', k.Key_PageDown: b'\x1b[6~',
    }


def _build_non_content_keys():
    """Qt.Key values that, at a shell prompt, only move the cursor or delete --
    they CANNOT introduce new submittable text. In TUI mode (where the line is not
    mirrored) these must NOT flag the line pending: any real content always arrives
    via a content-introducing key first (printable text, history recall, Tab
    completion), which does the flagging, so a later navigation/deletion keystroke
    need not re-flag. Flagging one of these at an EMPTY prompt would defer the
    mode-switch re-export for no reason (a no-op Backspace/Left leaving TERM stale).
    History recall (Up/Down) is deliberately ABSENT -- it recalls a command, which
    is exactly the invisible content the flag must catch. Built lazily (Qt.Key)."""
    k = Qt.Key
    return frozenset((
        k.Key_Left, k.Key_Right, k.Key_Home, k.Key_End,
        k.Key_PageUp, k.Key_PageDown, k.Key_Insert, k.Key_Delete,
        k.Key_Backspace,
        k.Key_F1, k.Key_F2, k.Key_F3, k.Key_F4, k.Key_F5, k.Key_F6,
        k.Key_F7, k.Key_F8, k.Key_F9, k.Key_F10, k.Key_F11, k.Key_F12,
    ))


class _RenderedTextView(QPlainTextEdit):
    """Shared render surface for the live terminal and the review box: font +
    ligature-off, palette theme, marking formats, the whitespace/tab dot overlays, the
    2px bar caret, the left gutter, and per-mode wrap. SecureTerminal adds pty / grid /
    OSC / live output; RevealedEditor adds the editable model. Rendering lives here ONCE
    so the two surfaces cannot drift."""

    if TYPE_CHECKING:  # pragma: no cover - never true at run time
        # PyQt types these as possibly None; a text view always has all four.
        def document(self) -> QTextDocument:
            raise NotImplementedError
        def viewport(self) -> QWidget:
            raise NotImplementedError
        def verticalScrollBar(self) -> QScrollBar:
            raise NotImplementedError
        def horizontalScrollBar(self) -> QScrollBar:
            raise NotImplementedError
        _mode: str                               # both from the subclass
        def _grid_mode(self) -> bool:
            raise NotImplementedError

    def _setup_rendered_view(self):
        """Establish the shared render state + child widgets for a fresh view. Called by a
        subclass that does NOT set them up inline (RevealedEditor); SecureTerminal builds
        the same state in its own __init__."""
        self._shot = False
        self._solid_cursor = False
        self._preview = False
        self._cursor_on = True
        self._cursor_visible = True
        self._blink_pos = None
        self._blink_timer = QTimer(self)
        self._blink_timer.timeout.connect(self._blink_cursor)
        self.setCursorWidth(0)
        self.setUndoRedoEnabled(False)
        self.setFrameStyle(0)
        self._base_point_size = BASE_POINT_SIZE
        self._zoom = 100
        self._font_family = DEFAULT_FONT_FAMILY
        self._applied_font_size = None
        self._applied_font_family = None
        self._line_fmt_cache = {}
        self._gutter = _GutterArea(self)
        self.updateRequest.connect(self._update_gutter_area)
        self._apply_font()
        self._update_gutter_width()
        self._position_gutter()

    def _apply_font(self):
        """Build the fixed-pitch font at the chosen family + zoom, with OpenType ligature
        / contextual-alternate features OFF (ligatures HIDE characters, a deception vector
        for a WYSIWYG terminal; the default family Hack ships none anyway). Returns True
        when a new font was applied, False when (size, family) was unchanged -- so a
        subclass override can gate its follow-on work (a pty winsize sync) on a real
        change."""
        size = max(1, round(self._base_point_size * self._zoom / 100.0))
        family = self._font_family or DEFAULT_FONT_FAMILY
        if size == self._applied_font_size and family == self._applied_font_family:
            return False
        self._applied_font_size = size
        self._applied_font_family = family
        font = QFont()
        font.setFamily(family)
        font.setStyleHint(QFont.StyleHint.Monospace)
        font.setFixedPitch(True)
        # Not 'rlig': those joins are required spelling, e.g. Arabic lam-alef.
        for _tag in ('liga', 'clig', 'calt', 'dlig'):
            font.setFeature(QFont.Tag(_tag), 0)
        font.setPointSize(size)
        self.setFont(font)
        # The glyph size drives the gutter width; re-reserve + reposition it (both
        # self-guard before the gutter exists, for the ctor's first _apply_font).
        self._update_gutter_width()
        self._position_gutter()
        return True

    def _marking_format(self, key):
        """QTextCharFormat for a (MARK_KEY, class, cp) marking/structural key: a
        whitespace anomaly -> the dot-paint flag only; a tab -> the arrow flag only; a
        risk-class string -> its MARKING_COLORS tint; else the default format. Carries the
        source code point (_CP_PROP) except on the two overlay-only classes (copy / hover
        treat those as ordinary space / tab). Cached in _line_fmt_cache. A non-marking key
        (None / a plain-text run) -> the default format, so a caller can map EVERY run key
        through this one seam (the review box does)."""
        if not (isinstance(key, tuple) and len(key) == 3 and key[0] == MARK_KEY):
            return QTextCharFormat()
        color = key[1]
        fmt = self._line_fmt_cache.get(key)
        if fmt is not None:
            return fmt
        if color == WS_ANOMALY:
            fmt = QTextCharFormat()
            fmt.setProperty(_WS_DOT_PROP, True)
            return _cache_bounded(self._line_fmt_cache, key, fmt)
        if color == TAB_MARK:
            fmt = QTextCharFormat()
            fmt.setProperty(_TAB_MARK_PROP, True)
            return _cache_bounded(self._line_fmt_cache, key, fmt)
        if isinstance(color, str):
            fmt = QTextCharFormat()
            spec = self.MARKING_COLORS[self._theme][color]
            fmt.setForeground(QColor(spec['fg']))
            if spec['bg'] is not None:
                fmt.setBackground(QColor(spec['bg']))
        else:
            fmt = QTextCharFormat()
        fmt.setProperty(_CP_PROP, key[2])
        return _cache_bounded(self._line_fmt_cache, key, fmt)

    def apply_theme(self, theme):
        """Set the view's Base/Text palette from the theme (unknown -> 'light'), so
        palette-reading overlays (dots, caret, gutter) draw in the theme colours, then
        re-render. SecureTerminal overrides with its richer OSC-aware version."""
        theme = theme if isinstance(theme, str) and theme in THEMES else 'light'
        base, text = THEMES[theme]
        self._theme = theme
        pal = self.palette()
        pal.setColor(QPalette.ColorRole.Base, QColor(base))
        pal.setColor(QPalette.ColorRole.Text, QColor(text))
        self.setPalette(pal)
        self._line_fmt_cache = {}
        self._rerender()

    def _visible_blocks(self):
        """Yield (block, top_y, bottom_y) for each visible block, in viewport
        coordinates."""
        block = self.firstVisibleBlock()
        offset = self.contentOffset()
        while block.isValid():
            geo = self.blockBoundingGeometry(block).translated(offset)
            top = int(geo.top())
            bottom = int(geo.bottom())
            if top > self.viewport().height():
                break
            if block.isVisible():
                yield block, top, bottom
            block = block.next()

    def _gutter_blocks(self):
        """Visible blocks in gutter/viewport coordinates (see _visible_blocks)."""
        return self._visible_blocks()

    def _fragment_prop_runs(self, block, prop):
        """(start, end) document positions of each fragment in `block` whose char format
        carries `prop` -- the CLI seam the whitespace-dot and tab-arrow overlays share."""
        it = block.begin()
        while not it.atEnd():
            frag = it.fragment()
            if frag.isValid() and frag.charFormat().property(prop):
                yield frag.position(), frag.position() + frag.length()
            it += 1

    def _ws_dot_runs(self, block):
        """(start, end) doc positions of each whitespace-anomaly run in `block`, from the
        document fragments (the _WS_DOT_PROP flag). SecureTerminal overrides to add the
        TUI grid path."""
        yield from self._fragment_prop_runs(block, _WS_DOT_PROP)

    def _cursor_anchor(self):
        """The QTextCursor the visible bar caret is drawn at: the edit caret. SecureTerminal
        overrides to pin it to the output cursor (independent of a selection)."""
        return self.textCursor()

    def _cursor_color(self):
        """The bar caret colour: the theme foreground. SecureTerminal overrides to honour
        OSC 12 / OSC 10."""
        _bg, theme_fg = THEMES.get(self._theme, THEMES['dark'])
        return QColor(theme_fg)

    def _rerender(self):
        """Re-render hook after a theme change; a subclass with retained content overrides."""

    def showEvent(self, event):
        super().showEvent(event)
        self._restart_blink()

    def focusInEvent(self, event):
        super().focusInEvent(event)          # FIRST, so hasFocus() is true when
        self._restart_blink()                # _restart_blink gates its timer start on it

    def focusOutEvent(self, event):
        # Unfocused: stop blinking and draw the cursor statically (a real terminal shows a
        # solid cursor when its window loses focus, never a blank).
        self._blink_timer.stop()
        self._cursor_on = True
        self._update_cursor_region()
        super().focusOutEvent(event)


    # Colours of a neutralized/revealed marking, by THEME then risk class: a
    # foreground tint plus an optional background BAND (bg None = no band). BOTH
    # themes give the genuinely-dangerous classes (bidi/control/invisible/
    # confusable/combining) a band, because a foreground-only tint was optically
    # swallowed by the base and vanished. Honest foreign text ('nonascii') stays a
    # subtle fg-only tint in both, so it is not mistaken for an attack. Light is the
    # shipped default, so its bands are the primary case (dark bands kept for users
    # who switch).
    MARKING_COLORS: dict[str, dict[str, dict[str, str | None]]] = {
        'light': {
            'bidi':       {'fg': '#b3261e', 'bg': '#ffb3ab'},   # red    -- reorders text (worst)
            'control':    {'fg': '#0842a0', 'bg': '#aecbff'},   # blue   -- C0 / DEL / C1 controls
            'invisible':  {'fg': '#8a5000', 'bg': '#ffcf8f'},   # amber  -- zero-width / BOM / separators
            'confusable': {'fg': '#a4113f', 'bg': '#ffb3ca'},   # rose   -- a homoglyph posing as ASCII
            'combining':  {'fg': '#5b21b6', 'bg': '#cdb0ff'},   # violet -- a stacked combining mark (Zalgo)
            'nonascii':   {'fg': '#6d28d9', 'bg': None},        # purple -- honest foreign: subtle, no band
            'whitespace': {'fg': '#9aa0a6', 'bg': None},        # faint grey -- an anomalous space (invisible fg; the WIDGET paints a dot, this entry serves the colour-only review TABLE)
            'tab':        {'fg': '#9aa0a6', 'bg': None},        # faint grey -- a tab (the WIDGET paints an arrow guide; this entry serves the colour-only review TABLE)
        },
        'dark': {
            'bidi':       {'fg': '#ff5a60', 'bg': '#5c1820'},   # red    -- reorders text (worst)
            'control':    {'fg': '#5cb0ff', 'bg': '#143a5c'},   # blue   -- C0 / DEL / C1 controls
            'invisible':  {'fg': '#ffb340', 'bg': '#4d3a0e'},   # amber  -- zero-width / BOM / separators
            'confusable': {'fg': '#ff6f9d', 'bg': '#551d35'},   # rose   -- a homoglyph posing as ASCII
            'combining':  {'fg': '#c9a3ff', 'bg': '#46306b'},   # violet -- a stacked combining mark (Zalgo)
            'nonascii':   {'fg': '#a06cff', 'bg': None},        # purple -- honest foreign: subtle, no band
            'whitespace': {'fg': '#7a7f86', 'bg': None},        # faint grey -- an anomalous space (invisible fg; the WIDGET paints a dot, this entry serves the colour-only review TABLE)
            'tab':        {'fg': '#7a7f86', 'bg': None},        # faint grey -- a tab (the WIDGET paints an arrow guide; this entry serves the colour-only review TABLE)
        },
    }

    def _sync_wrap_mode(self):
        """Pick the line-wrap mode for the current display mode, so the widget
        behaves like a real terminal: content wraps to the width, it never scrolls
        off the right edge.

        - Box / Show: each cell is ~1 column, so NoWrap -- this keeps a glyph's
          line/column STABLE across a box<->show toggle (a pixel-width wrap made a
          wide glyph jump lines on the toggle; see the ctor). The child already
          hard-wraps at self._cols, so ordinary output does not overflow; a residual
          run of wide Show-mode glyphs is left-anchored by _paint_line's home-pin
          when that keeps the caret visible (else the caret is followed).
        - Detail / Reveal: each cell expands to a wide <U+XXXX> badge that overflows
          the width the child was told, so wrap the DISPLAY to the viewport --
          otherwise the overflow is reachable only by a horizontal scroll that hides
          the start of every row. This is a SOFT (visual) wrap: it inserts no
          document newline, so copy/transcript are unchanged.
        - TUI grid: sized to fit and its Detail/Reveal cells fall back to the box, so
          it never overflows; NoWrap.
        """
        # A preview instance renders via the CLI line path even when tui=True, so it is NOT a
        # real pyte grid: treat it as non-grid here so detail/reveal overflow wraps to the
        # viewport / keeps a scrollbar instead of being clipped away unreachably. Key on the
        # preview FLAG, not screen==None -- a real TUI terminal creates its screen lazily
        # (apply_tui before _make_screen), and it IS still a grid.
        is_grid = self._grid_mode() and not getattr(self, '_preview', False)
        wrap = (not is_grid
                and self._mode in ('detail', 'reveal', 'state'))
        self.setLineWrapMode(
            QPlainTextEdit.LineWrapMode.WidgetWidth if wrap
            else QPlainTextEdit.LineWrapMode.NoWrap)
        # A TUI grid is a fixed viewport-wide canvas: a real terminal never shows a
        # horizontal scrollbar on one. The grid is sized to fit, but a Show-mode wide
        # glyph (or fractional char-advance accumulation) can render a few pixels past
        # the viewport and raise an AsNeeded bar; suppress it in grid mode -- the
        # home-pin in _place_grid_cursor keeps column 0 visible and the residual clips
        # at the right edge, exactly as a real terminal does. CLI keeps AsNeeded: a
        # genuinely long NoWrap Box/Show line there is reachable by a real scroll.
        self.setHorizontalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAlwaysOff if is_grid
            else Qt.ScrollBarPolicy.ScrollBarAsNeeded)

    # -- left gutter (per-line no-trailing-newline marker) --------------------

    def _gutter_width_px(self):
        """Width of the left annotation strip: one glyph cell plus padding. Scales with
        the font so a zoom keeps it proportionate; a constant strip means enabling it
        SIGWINCHes the child once at startup, never per notice (no flicker loop)."""
        return self.fontMetrics().horizontalAdvance('M') + 2 * _GUTTER_PAD

    def _apply_viewport_margins(self):
        """Reserve the LEFT gutter strip (the per-line no-trailing-newline marker). The
        advisory banner reserves NOTHING here -- it is a true overlay floated over the top
        of the viewport (see _position_banner / _text_area), so it never enters the viewport
        margins and cannot shrink the grid."""
        # Read defensively: __init__ calls _apply_font (hence this) before _gutter exists.
        left = self._gutter_width_px() if getattr(self, '_gutter', None) else 0
        self.setViewportMargins(left, 0, 0, 0)

    def _update_gutter_width(self, _count=0):
        """Re-reserve the gutter margin (font/zoom change, block-count change)."""
        self._apply_viewport_margins()

    def _update_gutter_area(self, rect, dy):
        """Scroll/repaint the gutter in step with the viewport (updateRequest). Wired only
        after _gutter exists, so no None-guard is needed."""
        g = self._gutter
        if dy:
            g.scroll(0, dy)
        else:
            g.update(0, rect.y(), g.width(), rect.height())
        if rect.contains(self.viewport().rect()):
            self._update_gutter_width()

    def _position_gutter(self):
        """Align the gutter strip with the viewport: same top/height, its own width,
        pinned to the content's left edge. Block y-coordinates are viewport-relative, so
        an aligned top lets the paint map them straight to gutter coordinates."""
        g = getattr(self, '_gutter', None)
        if g is None:
            return
        vp = self.viewport().geometry()
        g.setGeometry(QRect(self.contentsRect().left(), vp.top(),
                            self._gutter_width_px(), vp.height()))

    def resizeEvent(self, event):
        """Re-align the gutter strip with the viewport on every resize -- shared by
        both views, so any surface using the base gutter tracks the viewport by default
        (updateRequest only re-reserves the margin WIDTH, never the strip geometry).
        SecureTerminal extends this; RevealedEditor relies on it unchanged."""
        super().resizeEvent(event)
        self._position_gutter()

    def _block_no_newline(self, block):
        """True if `block`'s line carries the no-trailing-newline annotation, in BOTH
        render paths: a TUI grid block records it on its _GridRow; a CLI line block
        records it as a userState bit. Neither is document content, so it is unforgeable
        (a program cannot print its way into either channel) and copy-safe."""
        data = block.userData()
        if isinstance(data, _GridRow):
            return data.no_newline
        return bool(_blk_flags(block) & _BLK_NO_NEWLINE)

    def _block_redraw(self, block):
        """True if `block`'s line carries the append-only redraw-neutralized annotation
        (a \\r/\\b that would have overwritten it was dropped). CLI line mode only -- a TUI
        grid block never sets it. Unforgeable + copy-safe, like the no-newline channel."""
        if isinstance(block.userData(), _GridRow):
            return False
        return bool(_blk_flags(block) & _BLK_REDRAW)

    def _block_last_line_center(self, block, block_top):
        """Viewport y of the centre of the block's LAST visual line. A wrapped block
        (Detail/Reveal wrap to the width) spans several visual lines; the no-newline
        belongs to its FINAL row, so the glyph rides there -- not the block centre,
        which a tall wrapped block pushes far off-screen. The block is always laid out
        here (the caller reached it through blockBoundingGeometry), so lineCount >= 1."""
        line = block.layout().lineAt(block.layout().lineCount() - 1)
        return int(block_top + line.y() + line.height() / 2)

    def _paint_gutter(self, event):
        """Draw the per-line markers. Same-coloured background as the terminal keeps the
        strip unobtrusive; a muted return-arrow glyph marks each no-trailing-newline
        line, on that line's LAST visual row. Font-independent (drawn with QPainter, no
        glyph font dependency) and ASCII-only in source. QPainter clips to the widget,
        so a glyph whose row is scrolled out is harmlessly clipped. Called only from the
        gutter widget's own paintEvent, so self._gutter is always live here."""
        painter = QPainter(self._gutter)
        painter.fillRect(event.rect(), self.palette().color(QPalette.ColorRole.Base))
        fg = self.palette().color(QPalette.ColorRole.Text)
        fg.setAlpha(150)                          # muted: a note, not program output
        redraw_col = self._redraw_glyph_color()
        for block, top, _bottom in self._gutter_blocks():
            # One glyph per line; the append-only redraw marker (a security event) takes
            # precedence over no-trailing-newline on the rare line carrying both.
            if self._block_redraw(block):
                self._draw_redraw_glyph(
                    painter, self._block_last_line_center(block, top), redraw_col)
            elif self._block_no_newline(block):
                self._draw_no_newline_glyph(
                    painter, self._block_last_line_center(block, top), fg)
        painter.end()

    def _draw_no_newline_glyph(self, painter, mid, color):
        """A small return-arrow (down then left, with a head) centred vertically on the
        marked line at `mid`: the universal 'a newline belongs here' mark."""
        cx = self._gutter_width_px() // 2
        h = self.fontMetrics().height()
        a = max(2, h // 4)                         # arm half-length
        pen = QPen(color)
        pen.setWidth(max(1, h // 12))
        painter.setPen(pen)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.drawLine(cx + a, mid - a, cx + a, mid + a)     # vertical stroke down
        painter.drawLine(cx + a, mid + a, cx - a, mid + a)     # left along the base
        painter.drawLine(cx - a, mid + a, cx, mid)             # arrowhead
        painter.drawLine(cx - a, mid + a, cx, mid + 2 * a)

    def _redraw_glyph_color(self):
        """Control-risk-class tint for the append-only redraw marker (a neutralized \\r/\\b is
        a control byte). A fixed blue reads on both light and dark; this is chrome, not
        per-cell paint, so it does not go through the theme marking map."""
        c = QColor(0x4a, 0x90, 0xd9)               # control-class blue
        c.setAlpha(210)
        return c

    def _draw_redraw_glyph(self, painter, mid, color):
        """A small circular arrow (a 'redraw' loop) centred at `mid`: a program tried to
        redraw/overwrite this line and append-only neutralized it, so the line only grew."""
        cx = self._gutter_width_px() // 2
        h = self.fontMetrics().height()
        r = max(2, h // 5)
        pen = QPen(color)
        pen.setWidth(max(1, h // 12))
        painter.setPen(pen)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        # a C-shaped loop with a ~60deg gap at the upper right, and a small arrowhead at
        # the gap -- reads as a return/redraw arrow at any font size.
        painter.drawArc(cx - r, mid - r, 2 * r, 2 * r, 60 * 16, 300 * 16)
        tip_x, tip_y = cx + r, mid - r // 2
        painter.drawLine(tip_x, tip_y, tip_x - max(2, r // 2), tip_y - max(1, r // 2))
        painter.drawLine(tip_x, tip_y, tip_x + max(1, r // 3), tip_y - max(2, r // 2))

    def _block_at_gutter_y(self, y):
        """The visible block whose row contains gutter-local y, or None. Half-open [top, bottom)
        so the shared boundary pixel (block N's int(bottom) == block N+1's int(top) when the line
        height is fractional) belongs to the LOWER block, not both -- an inclusive test returned
        the upper block for that row, mis-annotating the gutter by one pixel at every boundary."""
        for block, top, bottom in self._gutter_blocks():
            if top <= y < bottom:
                return block
        return None

    def _gutter_tooltip(self, block):
        """The gutter tooltip text for `block`, or '' when the row carries no marker.
        A pure seam so the tooltip CONTENT is testable directly, without synthesizing a
        hover event and reading it back off QToolTip."""
        if block is not None and self._block_redraw(block):
            return ('Append-only: a redraw of this line was neutralized '
                    '(a program tried to overwrite it)')
        if block is not None and self._block_no_newline(block):
            return 'This line has no trailing newline'
        return ''

    def _gutter_hover(self, event):
        """Show the tooltip when the pointer is over a marked line's glyph."""
        block = self._block_at_gutter_y(event.position().toPoint().y())
        text = self._gutter_tooltip(block)
        gutter = getattr(self, '_gutter', self)
        if text:
            QToolTip.showText(event.globalPosition().toPoint(), text, gutter)
        else:
            QToolTip.hideText()


    # -- our own blinking cursor (native caret hidden; see paintEvent) ---------
    def _cursor_rect(self):
        """Viewport rectangle of the cursor: a thin vertical bar at the cursor anchor,
        the line's height (a bar never hides the glyph under it, unlike a block, and
        matches the caret shape this terminal already showed)."""
        r = self.cursorRect(self._cursor_anchor())
        return QRect(r.x(), r.y(), 2, r.height())

    def _update_cursor_region(self):
        r = self._cursor_rect()
        self.viewport().update(r.x() - 1, r.y() - 1, r.width() + 3, r.height() + 2)

    def _blink_cursor(self):
        self._cursor_on = not self._cursor_on
        self._update_cursor_region()

    def _mark_cursor_moved(self, pos):
        """Reset the cursor SOLID and (re)start its blink ONLY when the output cursor
        actually MOVED (typing / the program repositioning the caret). A render that
        redraws WITHOUT moving the cursor -- a spinner or streaming output elsewhere on
        a continuously-repainting TUI (e.g. Claude Code) -- must NOT force solid: forcing
        _cursor_on=True every frame out-paces the blink timer so the OFF half-cycle never
        shows and the cursor looks permanently solid. Leaving it alone when the position
        is unchanged lets the timer keep blinking. Also (re)starts the timer from the
        output path, which the old code only did on focus-in."""
        if pos != self._blink_pos:
            self._blink_pos = pos
            self._restart_blink()

    def _restart_blink(self):
        """Show the cursor at once and (re)start its blink -- called on every output-
        cursor placement, so a streaming/moving cursor stays solid and it blinks
        once output settles. No blink when unfocused, in shot mode, or when the
        system cursor-flash time is 0 (blinking disabled)."""
        self._cursor_on = True
        flash = _style_hints().cursorFlashTime()
        if (self.hasFocus() and flash > 0 and not self._shot
                and not self._solid_cursor):     # solid mode: always-on, never blink
            self._blink_timer.start(max(1, flash // 2))
        else:
            self._blink_timer.stop()
        self._update_cursor_region()

    def hideEvent(self, event):
        # A hidden widget (a background tab, or one being closed) must not keep a
        # blink timer alive: its timeout would repaint a viewport that may be mid-
        # teardown. showEvent restarts it when the tab is shown again.
        self._blink_timer.stop()
        super().hideEvent(event)

    def paintEvent(self, event):
        super().paintEvent(event)
        # Faint dots over whitespace-anomaly cells, BEFORE the caret's shot/blink guards:
        # unlike the blinking caret, the dots are a rendering feature and must appear in a
        # deterministic screenshot too. The document holds real spaces, so the dots never
        # reach copy/transcript.
        if self.isVisible():
            self._paint_ws_dots()
            self._paint_tab_marks()
        # Our own terminal cursor, drawn over the text. It blinks independent of any
        # selection (the native caret, which we hid, does not). Suppressed for a
        # deterministic screenshot (shot mode), on a non-interactive preview surface,
        # when the widget is not visible (a queued paint into teardown), and while a
        # TUI program has hidden the cursor (DECTCEM).
        # Shot mode hides the blinking caret for determinism -- but a SOLID caret is
        # deterministic (fixed position, always on), so draw it even in a shot.
        if ((self._shot and not self._solid_cursor) or self._preview
                or not self._cursor_visible or not self.isVisible()):
            return
        if self.hasFocus() and not self._cursor_on:
            return                          # blink OFF half-cycle (never true in solid mode)
        painter = QPainter(self.viewport())
        painter.fillRect(self._cursor_rect(), self._cursor_color())
        painter.end()

    def _ws_dot_rects(self):
        """Viewport cell rectangles of every visible whitespace-anomaly cell, one per
        flagged column. cursorRect maps a document position to the viewport, so this is
        correct under scroll and soft-wrap alike. Both render paths: the CLI flowing document
        and the TUI grid (interior-only there, so grid padding is never flagged)."""
        doc = self.document()
        cur = QTextCursor(doc)
        cell_w = max(2, self.fontMetrics().horizontalAdvance(' '))
        # _gutter_blocks yields only visible blocks, and the QPainter clips to the
        # viewport, so an off-edge dot needs no explicit bounds check here.
        for block, _top, _bottom in self._gutter_blocks():
            for a, b in self._ws_dot_runs(block):
                for pos in range(a, b):
                    cur.setPosition(pos)
                    r = self.cursorRect(cur)
                    yield QRect(r.x(), r.y(), cell_w, r.height())

    def _paint_ws_dots(self):
        """Draw a faint centred dot over each whitespace-anomaly cell. Display-only: the
        cells are real spaces in the document, so the marker never enters copy / transcript
        / toPlainText -- only the on-screen look changes, in every display mode."""
        rects = list(self._ws_dot_rects())
        if not rects:
            return
        color = self.palette().color(QPalette.ColorRole.Text)
        color.setAlpha(90)                        # faint: a hint, not program ink
        painter = QPainter(self.viewport())
        painter.setPen(color)
        painter.setFont(self.font())
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        align = int(Qt.AlignmentFlag.AlignCenter)
        for rect in rects:
            painter.drawText(rect, align, _WS_DOT_GLYPH)
        painter.end()

    def _tab_mark_runs(self, block):
        """(start,end) doc positions of each tab run in `block` -- the _TAB_MARK_PROP flag on the
        char format. CLI (line) mode only: the TUI grid has no '\\t' char (pyte expands tabs), so a
        _GridRow block yields nothing here."""
        yield from self._fragment_prop_runs(block, _TAB_MARK_PROP)

    def _tab_mark_rects(self):
        """Viewport rect of each visible tab, spanning its RENDERED width -- a tab advances to the
        next tab stop, so the span is cursorRect(pos)..cursorRect(pos+1), not one cell."""
        doc = self.document()
        cur = QTextCursor(doc)
        fallback = max(2, self.fontMetrics().horizontalAdvance(' '))
        for block, _top, _bottom in self._gutter_blocks():
            for a, b in self._tab_mark_runs(block):
                for pos in range(a, b):
                    cur.setPosition(pos)
                    r0 = self.cursorRect(cur)
                    cur.setPosition(pos + 1)
                    r1 = self.cursorRect(cur)
                    w = (r1.x() - r0.x()) if (r1.y() == r0.y() and r1.x() > r0.x()) else fallback
                    yield QRect(r0.x(), r0.y(), w, r0.height())

    def _paint_tab_marks(self):
        """Draw a faint arrow guide over each tab, spanning its width. Display-only: the document
        holds a real '\\t', so the marker never enters copy / transcript / toPlainText -- only the
        on-screen look changes, in every display mode (CLI line rendering)."""
        rects = list(self._tab_mark_rects())
        if not rects:
            return
        color = self.palette().color(QPalette.ColorRole.Text)
        color.setAlpha(90)                        # faint: a hint, not program ink
        painter = QPainter(self.viewport())
        painter.setPen(color)
        painter.setFont(self.font())
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        align = int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        for rect in rects:
            painter.drawText(rect, align, _TAB_MARK_GLYPH)
        painter.end()


class SecureTerminal(_RenderedTextView):
    # emitted when the child shell exits, so the window can close its tab
    shell_exited = pyqtSignal()
    # Ctrl+wheel over the widget asks the window to zoom by +1/-1 step
    zoom_step = pyqtSignal(int)
    # Ctrl+PageUp/Down asks the window to switch tabs; Ctrl+Shift+PageUp/Down to
    # move the current tab. Handled at the widget because it owns the keyboard.
    tab_step = pyqtSignal(int)
    tab_move = pyqtSignal(int)
    # An advisory from the terminal itself (e.g. "turn on TUI mode"). Emitted, NOT
    # injected into the document: injected text is unfaithful -- it could be
    # selected and copied into a transcript as if a program printed it.
    advise_signal = pyqtSignal(str)
    # The alternate screen was entered or left (a full-screen program took over the
    # visible screen, or gave it back). The window reflects it in the security indicator
    # so the user can see the containment state changed. Emitted only on a real transition.
    alt_screen_changed = pyqtSignal()
    # The freeze (paused-view) state toggled -- the window updates the Freeze button + banner.
    freeze_changed = pyqtSignal()
    # A pasted text needs review before it may reach the shell: (raw, countdown
    # seconds). The window shows the in-window review bar; the paste is held and
    # input suspended until dispatch_pending_paste resolves it. resolved fires when
    # the choice is made (send or reject), so the window can hide the bar.
    paste_review_requested = pyqtSignal(str, int)
    paste_review_resolved = pyqtSignal()
    # As paste_review_requested, but for text leaving via COPY (the same review bar
    # and preview, configured separately). (raw text, countdown seconds).
    copy_review_requested = pyqtSignal(str, int)
    # Risky text (unicode / control / multi-line) crossed the boundary UNREVIEWED
    # because the user set review to 'never': the content is NOT stripped (that would
    # break deliberately pasting/copying real unicode), but the window lights a red
    # risk lamp so the unreviewed crossing is visible rather than silent.
    unreviewed_risk = pyqtSignal()
    # a program emitted an OSC escape (window title, clipboard, hyperlink, ...)
    # while in line mode, where it is stripped for safety. Carries the FEATURE KEY
    # (see OSC_FEATURES; 'osc_other' for an unrecognized code) so the window can
    # notice each TYPE at most once per tab, PLUS the numeric OSC CODE so an
    # 'osc_other' notice can name the exact escape ('OSC <n>'); the code is -1 only
    # when unknowable (an over-cap OSC whose truncated head was dropped).
    osc_used = pyqtSignal(str, int)
    # an unterminated / over-long string sequence (OSC/DCS/...) has silently
    # suppressed a lot of CLI-mode output (the escape_limit threshold). The
    # suppression is NOT lifted (no escape byte is rendered); the window shows a
    # one-time notice so a frozen-looking terminal is explained, not mysterious.
    escape_suppressed = pyqtSignal()
    # a program set the title / sent a notification (only when allowed)
    title_changed = pyqtSignal(str)
    notified = pyqtSignal(str)
    # a program reported its working directory via OSC 7 (only when osc_cwd is on)
    cwd_changed = pyqtSignal(str)
    # a bell fired with the 'tray' channel enabled; the window shows a passive
    # system-tray popup (the terminal has no tray icon of its own). Carries a label.
    bell_tray = pyqtSignal(str)
    # a bell fired with the 'tab' channel enabled; the window marks this tab (a
    # trusted glyph on the tab bar, cleared when the tab is focused). Carries no
    # program text -- the marker is our own chrome, not a reflected title.
    bell_tab = pyqtSignal()
    # output arrived on this tab; the window marks it (a calm static glyph) while it is
    # a BACKGROUND tab, so "which tab produced output while I was elsewhere" is visible;
    # cleared when the tab is focused. Fires per output chunk (the mark is idempotent).
    activity = pyqtSignal()
    # a program in this tab asked to READ the clipboard (OSC 52 query) and the tab
    # has not yet decided; the window asks the user ONCE PER TAB (see osc_clipboard_read).
    clipboard_read_requested = pyqtSignal()

    def __init__(self, parent=None, command=None, tui=False, history='',
                 preview=False, cwd=None, mode='detail', colors=False,
                 markings=True, line_editing='full', show_command=False,
                 theme='light', cg_path=None, initial_grid=None,
                 solid_cursor=None):
        super().__init__(parent)
        # Deterministic screenshot mode (SECURE_TERMINAL_SHOT=1, a startup capture
        # MODE -- never a persisted per-tab setting): hide the caret and render the
        # document SYNCHRONOUSLY, so a capture of unchanged content is byte-identical
        # run to run (the comparison shots jitter otherwise -- an async paint race
        # lands the prompt +/-1 row, plus the blinking caret). Gates ONLY the
        # shot-mode branches below; the normal render path and every security
        # guarantee are unchanged when it is off.
        self._shot = os.environ.get('SECURE_TERMINAL_SHOT') == '1'
        # Draw our OWN cursor (see paintEvent) instead of Qt's native caret: the
        # native caret STOPS blinking whenever the text cursor holds a selection, so
        # selecting text froze the prompt caret (konsole keeps it blinking). Ours is
        # anchored to the OUTPUT cursor (where typed input goes), independent of any
        # selection, and blinks on its own timer. Hide the native caret unconditionally
        # so there is never a second one; shot mode additionally suppresses OURS
        # (paintEvent) so a capture stays byte-identical.
        self.setCursorWidth(0)
        # Solid-cursor mode (--solid-cursor / SECURE_TERMINAL_SOLID_CURSOR=1): draw the caret
        # ALWAYS-ON and NON-BLINKING, and draw it in shot mode too. A blinking caret is
        # non-deterministic (a screenshot grabs a random blink phase), which is why the shot
        # path hides it; a SOLID caret sits at a fixed position and renders byte-identically, so
        # a capture can show a typing indicator without losing determinism. The ctor arg wins
        # (tests); otherwise the process-wide env set from the CLI flag. Still yields to a TUI
        # program's DECTCEM hide and to the non-interactive preview surface.
        self._solid_cursor = (bool(solid_cursor) if solid_cursor is not None
                              else os.environ.get('SECURE_TERMINAL_SOLID_CURSOR') == '1')
        self._cursor_on = True         # blink phase: True = drawn this half-cycle
        self._cursor_visible = True    # a TUI program can hide it (DECTCEM); CLI always shows
        self._blink_pos = None         # doc position the blink last reset SOLID at (cursor move)
        self._blink_timer = QTimer(self)
        self._blink_timer.timeout.connect(self._blink_cursor)
        # Optional live transcript file: when SECURE_TERMINAL_TRANSCRIPT_FILE names a path,
        # this tab's transcript is written there whenever output SETTLES, kept current. A
        # generic, mode-agnostic configuration -- set it on the command line
        # (SECURE_TERMINAL_TRANSCRIPT_FILE=/path secure-terminal ...) to keep a live plain
        # transcript on disk. A capture harness uses it to VERIFY a shot rendered its
        # payload -- a screenshot alone cannot tell an empty terminal from a full one, the
        # window chrome paints either way. Off (None) unless the path is set.
        self._transcript_file = os.environ.get('SECURE_TERMINAL_TRANSCRIPT_FILE') or None
        if self._transcript_file:
            # Debounce the write to the TRAILING EDGE of an output burst: a busy stream fires
            # _on_readable continuously, and serialising the whole (capped) document on every
            # read is O(reads x document). Coalesce to one write when output pauses -- which is
            # also AFTER the (possibly debounced) render, so the file reflects the painted frame.
            self._transcript_timer = QTimer(self)
            self._transcript_timer.setSingleShot(True)
            self._transcript_timer.setInterval(30)     # > the 16ms render debounce
            self._transcript_timer.timeout.connect(self._write_transcript_file)
        # working directory to start the shell in (restored session tab); None ->
        # inherit the app's cwd.
        self._cwd = cwd if isinstance(cwd, str) and cwd else None
        # Per-tab cgroup v2 path (from resource_isolation.create_tab); None when
        # isolation is unavailable. Every spawned child (and restart_as_shell's
        # replacement) writes its own pid into this cgroup so a fork bomb or memory
        # runaway is bounded to THIS tab. Owned by the window: created before the tab,
        # removed on close. Fail-open -- None means the tab runs unlimited.
        self._cg_path = cg_path
        # A preview instance renders text through the SAME pipeline (risk-class
        # colouring, the inspect popup, the contrast guard, theme and font) but runs
        # NO child: it spawns no pty and accepts no keyboard input, so the paste
        # review can show the terminal's real rendering without a shell behind it.
        self._preview = bool(preview)
        # A pasted text, or a selection being copied out, held awaiting the user's
        # review choice (see insertFromMimeData / copy). Only one review is active
        # at a time; while active, terminal input is suspended.
        self._pending_paste = None
        self._pending_copy = None
        # The ASCII 'stripped'-action form of the held copy, captured cp-aware at review
        # time alongside _pending_copy (the unicode/preview form): the two differ only in
        # Show mode, where a synthetic BOX collapses to '_' for the strip but stays its
        # glyph for the unicode opt-in (see _export_selection_fragment).
        self._pending_copy_strip = None
        self._review_active = False
        self.setUndoRedoEnabled(False)
        # Line-wrap is per display mode (_sync_wrap_mode, set once _mode/_tui are
        # known below); NoWrap is the pre-render default. Box/Show stay NoWrap so a
        # glyph keeps its line/column across a box<->show toggle (a pixel-width wrap
        # made a wide CJK/emoji glyph, ~1.7 char advances vs a box's ~1, jump lines
        # on the toggle). Detail/Reveal expand each cell to a wide <U+XXXX> badge and
        # wrap to the width instead -- a real terminal has no horizontal scroll, and
        # an auto-scroll to reach that overflow would hide the start of every row.
        self.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        # A residual Box/Show line of wide glyphs can still exceed the width (it is
        # left NoWrap for cross-mode stability), so keep the horizontal scrollbar
        # available-as-needed for MANUAL inspection of that overflow -- never as an
        # auto-follow (see _paint_line's home-pin) and never for Detail/Reveal, which
        # wrap. It stays hidden for ordinary output (the child hard-wraps at
        # self._cols; the TUI grid is sized to fit).
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self.setFrameStyle(0)

        self._base_point_size = BASE_POINT_SIZE
        self._zoom = 100
        self._font_family = DEFAULT_FONT_FAMILY
        # Last font actually applied (size, family) -- lets _apply_font skip a
        # redundant re-apply (e.g. the trailing zoom-debounce fire at an unchanged
        # size). None so the first _apply_font always runs.
        self._applied_font_size = None
        self._applied_font_family = None
        self._apply_font(sync=False)

        # Render the (restored) history ONCE in the final theme: setting it before
        # apply_theme keeps the CTOR's own apply_theme idempotent, and the saved
        # scrollback below is coloured for this theme with no post-hoc re-render
        # (mirrors the mode/colours/markings ctor kwargs -- #78 render-once).
        # isinstance guard: THEMES is a dict, so `theme in THEMES` on a non-hashable
        # (list/dict) would raise instead of falling back -- crash-safe at the sink, like
        # the mode kwarg (DISPLAY_MODES is a tuple, safe for any type).
        # FREEZE state, set BEFORE apply_theme (which now consults self._frozen): while True the
        # live view is PAUSED -- paint (stage 2) suppressed while the pty read (stage 1) keeps
        # feeding pyte/_raw, so the frame holds still for inspection. `_frozen_state` is the snapshot
        # dump_state serves while frozen; `_frozen_screen` is the STABLE grid copy the frozen badge
        # render reads (never the live screen, which keeps advancing) so a re-render while frozen
        # shows the FROZEN frame, never leaks newer content, and dump-tab matches dump-state.
        self._frozen = False
        self._frozen_state = None
        self._frozen_screen = None
        # Stable copy of the LAST-PAINTED grid frame. A dump taken while a later render is
        # deferred (an active selection) reads this so its grid rows and its promoted-document
        # scrollback come from ONE frame -- see _render_tui / _collect_state.
        self._painted_screen = None
        self._theme = theme if isinstance(theme, str) and theme in THEMES else 'light'
        self.apply_theme(self._theme)

        # display mode for non-ASCII output, and an incremental UTF-8 decoder so
        # a multi-byte character split across two os.read() chunks still decodes.
        # Set from the ctor (a restored tab passes its saved mode) BEFORE any
        # history is rendered below, so restored scrollback is drawn ONCE in its
        # final mode -- never first in the default then re-rendered (the flicker +
        # scrollbar jumps of restoring into the wrong mode).
        self._mode = mode if mode in DISPLAY_MODES else 'detail'
        self._decoder = codecs.getincrementaldecoder('utf-8')('replace')
        # Retain the raw decoded output (line mode) so a display-mode change can
        # re-render the WHOLE buffer, not just new output. Bounded so a flood
        # cannot grow it without limit; the oldest output is dropped first.
        self._raw = ''
        self._RAW_MAX = 1_000_000
        # Bound a single paste before the GUI-thread paste pipeline (paste_findings,
        # paste_is_multiline, sanitize_paste) scans it per character: an unbounded
        # clipboard (a webpage / clipboard manager that set tens of MB, `cat huge |
        # clipboard`) would otherwise freeze EVERY tab for seconds. 2M chars is far
        # above any human paste (~0.4s worst case) yet keeps the freeze sub-second; a
        # bulk transfer belongs in a file, not a paste. Mirrors the render path's
        # _RAW_MAX cap. Oversized pastes are truncated with an advisory (below).
        self._PASTE_MAX = 2_000_000
        self._preview_truncated = False   # render_preview capped a huge paste's render
        # cap alternate-screen enter/leave snapshots per read (anti-DoS: a flood of
        # alternating ?1049h/?1049l would otherwise deepcopy the screen thousands of
        # times); a real full-screen program toggles it at most a handful of times.
        self._ALT_TRANSITIONS_MAX = 200
        # A mode toggle only re-renders this much of the most-recent raw output,
        # not the whole buffer: rendering the full scrollback (and reveal expands
        # each byte to an 8-char <U+XXXX>) froze the UI on a flood. This tail is
        # far more than a screenful, so what you can see is always re-rendered.
        self._RERENDER_TAIL = 131072
        # A width-change reflow (full=True) replays the WHOLE retained _raw at the new
        # column count. In an expanding mode (detail/reveal, 8-99x per char) the full
        # 1M-source _raw could render to tens of millions of chars in one blocking
        # GUI-thread call -- a whole-app freeze on an ordinary resize (maximize, panel
        # toggle, monitor change). Bound that single synchronous render by RENDER length
        # (render_bounded_tail), keeping the most recent scrollback. A one-shot debounced
        # resize can afford ~4M rendered chars; far below the ~99M unbounded worst case,
        # and >= a realistic detail scrollback (1M ASCII source == 1M render, fully kept).
        self._REFLOW_RENDER_MAX = 4_000_000
        # Max bytes per pty os.read -- AND the size the reflow / mode-toggle replay
        # re-chunks the retained buffer into, so a one-shot replay feeds the line
        # renderer in the SAME pieces the live reader does. feed_line_edits' anti-flood
        # work budget is per-CALL: coupled on purpose, because a replay chunked
        # differently from the live read would exhaust that budget on early cursor pads
        # and then SKIP later CSI-K erases, resurrecting cleared text on a resize.
        self._PTY_READ_MAX = 65536

        # optional ANSI colours (off by default); SGR parser state. Also set from
        # the ctor before the history render, for the same render-once reason.
        self._colors = bool(colors)
        self._markings = bool(markings)   # colour the box / badge by risk class
        # Line-editing level -- full / read-safe / append-only (see the `line_editing` entry
        # in 30_defaults.conf). Set from the ctor before the history render, for the same
        # render-once reason as colours -- and, unlike an apply_line_editing() call after
        # construction, in time for the fork, so the child gets the matching terminfo entry.
        self._line_editing = line_editing if line_editing in LINE_EDITING_MODES else 'full'
        self._sgr_reset()

        # Scrollback limit in lines. Default to a bounded window (like every
        # mainstream terminal) so an endless flood cannot grow the document
        # without bound; a config/apply_scrollback of 0 restores unlimited.
        self._scrollback = 10000
        self.setMaximumBlockCount(self._scrollback)
        # A single logical line is hard-wrapped past this many characters, so a
        # newline-free flood cannot build one pathologically long block (the
        # QPlainTextEdit layout of which is quadratic).
        self._MAX_LINE = 8192
        # Autowrap width: the number of columns we report to the child via the
        # winsize, so output hard-wraps at exactly the width the shell/program
        # formats to. Without this, a shell that pads to the width and relies on
        # the terminal wrapping (zsh's PROMPT_SP / PROMPT_EOL_MARK end-of-line
        # marker) collapses its marker and the next prompt onto one logical line,
        # showing spurious trailing lines after a file with no final newline.
        # Updated by _set_winsize; falls back to _MAX_LINE until first sized.
        self._cols = 0
        self.launch_command = None        # set by the window that launched a command here
        # Rows we report to the child (winsize height). Kept so a mouse report can
        # clamp its row to the child's actual screen, symmetric with _cols -- a click
        # in the sub-row strip below the last row must not name a row past the grid.
        self._rows = 0

        # seconds the paste-warning "Allow" button stays disabled.
        self._paste_delay = 3
        self._paste_warn = 'unicode'   # always | unicode (default) | never
        self._copy_warn = 'unicode'    # always | unicode (default) | never

        # TUI mode: interpret escapes through a pyte screen so full-screen
        # programs (ssh, vim, htop, tmux) work. Off by default; the strict, no-parser
        # line mode above is the safe default.
        self._tui = bool(tui)
        if self._tui:
            # a TUI screen is fixed; no scrollback scrollbar (see apply_tui)
            self.setVerticalScrollBarPolicy(
                Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        # _mode and _tui are now known: pick the per-mode wrap before any history
        # render, so restored scrollback is drawn once under the final wrap mode.
        self._sync_wrap_mode()
        # Normalize an empty command ('' / [] -- e.g. `-e ''`) to None: _argv_for_command
        # substitutes a login shell for it, so it IS a bare-prompt login-shell tab. Every
        # login-shell-vs-program check below is `self._command is None`, and the panic
        # button's "never kill a bare shell" guard is one of them -- leaving _command as ''
        # (falsy but not None) would let terminate_foreground SIGKILL an idle shell.
        self._command = command if command else None
        # The launch command this tab last RAN, kept after restart_as_shell drops it to a login
        # shell (self._command -> None): the tooltip shows it as "... (exited)", and
        # relaunch_command re-runs it in place when --if-absent re-opens the same tab. None until a
        # launched program actually exits.
        self._exited_command = None
        self._command_malformed = False   # set by _start: a malformed/whitespace command
        self._command_exec_failed = False  # set by _start: the -e program could not exec
        self._spawn_exe = None             # set by _start: /proc exe of the spawned child (an
        #                                    unforgeable baseline: detect an `exec`-replaced shell)
        self._spawn_starttime = None       # set by _start: /proc/<pid>/stat starttime baseline
        #                                    (identify THIS child across a freed+reused pid)
        self._screen = None
        self._stream = None
        self._fmt_cache = {}
        # Memoized _grid_space_is_visible verdict, keyed by the cell SGR identity that
        # drives the painted background (fg, bg, bold, reverse). A full-history rebuild
        # scans every space cell (rows are space-padded); recomputing the format +
        # luminance compare per cell dominates a ~2000-line scrollback redraw. Cleared
        # wherever _fmt_cache is (theme / mode / marking / colour change).
        self._space_vis_cache = {}
        # sgr-format cache for the grid, plus a codepoint-keyed cache of the
        # risk-class marking format a neutralized grid cell wears (see
        # _grid_cell_format), so the TUI grid names WHY a byte was boxed, exactly
        # as the CLI box mode does.
        self._grid_mark_cache = {}
        # TUI grid view state: the pyte history rows already rendered as permanent
        # scrollback, held BY REFERENCE (not by id()) so an evicted row's id cannot
        # be recycled for a new row and make it look already-rendered (which would
        # drop it); plus how many blocks the live grid occupies at the bottom of
        # the document. Lets each frame re-render only the grid.
        self._top_rows = []
        self._grid_rows = 0
        # Per-row incremental grid model: the row objects (by id) currently
        # rendered as the live grid's blocks, and the (text, format) runs each
        # one rendered to. A frame re-renders only the rows whose runs changed
        # and keeps every unchanged block, so a full-viewport truecolour board
        # (every cell a distinct colour, so runs never coalesce) is not rewritten
        # cell-by-cell each PTY read. The runs ARE the signature, so any theme /
        # mode / marking / colour change makes them differ and forces a correct
        # re-render -- a stale cell can never survive a format change.
        self._grid_row_ids = []
        self._grid_row_sig = []
        # Cross-frame render cache: id(pyte row) -> _RowRuns. _grid_row_runs is a per-cell
        # Unicode classification pass, the dominant render cost, and most rows of a frame
        # only moved (a scroll) or were rewritten with the same text. See _cached_row_runs;
        # cleared wherever the format caches are.
        self._row_sig_cache = {}
        # Repaints each grid block's cached formats from its _GridRow on relayout
        # (a non-grid line-mode block carries none and is left as inserted).
        self._grid_hl = _GridHighlighter(self.document())
        self._grid_seeded = False     # has this TUI screen been seeded from _raw
        # snapshot of the primary pyte screen (buffer, history, cursor) saved as a
        # full-screen program takes the alternate screen, and restored on exit --
        # pyte has no separate alt buffer, so without this the program's clear/draw
        # would destroy the primary screen and pollute the scrollback.
        self._alt_saved = None
        # Margins ride WITH the alt snapshot: pyte shares one Screen (no alt buffer), so a
        # DECSTBM region an alt program SETS and leaves behind would persist on the primary
        # and permanently disable the margins==None scrollback-preserving shrink. _alt_leave
        # restores this. The protection is restore-on-LEAVE: alt ENTRY deliberately KEEPS the
        # primary region (a real terminal's smcup carries no region reset), never clears it.
        self._alt_saved_margins = None
        self._alt_saved_unrendered: Any = None   # its unrendered_rows and evicted rows
        # Entry-time grid size, so _alt_leave can reconcile the restored primary to a size
        # the window CHANGED during the alt session (the snapshot below is at ENTRY size).
        self._alt_saved_size = None
        # 'Save Transcript' scrollback (Option B): the alt screen is NOT scrollback, so
        # the primary transcript text is frozen at alt entry (returned while the program
        # runs, instead of the ephemeral grid), and each finished full-screen session
        # leaves ONE final-frame snapshot appended as a bounded record. Both are captured
        # by a READ-ONLY document walk (no render), so they are safe in the feed path.
        self._alt_primary_text = ''
        self._alt_exit_snapshots = []

        # OSC features a program may reach OUT of the grid with (title, notify,
        # clipboard, hyperlink, palette, cwd, iTerm2). Each is honored ONLY when
        # the user enabled it AND only in TUI mode (line mode strips all escapes).
        # Off by default -- every one is a spoofing/exfiltration surface.
        self._osc = {key: False for key, *_rest in OSC_FEATURES}
        # Bell (BEL, 0x07): a set of independent notification channels (audible /
        # visual / tray). Empty = silent, the safe default -- BEL from untrusted
        # output is a nuisance/attention-grab surface. Rate-limited so a program
        # spamming BEL cannot machine-gun it. An optional sound file replaces the
        # system beep for the audible channel (restricted to allowed folders).
        self._bell_channels = set()
        self._bell_sound = ''
        self._sound_effect = None
        self._last_bell = 0.0
        # OSC 52 clipboard-READ decision for THIS tab (ask once per tab): None =
        # not yet asked, 'pending' = the dialog is open, True/False = the user's
        # answer. Rate-limited so a granted tab cannot be flood-exfiltrated.
        self._clipboard_read = None
        # global "always allow clipboard read" default (from settings): auto-answers
        # a tab that has made no explicit decision. An explicit per-tab decision
        # (True/False) always wins over this global default.
        self._clipboard_read_always = False
        self._last_clip_read = 0.0
        self._clip_write_times = []   # OSC 52 write monotonic timestamps (flood detection)
        self._clip_flood_advised = False   # the flood notice fires once per tab
        self._clip_read_times = []    # OSC 52 read-consent prompt timestamps (flood detection)
        self._clip_read_flood_advised = False   # the read-flood notice fires once per tab
        self._seeding = False         # True while replaying _raw into pyte (no bell)
        self._last_title = ''
        self._reported_cwd = ''       # OSC 7 working directory, when osc_cwd is on
        # OSC 4/10/11/12 palette overrides (when osc_colors is on): 'fg'/'bg'/
        # 'cursor' -> hex, and int index -> hex for the 16-colour set.
        self._osc_palette = {}
        # persistent output cursor for line mode (see _paint_line)
        self._out_cursor = None
        # the current (editable) line held as LOGICAL cells (source_char, sgr_key)
        # plus a logical cursor column, so the shell's cursor/erase ops act on
        # characters, not on a reveal badge's multi-column rendering.
        self._line_cells = []
        self._line_col = 0
        self._line_redraw = False      # append-only: neutralized redraw pending on the current line
        self._cr_pending = False       # append-only: bare \r held on the read boundary (\r\n detect)
        self._line_fmt_cache = {}     # sgr_key -> QTextCharFormat (line mode)
        # show the "this program wants TUI mode" advisory at most once per
        # full-screen program, so one that redraws every second does not spam it.
        self._tui_hint_shown = False
        # note a whole-screen clear / reset that line mode drops, at most once per
        # tab, so a `clear` / Ctrl+L / `reset` that did nothing is explained.
        self._clear_notice_shown = False
        # True while a full-screen program holds the alternate screen buffer. The
        # pyte screen is then kept fed in the background even in line mode, so
        # flipping to TUI mode shows the program's current frame instantly (no
        # restart). Maintained from the output stream (alt-screen enter/leave).
        self._alt_screen = False
        self._alt_owner_pgrp = None   # fg pgrp that entered alt from output (liveness on exit)
        self._alt_owner_start = None  # its leader start-time, to tell it from a pgid-reuse
        self._wheel_accum = 0         # accumulated wheel delta for alt-screen scroll
        # The set of mouse DEC modes the child has enabled (1000/1002/1003 tracking,
        # 1004 focus, 1006 SGR), tracked off the output stream. When it requests
        # tracking + SGR, the mouse/wheel handlers REPORT to it (konsole/xterm
        # parity); Shift is the local override. See wheelEvent / mousePressEvent.
        self._mouse_modes = set()
        self._mouse_scan_carry = ''   # incomplete escape carried across a read split
        self._bracket_had_fg = False  # last-seen fg-program state while DEC 2004 was set
        # (fg_pgrp, /proc exe) of the program that armed DEC 2004, captured on the bit's
        # rising edge; None when 2004 is off. An in-place exec keeps the pgid (no fg
        # transition clears 2004), but the pgid leader's exe flips -- so a mismatch here at
        # paste time means a successor that never armed bracketed paste, and the paste is
        # force-reviewed rather than trusted as bracketed (_bracketed_paste_active).
        self._bracket_owner = None
        self._wheel_accum_x = 0       # horizontal wheel delta (vertical: _wheel_accum)
        self._mouse_report_btns = set()  # Qt buttons whose reported press awaits release
        self._mouse_report_cell = None  # last cell reported for motion (coalesce 1003)
        # True while the grid view is rendering the alternate screen ALONE (grid
        # only, no scrollback above it). Lets _render_tui clear the carried-in
        # scrollback exactly once when a full-screen program takes the alt screen,
        # so its bottom row (e.g. tmux's status bar) is not pushed below the
        # viewport and no spurious scrollbar appears.
        self._alt_view = False
        # True only for the duration of _alt_enter's transient snapshot render: forces the
        # vertical scrollbar OFF so that render cannot flicker the bar (and thus the child
        # winsize) -- see _alt_enter and _apply_vscroll_policy.
        self._alt_snapshotting = False
        # TUI auto-follow intent: pin the view to the newest output ONLY while the user is at
        # the very bottom. A per-frame value-vs-maximum test (with a 2-line tolerance) mistook a
        # 1-2 line wheel scroll for "still at bottom" and yanked the view back every frame (the
        # reported scroll flicker). This sticky flag is cleared the instant the user scrolls up
        # and restored when they return to the bottom; _programmatic_scroll suppresses the signal
        # handler while _render_tui does its OWN follow/rebuild writes, so only genuine user
        # scrolling changes the intent.
        self._tui_follow = True
        self._programmatic_scroll = False
        self.verticalScrollBar().valueChanged.connect(self._on_scroll_value)
        # Left gutter: per-line annotation strip (no-trailing-newline marker). Repaint
        # it on updateRequest (content/scroll). Its width is a FIXED font-based strip
        # (unlike a line-number area it does not grow with line count), so it is set here
        # and only re-reserved on a font/zoom change (_apply_font) -- NOT per block, which
        # would call setViewportMargins on every output line for no width change.
        self._gutter = _GutterArea(self)
        self.updateRequest.connect(self._update_gutter_area)
        self._update_gutter_width()
        self._position_gutter()
        # True while the user is dragging a text selection. The TUI grid is rebuilt
        # (_delete_grid + _append_grid) every ~16ms frame; doing that under an active
        # selection re-anchors it and drags it to the document bottom (the reported
        # "selects to the bottom" bug). While a selection is active the rebuild is frozen,
        # exactly as a traditional terminal holds the view still while you select.
        self._mouse_selecting = False
        # Multi-click selection: our own click counter (Qt only exposes single/double),
        # so a triple-click can select a whole line. _select_mode drives drag-extend --
        # a drag after a double/triple click snaps to whole words/lines, not characters.
        self._click_count = 0
        self._last_click_ts = 0.0
        self._last_click_pos = None
        self._select_mode = 'char'    # 'char' | 'word' | 'line'
        self._sel_anchor = None       # (start, end) live QTextCursors the drag extends from
        # QTextCursor at the last plain (no-shift) left click. A later Shift+click extends
        # the selection FROM here (konsole parity), not from the text cursor -- which the
        # render pins to the output cursor at the document bottom, so Qt's default extend
        # ran to the bottom (the "shift+click selects to the bottom" bug). A QTextCursor
        # (not a bare int position) so the document auto-tracks it as scrollback trims/inserts
        # move the content; a FULL rebuild (_reset_grid_view clears the document) drops it back
        # to None so a Shift+click there starts fresh rather than from a stale offset. None
        # until the first plain click; the caret itself still snaps back to the output cursor.
        self._shift_click_anchor = None
        self._grid_shown = False      # is the fixed pyte grid currently on screen
        # Local caret echoes (^C, ^\) awaiting possible de-duplication against the
        # shell's own echo: [(text, deadline_monotonic), ...]. See _echo_caret.
        self._pending_caret = []
        # An escape sequence split across two os.read() chunks: its incomplete tail
        # is held here and prepended to the next chunk, so a split OSC/CSI never
        # leaks its remainder as literal text (see feed_chunk_carry).
        self._esc_carry = ''
        # When an over-long string sequence (OSC/DCS/Sixel/APC) outgrows the carry
        # cap, this holds its introducer byte and the feed discards bytes until the
        # terminator, so a huge chunk-split escape is stripped in O(1) memory.
        self._esc_drop = ''
        # Characters swallowed so far in the current discard run (a long unterminated
        # string sequence). Watched against self._escape_limit to fire a one-time
        # notice; the suppression itself is never lifted.
        self._esc_dropped = 0
        self._esc_notified = False   # the suppression notice fired for this run
        # Characters an unterminated string sequence may silently suppress before a
        # one-time notice (0 = never notify). Output stays suppressed regardless.
        # Set from the escape_limit config.
        self._escape_limit = 4096
        # TUI OSC action path: bytes of an incomplete trailing OSC held from the
        # previous read, so an enabled OSC (clipboard/notify/...) split across PTY
        # reads is still acted on. Bounded a little above the clipboard cap.
        self._osc_carry = b''
        self._OSC_CARRY_MAX = _OSC_CLIP_MAX + 4096
        # notice-path OSC reassembly: _notice_osc is fed the RAW read bytes in BOTH modes
        # and reassembles a split OSC through the SAME _osc_split helper the enforcement
        # path uses, so a split introducer / split OSC-52 '?' can neither evade nor
        # misclassify the advisory. Independent of _osc_carry (both consume the stream),
        # bounded by the same cap.
        self._notice_carry = b''
        # emitted whenever a program uses an OSC escape while in pure CLI mode,
        # where it is stripped; the window de-duplicates to a once-per-tab notice
        # (it knows the setting, so the terminal must not consume the state itself).
        # mirror of the current typed input line, kept so _line_pending() knows the
        # prompt still holds unfinished text a CR-terminated re-export must not submit.
        self._line_buffer = ''
        # set when history recall / cursor editing desyncs _line_buffer from the
        # real shell line, so _line_pending() must assume the prompt holds a line it
        # cannot see. See keyPressEvent (line-edit keys) and _line_pending.
        self._line_dirty = False
        # HELD lines 2..N of a reviewed non-bracketed multi-line paste. Line 1 is
        # delivered; the rest are held here (NEVER typed ahead) and inserted one at a
        # time by an explicit paste gesture, only while no foreground program owns the
        # tty -- so a line reviewed for this shell can never reach a program a prior
        # line launched (sudo -i, ssh, a pager). See _dispatch_paste /
        # _insert_next_staged. Empty except while such a paste is mid-delivery.
        self._staged_paste = []
        # a mode change wanted to re-export TERM but the prompt held a pending
        # line, so the CR-terminated re-export would have submitted it. Held here
        # until the line is clear again. See _reexport_term / _flush_reexport.
        self._reexport_pending = False
        self._render_timer = QTimer(self)
        self._render_timer.setSingleShot(True)
        # PreciseTimer: the default CoarseTimer rounds a 16ms interval UP (up to
        # ~5% slop, and it aligns fires to coarse ticks), directly padding the
        # keypress->echo->paint latency. The interactive echo path rides this
        # timer, so a precise 16ms is felt as snappier typing.
        self._render_timer.setTimerType(Qt.TimerType.PreciseTimer)
        self._render_timer.timeout.connect(self._render_tui)
        # CLI line-mode paint debounce: the model (_line_cells) is fed every read
        # for correctness, but the document REBUILD (_paint_line) is coalesced to
        # ~60fps by this single-shot timer, mirroring the grid path's _render_timer.
        # Completed lines finished between paints are held here and flushed together.
        # _flush_paint() is called synchronously wherever the document must be
        # current (teardown, and any transcript/copy/save getter).
        self._paint_timer = QTimer(self)
        self._paint_timer.setSingleShot(True)
        self._paint_timer.setTimerType(Qt.TimerType.PreciseTimer)  # see _render_timer
        self._paint_timer.timeout.connect(self._flush_paint)
        self._paint_pending = []          # completed cell-lines awaiting a paint
        self._paint_pending_wraps = []    # parallel autowrap flags
        self._paint_dirty = False         # a feed changed the line since last paint
        # synchronized output (DECSET 2026): while True, hold the paint (pyte is
        # still fed) so a frame is shown whole. Watchdog bounds an unclosed update.
        self._sync_update = False
        self._sync_scan_carry = ''    # tail kept so a split ?2026 marker is seen
        self._alt_scan_carry = ''     # tail kept so a split alt-screen marker is seen (CLI state)
        self._alt_feed_carry = b''    # tail held so a split alt-screen marker is not fed mid-split (TUI)
        self._sync_timer = QTimer(self)
        self._sync_timer.setSingleShot(True)
        self._sync_timer.timeout.connect(self._end_sync_update)
        # Foreground-tab render gating. Only the visible tab repaints. A hidden tab still
        # feeds its pyte model on EVERY read, but rebuilding a document nobody sees would
        # let N background TUIs pin the one GIL-bound render thread, so its grid render is
        # deferred until something needs the document (see _schedule_render). Hidden CLI
        # paints, which only append, are coalesced at _HIDDEN_RENDER_MS. The window sets
        # this per tab on switch (set_render_active); a tab becoming foreground repaints
        # its latest frame at once.
        self._render_active = True
        self._HIDDEN_RENDER_MS = 500
        self._render_deferred = False     # the model is ahead of the document
        # Coalesce a burst of zoom steps into ONE font apply (see apply_zoom).
        self._zoom_timer = QTimer(self)
        self._zoom_timer.setSingleShot(True)
        self._zoom_timer.timeout.connect(self._apply_font)
        self._zoom_debounce_ms = 40
        # Debounced reflow of retained LINE output when a resize changes the column
        # count: re-wrap an old long line at the new width instead of horizontal-scroll.
        self._reflow_timer = QTimer(self)
        self._reflow_timer.setSingleShot(True)
        self._reflow_timer.timeout.connect(self._reflow)
        # Grace before a SIGTERM'd foreground group is SIGKILLed (see _terminate_pgrp). The
        # timer is created there, parented to self, and stopped in shutdown().
        self._SURVIVOR_GRACE_MS = 2000
        self._survivor_timer = None

        # restored scrollback from a previous session, shown as history above
        # the fresh shell (line mode; a TUI tab repaints over it on first draw).
        if history:
            restored = history if history.endswith('\n') else history + '\n'
            # bound the retained raw as for live output, so entering TUI does not
            # replay a huge restored scrollback (up to the 100k-line setting)
            # synchronously through pyte on the first switch.
            # cut at an escape boundary: a raw slice can start mid-sequence, and
            # the headless remainder then renders as literal escape garbage.
            self._raw = tail_from_escape_boundary(restored, self._RAW_MAX)
            # Seed the document from the CAPPED _raw, not the full restored text: the
            # save side caps by line COUNT only (session.cap_text), so a heavy tab can
            # persist more than _RAW_MAX chars. Appending the full restored would show
            # more than _raw can reproduce, and the first _rerender / width reflow
            # (which rebuilds from _raw) would then silently drop the excess. For the
            # common case (restored <= _RAW_MAX) _raw == restored, so this is identical.
            self._append(self._raw)

        self._notifier = None
        self._fd = None
        self._pid = None
        # Deferred spawn: the fork+exec waits for the widget's first real geometry so the
        # PTY is sized to the FINAL grid before the child renders (see _spawn_child /
        # resizeEvent). A test passes initial_grid to spawn eagerly at a known grid.
        self._spawn_pending = False
        self._spawn_command = None
        if self._preview:
            # No child, no keyboard: a read-only rendering surface only.
            self.setReadOnly(True)
            return
        # Launch banner: a tab LAUNCHED with an explicit command (-e / -- PROGRAM
        # via the window's launch/new-command-tab paths, which pass show_command)
        # records what it ran, so scrollback shows the original command a bare
        # prompt would not echo. Seeded like restored history -- onto _raw (so a
        # later CLI<->TUI switch replays it) and the live line document -- ABOVE the
        # program's output. A bare-shell tab (command None) gets none, so ordinary
        # interactive use is unchanged. (A full-screen program's alt screen hides it
        # while running; it reappears on the primary screen when that program exits.)
        if command is not None and show_command:
            banner = '[secure-terminal] running: %s\r\n' % _command_display(command)
            self._raw += banner
            self._cap_raw()
            self._append(banner)
        # Defer the fork+exec until the widget has real geometry, then size the PTY to the
        # final grid BEFORE the child exec's (see _spawn_child) -- so the shell draws its
        # first prompt at the final width and there is never a corrective startup SIGWINCH
        # (the duplicate-prompt race; st/VTE/xterm/kitty all size before the child renders).
        # A test passes initial_grid=(cols, rows) to spawn eagerly at a known grid (the
        # suite reads a live child before any show); production spawns on the first
        # resizeEvent/showEvent.
        self._spawn_command = command
        self._spawn_pending = True
        if initial_grid is not None:
            self._spawn_child(grid=initial_grid)

    def render_preview(self, text, mode='detail', markings=True):
        """Render `text` as a static, read-only preview in the chosen display mode,
        replacing any previous content. Reuses the live rendering pipeline, so the
        preview carries the same risk-class colouring and the same click-to-inspect
        popup as the terminal itself. Preview instances only."""
        self.clear()
        # Bound the RENDERED preview size, not just the source length. `detail` mode
        # expands every non-ASCII / control character into a verbose <U+XXXX NAME>
        # badge (~8-99x), so a source-length cap alone would still let a multi-MB
        # unicode paste build a huge Qt document and freeze the mandatory review (one
        # million Cyrillic characters -> a ~32M-character document). render_cap_prefix
        # keeps the longest HEAD prefix (line 1 -- what auto-runs first -- is the
        # review priority) whose DETAIL render fits _RAW_MAX; detail is the widest
        # mode, so the prefix stays bounded even if a later apply_mode re-renders it.
        # split_trailing_escape drops a partial escape left at the cut. DISPLAY-only:
        # this is the review MIRROR (sole caller), never the delivery path (which
        # sends the full text) -- ReviewBar.show_review flags the truncation, so a
        # partial preview never silently understates what will cross.
        capped, _carry = split_trailing_escape(render_cap_prefix(text, self._RAW_MAX))
        self._preview_truncated = len(capped) < len(text)
        # Retain the (capped) text as the raw source (not ''), so a later apply_mode /
        # apply_markings / apply_colors re-renders the preview instead of blanking it,
        # and reset the per-line state (cursor + SGR) so a previous preview's
        # unfinished formatting cannot bleed into this one.
        self._raw = capped
        self._out_cursor = None
        self._line_cells = []
        self._line_col = 0
        self._line_redraw = False
        self._cr_pending = False
        self._line_fmt_cache = {}
        self._sgr_reset()
        self._mode = mode if mode in DISPLAY_MODES else 'detail'
        self._markings = bool(markings)
        self._sync_wrap_mode()            # preview feeds the line path directly
        self._feed_line(capped)

    # -- appearance: theme + zoom ---------------------------------------------
    def apply_theme(self, theme):
        # Unknown theme -> the app default 'light', matching the constructor (theme=
        # 'light' + its identical fallback). The old 'dark' here meant a bad name gave
        # a DIFFERENT theme depending on whether it arrived at construction or via a
        # later apply (a corrupt session, a settings dialog forwarding an unknown name).
        # isinstance: THEMES is a dict, so `theme in THEMES` on a non-hashable would raise
        # instead of falling back (crash-safe at the sink, like the DISPLAY_MODES tuple).
        theme = theme if isinstance(theme, str) and theme in THEMES else 'light'
        changed = theme != getattr(self, '_theme', None)
        base, text = THEMES[theme]
        self._theme = theme
        pal = self.palette()
        pal.setColor(QPalette.ColorRole.Base, QColor(base))
        pal.setColor(QPalette.ColorRole.Text, QColor(text))
        self.setPalette(pal)
        self._fmt_cache = {}          # theme changes the resolved cell colours
        self._space_vis_cache = {}    # and the space-visibility verdict (theme/OSC bg)
        self._line_fmt_cache = {}     # and the line-mode SGR format cache
        self._grid_mark_cache = {}    # and the grid risk-class marking formats
        self._row_sig_cache = {}      # so cached grid rows re-render in the new theme
        if self._frozen:
            # FROZEN: never blank the paused view (a bare _render_tui is suppressed while frozen,
            # leaving the just-reset doc empty). Re-badge the frozen snapshot in the new theme for
            # an expanding grid; other frozen views keep their document (theme applies on unfreeze).
            self._repaint_frozen()
        elif self._grid_mode() and self._screen is not None:
            # Repaint the grid (it owns the screen). Rebuild the WHOLE view, not just the
            # live tail: rows already promoted into permanent scrollback keep the format
            # baked in at promotion time and a cache clear does not touch them, so a bare
            # _render_tui() would leave scrollback in the OLD theme. Mirror the markings
            # path (_rerender's grid branch). Guarded on _screen: a tui tab whose screen is
            # not made yet (a preview, or pre-first-show) would else _reset_grid_view() (clear
            # the doc) and _render_tui() no-op on the None screen, WIPING the seeded content;
            # fall through to the CLI replay below, which rebuilds it from _raw.
            self._reset_grid_view()
            self._render_tui()
        elif changed and getattr(self, '_paint_timer', None) is not None:
            # CLI (line) view: existing markings hold the OLD theme's colours in
            # their stored QTextCharFormats -- clearing the caches does not touch a
            # format already in the document. Replay the retained output so they are
            # rebuilt in the new theme (mirrors apply_mode / apply_colors). Only on a
            # REAL change: an idempotent re-apply (the restore path sets the current
            # theme) must not re-render, or restore draws the scrollback twice (#78).
            # Guarded: apply_theme also runs in __init__ before the line model exists.
            self._rerender()

    def _apply_font(self, sync=True):
        """Build the font via the shared base (fixed-pitch, ligatures off), then -- on a
        real (size, family) change -- push the new glyph size through to the pty winsize
        (the terminal-only half the base does not do)."""
        if not super()._apply_font():
            # Nothing changed: the base deduped (the leading-edge zoom debounce applies
            # once; the trailing same-size fire no-ops here instead of relayout + redraw).
            return
        if sync:
            # Push the new glyph size through to the pty winsize, exactly as
            # resizeEvent does for a viewport resize: a zoom changes how many
            # cols/rows fit even though the widget itself did not resize, and the
            # child must be told or it keeps formatting to the old size.
            if self.tui_active() or (self._alt_screen and self._screen is not None):
                self._sync_tui_size()          # TUI / held alt-screen: resize the pyte grid
            else:
                # CLI line mode: _sync_tui_size no-ops (no _screen), so update the
                # winsize directly. Without this a zoom left the shell formatting to
                # the OLD column count, overflowing the narrower viewport -- right-
                # truncated text with no wrap and a horizontal caret-follow jump
                # (the reported zoom truncation bug).
                self._set_winsize(*self._grid_size())
            if self._grid_mode():
                self._render_timer.start(16)   # repaint at the new glyph size

    @staticmethod
    def _clamp_int(value, lo, hi, default):
        """int(value) clamped to [lo, hi], or `default` when it is not a usable
        integer. This is the "crash-safe at the SINK" contract the apply_* setters
        rely on: int() raises for several unusable inputs, ALL caught here so no
        setter ever propagates the crash -- ValueError for a >4300-digit string
        (Python 3.11 sys.int_info.default_max_str_digits) or a non-numeric string,
        TypeError for a non-string non-number, and OverflowError for a non-finite
        float (int(float('inf')), reachable as JSON `Infinity` in a config/session/
        IPC value). Each raises BEFORE any clamp runs. A caller trusting the sink (a
        ctl/IPC entry, a hand-edited session, a config field) must never crash the
        widget; an unparseable value carries no magnitude, so keep the current
        setting rather than raise."""
        try:
            n = int(value)
        except (ValueError, TypeError, OverflowError):
            return default
        return max(lo, min(n, hi))

    def apply_zoom(self, percent):
        self._zoom = self._clamp_int(percent, 10, 1000, self._zoom)
        # Leading-edge debounce. Each apply is a full setFont relayout + a pyte
        # resize whose SIGWINCH makes the child (a TUI) repaint its whole frame, so
        # applying on every Ctrl+wheel / key-repeat notch churns the screen (the
        # reported zoom flicker). Apply the FIRST notch at once (a single zoom stays
        # instant), then coalesce the rest of a fast burst into one final apply when
        # it settles. A zero debounce applies every call synchronously.
        if self._zoom_debounce_ms <= 0 or not self._zoom_timer.isActive():
            self._apply_font()
        if self._zoom_debounce_ms > 0:
            self._zoom_timer.start(self._zoom_debounce_ms)

    def set_font_family(self, family):
        self._font_family = (family or '').strip() or DEFAULT_FONT_FAMILY
        self._apply_font()

    def current_font_family(self):
        return self._font_family

    def set_font_size(self, points):
        """Set the BASE font point size (the zoom then scales it). Clamped to a
        sane range so a stored/typed value cannot make the glyph unreadable."""
        self._base_point_size = self._clamp_int(points, FONT_SIZE_MIN, FONT_SIZE_MAX,
                                                self._base_point_size)
        self._apply_font()

    def current_font_size(self):
        return self._base_point_size

    def current_zoom(self):
        return self._zoom

    def current_theme(self):
        return self._theme

    def apply_mode(self, mode):
        """Set the display mode for non-ASCII output and re-render the existing
        buffer under it -- a mode change affects the whole scrollback, not only
        new output, so toggling box/show/reveal re-reads what is already there."""
        if mode not in DISPLAY_MODES or mode == self._mode:
            return
        self._mode = mode
        # Auto-freeze: an EXPANDING badge mode (reveal/detail/state) cannot render inline in a live
        # TUI grid, so freezing the frame is the only way to show its badges. Box/Show fit the grid,
        # render live. CLI never auto-freezes (badges expand inline there). Switching mode overrides
        # a manual freeze. set_frozen re-renders, so return after it drives the paint. A PREVIEW is a
        # static render (no live view to pause, no screen), so it never freezes -- it re-renders
        # from _raw below; freezing it would suppress that repaint and blank the pane.
        if self._grid_mode() and not self._preview:
            want = mode in EXPANDING_MODES
            if want != self._frozen:
                self.set_frozen(want)
                return
        self._rerender()

    def frozen(self):
        return self._frozen

    def set_frozen(self, on):
        """Freeze/unfreeze the live VIEW (a general debugging control, any mode, TUI or CLI). While
        frozen the paint is suppressed but the pty read keeps advancing the model (see _render_tui /
        _flush_paint). On freeze, snapshot the current frame for inspection (dump_state serves it)
        and, for an expanding mode in TUI, paint the badge snapshot once. On unfreeze, catch up."""
        # A PREVIEW is a static render (no live view, no screen): freezing it is meaningless and
        # would suppress its _raw re-render. Never freeze one -- defends every caller path.
        if self._preview:
            return
        on = bool(on)
        if on == self._frozen:
            return
        if on:
            # Snapshot the frame BEFORE flipping _frozen: _collect_state()'s _force_current_frame
            # -> _flush_paint must run UNsuppressed so already-read (paint-pending) output lands in
            # the snapshot -- else a line read just before Freeze is dropped from it forever.
            self._frozen_state = self._collect_state() if self._screen is not None else None
            self._frozen_screen = (self._snapshot_grid()
                                   if self._grid_mode() and self._screen is not None else None)
            self._frozen = True
            # Expanding grid mode: paint the frozen badge snapshot now (a badge cannot fit a live
            # cell). box/show TUI: the last live grid frame stays. CLI: the document already shows
            # the frozen frame; new output buffers into the model/_raw but is not painted.
            if self._frozen_screen is not None and self._mode in EXPANDING_MODES:
                self._reset_grid_view()
                self._render_frozen()
        else:
            self._frozen = False
            self._frozen_state = None
            self._frozen_screen = None
            # A resize was SUPPRESSED while frozen (resizeEvent early-returned), so the pyte
            # screen / pty winsize can be stale vs the current widget size. Reconcile it now --
            # mirroring resizeEvent's own branching -- then rebuild to the current frame.
            if self.tui_active() or (self._alt_screen and self._screen is not None):
                if self._grid_mode():
                    # Restore the live-GRID scroll/wrap policy BEFORE _sync_tui_size. A frozen
                    # expanding doc may have shown a vertical scrollbar (_render_frozen), narrowing
                    # the viewport; _sync_tui_size reads the viewport to size the pyte grid, so a
                    # still-narrowed width would resize the screen (SIGWINCH + pyte clears the alt
                    # screen) for nothing -- blanking a program that ignores SIGWINCH. The VERTICAL
                    # policy (width-affecting) goes first: either call can trigger a synchronous
                    # resizeEvent -> _sync_tui_size, and _sync_wrap_mode's horizontal-bar change
                    # would else fire that sizing while the vertical bar still narrows the viewport.
                    # GRID-ONLY (_grid_mode, NOT this branch's alt-lingering case): the frozen
                    # scrollbar is a grid artifact, and a CLI tab with a lingering _alt_screen must
                    # not run _apply_vscroll_policy -- it reads _alt_screen/_grid_rows via
                    # _grid_fixed_canvas and would pin the bar AlwaysOff, which CLI _rerender never
                    # undoes. _rerender re-applies both for the grid.
                    self._apply_vscroll_policy()
                    self._sync_wrap_mode()
                self._sync_tui_size()
            else:
                new_cols, new_rows = self._grid_size()
                if (new_cols, new_rows) != (self._cols, self._rows):
                    self._set_winsize(new_cols, new_rows)
            self._rerender(full=True)      # rebuild to the CURRENT frame (grid catch-up or CLI _raw)
        self.freeze_changed.emit()

    def _snapshot_grid(self):
        """A lightweight, STABLE snapshot of the VISIBLE pyte grid plus the scalar VT state a
        state dump reads. A shallow copy of each row (cells are immutable and replaced on write,
        never mutated in place -- keeping the defaultdict so a sparse column still yields a default
        cell) and copies of the mutable `mode`/`tabstops`; every other field is immutable, so a
        reference is stable. Two readers: the frozen badge render (buffer/lines/columns only) and
        `_collect_state`, which serves this as the coherent LAST-PAINTED frame for a dump taken
        while a selection defers the live render. Exposes the same attribute surface
        state_dump.collect reads off a live pyte Screen, so it is a drop-in for it."""
        screen = self._screen
        assert screen is not None       # only reached with a live screen (freeze / paint choke points)
        cur = screen.cursor
        return types.SimpleNamespace(
            lines=screen.lines, columns=screen.columns,
            buffer={y: copy.copy(screen.buffer[y]) for y in range(screen.lines)},
            cursor=types.SimpleNamespace(x=cur.x, y=cur.y, hidden=cur.hidden, attrs=cur.attrs),
            mode=set(screen.mode), margins=screen.margins, charset=screen.charset,
            g0_charset=screen.g0_charset, g1_charset=screen.g1_charset,
            tabstops=copy.deepcopy(screen.tabstops), default_char=screen.default_char)

    def _repaint_frozen(self):
        """Re-render the FROZEN frame after a setting change while frozen -- and NEVER blank the
        view. Only an expanding grid frame can be re-badged (from the snapshot); every other frozen
        view keeps its already-painted document (the changed setting takes effect on unfreeze)."""
        if self._frozen_screen is not None and self._mode in EXPANDING_MODES:
            self._reset_grid_view()
            self._render_frozen()

    def _cap_raw(self):
        """Bound the retained raw output, cutting at an escape BOUNDARY. A plain
        tail slice can land inside a sequence; the remainder then has no
        introducer, so the line renderer prints it as literal text and pyte
        mis-parses it when the grid is seeded -- the cap would itself leak an
        escape."""
        if len(self._raw) > self._RAW_MAX:
            self._raw = tail_from_escape_boundary(self._raw, self._RAW_MAX)

    def _reflow(self):
        """Debounced width-change re-render for LINE (CLI) mode: replay the retained _raw
        through _feed_line so a long line re-wraps to the new self._cols (see resizeEvent's
        line-mode branch).

        GRID/TUI mode is deliberately NOT reflowed on resize. A grid tab often runs a live
        foreground program (claude / tmux / vim -- alt-screen OR a non-alt full-canvas TUI)
        that owns the screen and repaints on the SIGWINCH from the resized winsize; rebuilding
        the pyte grid underneath it interleaves the rebuilt frame with the program's ongoing
        cursor-addressed output and CORRUPTS the buffer (two frames merged, borders bleeding).
        So a grid resize only re-syncs the winsize (_sync_tui_size); pyte does not reflow
        history.top, matching a no-reflow terminal (xterm). The row.wrapped flag + _grid_text
        logical-line join are still used by the keep-screen exit bake (restart_as_shell), which
        runs only when a -- PROGRAM has EXITED (no live program to corrupt)."""
        self._rerender(full=True)

    def _rerender(self, full=False):
        """Re-display existing output under the current display mode. While a
        full-screen program owns the grid the pyte screen is simply repainted;
        otherwise (CLI, or TUI at a shell prompt) the retained raw output is
        replayed through the render pipeline from a clean document.

        full=True replays the ENTIRE retained _raw (bounded at _RAW_MAX), used by the
        debounced width-reflow so a resize never DROPS older scrollback; the default
        keeps only the _RERENDER_TAIL for hot mode/colour toggles that cannot afford
        re-expanding megabytes of scrollback."""
        # A re-render follows a mode / grid change: repick the per-mode wrap first,
        # so the rebuilt document lays out under the correct wrap (Detail/Reveal wrap
        # to the width; Box/Show and the grid do not).
        self._sync_wrap_mode()
        # Drop the format caches: a re-render follows a mode / colour / marking change,
        # any of which alters how a cell is formatted (the structural-glyph contrast
        # bypass is Show-only), yet the caches are keyed by source codepoint + SGR, not
        # by that state. Stale would let a Show-mode structural bypass persist into a
        # strict mode and hide a neutralized placeholder.
        self._fmt_cache = {}
        self._space_vis_cache = {}
        self._grid_mark_cache = {}
        self._line_fmt_cache = {}
        self._row_sig_cache = {}   # mode/marking/colour change re-renders every grid row
        # A debounced CLI paint must NOT survive the reset: its stale pending lines
        # would be replayed on top of the freshly-rebuilt document (duplicating
        # completed output), or painted over a TUI grid by the still-armed timer.
        # Drop the pending paint before any document/line-model reset, both paths.
        self._paint_timer.stop()
        self._paint_pending = []
        self._paint_pending_wraps = []
        self._paint_dirty = False
        if self._frozen:
            # FROZEN: the view is paused. The live paint (_render_tui / _flush_paint) is suppressed,
            # so the normal clear-and-replay below would blank the document. Instead re-render the
            # FROZEN frame in the (possibly new) setting without blanking: an expanding grid frame is
            # re-badged from the snapshot; every other frozen view keeps its document (the setting
            # takes effect on unfreeze, which calls _rerender(full=True) after clearing _frozen).
            self._repaint_frozen()
            return
        if self._grid_mode() and self._screen is not None:
            # A theme / markings / colour toggle changes how EVERY cell formats, but a bare
            # _render_tui() reconciles only the LIVE grid -- rows already promoted into
            # permanent scrollback keep the format baked in at promotion time and never
            # repaint (the CLI branch below rebuilds from _raw for exactly this reason).
            # Reset the grid view so the whole retained grid + history is rebuilt under the
            # new format, bounded by pyte's own history cap (as apply_scrollback is).
            # Guarded on _screen: a tui tab with no screen yet (a preview, or pre-first-show)
            # would else clear the doc and _render_tui() no-op on the None screen, wiping the
            # seeded content; fall through to the CLI replay below, which rebuilds it from _raw.
            self._reset_grid_view()
            self._render_tui()
            return
        self.clear()
        # The document was just cleared and is about to be replayed from _raw, so a shift-click
        # anchor into the OLD content now points at unrelated text (a QTextCursor left by clear()
        # drifts to the end during the replay) -- drop it, exactly as _reset_grid_view does for
        # the grid path, so a Shift+click after a mode toggle / reflow starts fresh not at the bottom.
        self._shift_click_anchor = None
        self._out_cursor = None
        self._line_cells = []
        self._line_col = 0
        self._line_redraw = False
        self._cr_pending = False
        self._sgr_reset()                 # replay SGR colours from a clean slate
        if self._raw:
            # Live output is uncapped, so a mode toggle after a flood replays only the
            # recent tail -- re-rendering (and reveal-expanding) megabytes of scrollback
            # would freeze the UI. A PREVIEW's _raw is already render-capped by
            # render_cap_prefix (bounded, kept from the HEAD), so it replays in FULL:
            # the tail limit would show the END, hiding the line 1 the review keeps.
            # A width REFLOW (full=True) replays in full in a NON-expanding mode (Box/
            # Show/CLI, 1x: 1M source ~= 1M render, affordable) so no older scrollback is
            # dropped on resize. In an EXPANDING mode (detail/reveal, 8-99x per char) the
            # full replay would render up to ~99M chars in one blocking GUI-thread call, so
            # bound it by RENDER length (render_bounded_tail keeps the most recent
            # scrollback -- what the _scrollback-block-capped document shows anyway).
            if self._preview:
                _src = self._raw                  # already render-capped from the HEAD
            elif full and self._mode in ('detail', 'reveal', 'state'):
                _src = render_bounded_tail(self._raw, self._REFLOW_RENDER_MAX)
            elif full:
                _src = self._raw
            else:
                _src = tail_from_escape_boundary(self._raw, self._RERENDER_TAIL)
            # Replay in the SAME <=_PTY_READ_MAX pieces the live reader delivers, through the
            # SAME feed_chunk_carry escape handler, so each feed_line_edits call gets its OWN
            # per-call anti-flood work budget. A single whole-buffer feed would spend that
            # budget on early cursor pads then SKIP later CSI-K erases -- cleared text (a
            # secret) would reappear on a reflow / mode-toggle, diverging from the live path
            # that had erased it. feed_chunk_carry (NOT split_trailing_escape, whose cap drops
            # an over-cap incomplete escape and leaks its body as text) carries an escape
            # split across a piece edge and switches to an O(1) discard state past the cap, so
            # an unterminated/over-long escape retained UNSTRIPPED in _raw (the TUI-mode store)
            # never leaks on a CLI re-render. Local carry state -- never self._esc_carry (the
            # live-ingest state). Paint deferred, flushed once so the rebuild is one repaint.
            _carry, _drop, _dropped = '', '', 0
            while _src:
                _chunk, _src = _src[:self._PTY_READ_MAX], _src[self._PTY_READ_MAX:]
                _text, _carry, _drop, _dropped = feed_chunk_carry(_chunk, _carry, _drop, _dropped)
                self._feed_line(_text, defer=True)
            if _carry:
                # Flush a still-incomplete trailing escape (feed_line_edits strips the dangling
                # introducer, as the child-exit path does); '' when nothing is held or it was
                # discarded over-cap.
                self._feed_line(_carry, defer=True)
            self._flush_paint()

    def current_mode(self):
        return self._mode

    def apply_scrollback(self, lines):
        """Limit retained scrollback to `lines` blocks (0 = unlimited)."""
        # setMaximumBlockCount takes a C int, so a value beyond int32 (a hand-edited
        # session, a /scrollback <huge> command, or a ctl request) raises OverflowError
        # here. Clamp the upper bound at the SINK so every caller is crash-safe in one
        # spot, not per-caller.
        lines = self._clamp_int(lines, 0, 2147483647, self._scrollback)
        # No change: the cap is already this value, so setMaximumBlockCount would
        # prune nothing and the grid model stays in sync -- there is nothing to
        # rebuild. This is the COMMON path: _apply_global re-applies the SAME
        # scrollback on EVERY global-settings change (theme, font, zoom, ...), and
        # the rebuild below reconstructs the TUI scrollback from pyte's bounded
        # history, so an unconditional rebuild here erased every promoted row above
        # pyte's history cap on any unrelated setting change.
        if lines == self._scrollback:
            return
        before = self.blockCount()
        self._scrollback = lines
        self.setMaximumBlockCount(lines)
        # Only a cap REDUCTION that actually prunes leading blocks desyncs the
        # incremental grid model (grid_rows / row ids / sigs / scrollback tracking)
        # from the surviving document -- a stale grid_rows would make the next
        # _delete_grid compute a wrong (or negative) start and wipe the document,
        # and _place_grid_cursor a wrong grid top. Rebuild the grid view from the
        # live pyte state ONLY then. A raise (or 0 = unlimited) prunes nothing, so
        # the model stays in sync and the document -- including promoted scrollback
        # above pyte's cap -- must be preserved untouched.
        # NB: the rebuild reconstructs scrollback from pyte's bounded history, so a
        # reduction still cannot retain document rows older than that cap.
        if self._frozen:
            # FROZEN: a bare _render_tui is suppressed, so resetting the grid would blank the
            # paused view. Re-badge the frozen snapshot (expanding grid) or leave the document.
            self._repaint_frozen()
        elif (self._grid_mode() and self._screen is not None
                and self.blockCount() < before):
            self._reset_grid_view()
            self._render_tui()

    def current_scrollback(self):
        return self._scrollback

    def apply_paste_delay(self, seconds):
        # Clamp the int32 upper bound at the SINK so every caller (/paste-delay command,
        # config, ctl, restore) is safe in one spot, as apply_scrollback does. _paste_delay
        # reaches the paste-review gate on a pyqtSignal(str, int) C int, where an out-of-int32
        # value WRAPS (does not raise) to a negative -- review.py floors it to 0, which SKIPS
        # the countdown and enables the paste buttons at once, defeating the paste_delay gate.
        # The /paste-delay command gate is isascii()+isdigit() with no magnitude bound.
        self._paste_delay = self._clamp_int(seconds, 0, 2147483647, self._paste_delay)

    def current_paste_delay(self):
        return self._paste_delay

    def apply_escape_limit(self, limit):
        # Only the notice THRESHOLD; changing it cannot alter what is on screen, so
        # no _rerender. Suppression is unaffected -- this only tunes when the
        # one-time "output suppressed" notice fires. Clamp the int32 upper bound at the
        # SINK too, completing the setter class (apply_scrollback/apply_paste_delay): a
        # value beyond int32 cannot silently over/underflow a downstream C int here.
        self._escape_limit = self._clamp_int(limit, 0, 2147483647, self._escape_limit)

    def current_escape_limit(self):
        return self._escape_limit

    def apply_paste_warn(self, mode):
        self._paste_warn = mode if mode in ('always', 'unicode', 'never') else 'unicode'

    def current_paste_warn(self):
        return self._paste_warn

    def apply_copy_warn(self, mode):
        self._copy_warn = mode if mode in ('always', 'unicode', 'never') else 'unicode'

    def current_copy_warn(self):
        return self._copy_warn

    # -- TUI mode -------------------------------------------------------------
    def apply_tui(self, enabled):
        """Switch between CLI (line) and TUI (grid) mode. The rendering changes over
        the SAME running shell -- history is kept, nothing restarts. In addition,
        when the shell is at a prompt its TERM is re-exported to match the new mode
        (CLI -> restricted `secure-terminal`, so a program lists completions instead
        of drawing an in-place menu line mode cannot show; TUI -> xterm-256color, so
        full-screen programs work). The shell re-reads terminfo live, so no restart
        and no lost shell state.

        If a program (or a nested shell) is running it OWNS the terminal, so the
        re-export cannot reach the shell -- sending it would type `export TERM=...`
        into that program. So the switch is REFUSED with a clear message. Returns
        True if the mode changed (or was already set), False if it was refused."""
        enabled = bool(enabled)
        if enabled == self._tui:
            return True
        # Refuse only for the default login shell running a foreground child: the
        # re-export below would type `export TERM=...` into that child. A `-- PROGRAM`
        # tab (self._command set) skips the re-export entirely, so its switch is a
        # safe rendering-only change even though has_foreground_program() is True.
        if (not self._preview and self._pid is not None
                and self._command is None and self.has_foreground_program()):
            self._advise('Switch between CLI and TUI mode at a shell prompt: a '
                         'program is running now and owns the terminal, so its '
                         'terminfo cannot be changed under it. Quit the program '
                         'first, or open a new tab in the other mode.')
            return False
        self._tui = enabled
        # switching modes abandons any half-parsed CLI escape state; a stale carry
        # or discard would corrupt the first bytes rendered after switching back.
        self._esc_carry = ''
        self._esc_drop = ''
        self._esc_dropped = 0
        self._esc_notified = False
        self._osc_carry = b''
        self._notice_carry = b''
        # re-advertise the mode's terminfo to the running shell (no restart). ONLY
        # for the default login shell (self._command is None): a tab launched with
        # `-- PROGRAM` runs that program as _pid, which has_foreground_program cannot
        # tell apart from a bare shell, so injecting `export TERM=...` would type it
        # into that program. Skipping keeps the switch a rendering-only change there.
        if not self._preview and self._pid is not None and self._command is None:
            self._reexport_term()
        self._sync_display()
        # Reconcile the auto-freeze: an expanding badge mode (reveal/detail/state) in the TUI grid
        # freezes the frame to show its badges; leaving TUI (or a non-expanding mode) unfreezes to
        # the live view. A manual freeze in a stable mode/tui is untouched (this only fires on the
        # tui toggle). set_frozen is idempotent + drives the render.
        self.set_frozen(self._grid_mode() and self._mode in EXPANDING_MODES)
        return True

    def _line_pending(self):
        """True when the shell's line editor may hold text at the prompt. Either we
        mirrored it (_line_buffer) or we know we CANNOT mirror it (_line_dirty: a
        history recall or an in-place cursor edit). Both mean "do not type a
        CR-terminated command in here"; the dirty case is the dangerous one, since
        the recalled line is invisible to us but very much present to the shell."""
        return bool(self._line_buffer) or self._line_dirty

    def _reexport_term(self):
        """Tell the running shell to re-export TERM for the current mode, so it and
        the programs it launches advertise what the mode can render -- without a
        restart (the shell re-reads terminfo live). Sent as a plain, VISIBLE command
        so the switch is transparent: you see exactly the `export TERM=...` that
        reconfigured the shell, rather than a hidden change. Terminated with CR
        (\\r, the same byte Enter sends), NOT \\n: an interactive shell's line
        editor (zsh's zle) binds accept-line to CR, so a bare \\n leaves the command
        sitting UNSUBMITTED at the prompt.

        That CR is why a pending line DEFERS the re-export instead of racing it.
        This is typed input: with a half-typed line at the prompt the shell would
        receive `<pending>export TERM=...` and RUN it -- an Enter the user never
        pressed, submitting their unfinished text. So the line is left untouched
        (never killed -- discarding what someone typed to satisfy our own
        housekeeping is not ours to do) and the re-export waits for a clear
        prompt."""
        if self._line_pending():
            self._reexport_pending = True
            self._advise('Display switched now; the shell will be told once the '
                         'line you are typing is submitted or cleared.')
            return
        self._send_reexport()

    def _send_reexport(self):
        """Type the re-export into the shell. Only ever called with a clear prompt,
        so nothing of the user's concatenates with it."""
        self._reexport_pending = False
        term, _ = self._child_term()
        self._write(('export TERM=%s\r' % term).encode())

    def _flush_reexport(self):
        """Send a deferred re-export once the prompt is clear again. Driven from
        _on_readable -- output arriving is what a returning prompt looks like from
        here -- and gated on the pending flag, so a terminal with nothing deferred
        pays nothing for it. Re-checks EVERY precondition rather than trusting the
        ones that held when the switch was made: by now a program may have been
        started, in which case the re-export would be typed into that program."""
        if not self._reexport_pending:
            return
        if (self._preview or self._fd is None or self._pid is None
                or self._command is not None):
            self._reexport_pending = False      # no longer a re-exportable tab
            return
        if self._line_pending() or self.has_foreground_program():
            return                              # still not a clear prompt; keep waiting
        self._send_reexport()

    def _grid_mode(self):
        """True whenever TUI mode is on: the pyte grid owns the screen (with its
        scrollback rendered above it), so a program can position the cursor -- a
        completion menu, a progress display, a full-screen app -- and it renders
        faithfully. CLI mode stays the safe one-dimensional line display."""
        return self.tui_active()

    def _grid_fixed_canvas(self):
        """True when the TUI grid must behave as a fixed, non-scrolling canvas: the
        alternate screen, OR a primary-buffer frame whose document is ENTIRELY the live
        grid (no promoted scrollback: blockCount <= _grid_rows). The live grid is sized to
        fit the viewport, so it must never be scrollable -- but QPlainTextEdit reports a
        spurious 1-row range when the grid's pixel height lands exactly at the viewport
        height (an exact-fit fencepost), and an advisory-banner inset can add more. Left
        AsNeeded + follow-the-tail, that range lets the view scroll the program's OWN row 0
        off the top (a full-screen app in the normal buffer -- e.g. one that omits ?1049 --
        loses its top line, and its caret is drawn a row low). A shell keeps real
        scrollback: once output exceeds one screen blockCount > _grid_rows and this is
        False, so AsNeeded returns and history stays reachable."""
        return self._alt_screen or self.document().blockCount() <= self._grid_rows

    def _apply_vscroll_policy(self):
        """A fixed canvas (see _grid_fixed_canvas) must NEVER show a vertical scrollbar --
        the wheel is sent to the child as arrow keys, not a Qt scroll (the vertical analog
        of the grid horizontal-bar suppression above). A primary grid WITH real scrollback
        keeps AsNeeded so that history stays reachable.

        _alt_snapshotting forces OFF too: _alt_enter's transient snapshot render is a
        non-alt canvas that would else show the AsNeeded bar and flicker the child winsize
        (see _alt_enter)."""
        self.setVerticalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAlwaysOff
            if (self._grid_fixed_canvas() or self._alt_snapshotting)
            else Qt.ScrollBarPolicy.ScrollBarAsNeeded)

    def _sync_display(self):
        """Match the on-screen view to the current mode. TUI mode shows the pyte
        grid with its scrollback; CLI mode shows the scrolling line document. The
        vertical scrollbar stays available in both (TUI now has scrollback too)."""
        grid = self._grid_mode()
        was_grid = self._grid_shown
        self._grid_shown = grid
        self._sync_wrap_mode()            # grid never wraps; CLI wraps per mode
        if grid:
            # A debounced CLI paint must not survive the switch into the grid:
            # apply_tui reaches here directly (not via _rerender), so a still-armed
            # _paint_timer would later call _flush_paint and write stale CLI content
            # into the grid document, corrupting it. Drop the pending paint first.
            self._paint_timer.stop()
            self._paint_pending = []
            self._paint_pending_wraps = []
            self._paint_dirty = False
            self.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
            if not was_grid:
                # Entering the grid view. pyte is NOT fed in CLI mode (kept out of
                # the safe path), so rebuild it from the retained raw output: this
                # reconstructs the scrollback AND a running program's current frame,
                # so switching CLI->TUI never loses history (and no ~60% frame).
                self._make_screen()      # fresh HistoryScreen + clean view
                self._seed_grid()
            elif self._screen is None:
                self._make_screen()
            else:
                self._sync_tui_size()
            self._render_tui()
            return
        self._render_timer.stop()
        self.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        if was_grid:
            # Leaving TUI for CLI: rebuild the scrolling line document from the
            # retained raw output (the grid view is discarded).
            self._rerender()

    def _seed_grid(self):
        """Replay the retained raw output into the fresh pyte screen, so entering
        TUI shows the existing scrollback and any running program's frame. Bounded
        by _raw's own cap; feeding is contained like the live stream."""
        if self._screen is None or not self._raw:
            return
        # The replay re-fires every alt enter/leave in _raw, so _alt_leave re-records each
        # completed session's exit snapshot. REBUILD the in-_raw snapshot set from this one
        # replay rather than appending to the live-recorded list: appending duplicated every
        # session already captured live on each CLI<->TUI reseed (evicting distinct older
        # records past the cap), while a blanket suppression would drop a session that ran
        # ENTIRELY in CLI mode -- CLI never feeds pyte (_read_and_render), so the replay is its
        # ONLY capture. Preserve any prior frame the replay cannot reproduce (its raw bytes have
        # aged past _RAW_MAX), so the bounded transcript record survives the reseed.
        prior = self._alt_exit_snapshots
        self._alt_exit_snapshots = []
        self._seeding = True          # replayed bells already happened; do not ring
        try:
            self._feed_stream(self._raw.encode('utf-8', 'replace'))
        finally:
            self._seeding = False
        rebuilt = set(self._alt_exit_snapshots)
        self._alt_exit_snapshots = [s for s in prior if s not in rebuilt] \
            + self._alt_exit_snapshots
        self._trim_exit_snapshots()

    def current_tui(self):
        return self._tui

    def apply_osc(self, key, enabled):
        """Enable/disable one OSC feature (see OSC_FEATURES) for this tab."""
        if key in self._osc:
            self._osc[key] = bool(enabled)
            if key == 'osc_colors' and not enabled and self._osc_palette:
                self._osc_palette.clear()
                self.apply_theme(self._theme)  # restore the theme QPalette (Base/Text)
                # apply_theme SKIPS its own _rerender on an unchanged theme (the #78 restore
                # guard), so a CLI/line view kept the program's OSC palette colours in its
                # already-rendered scrollback until some unrelated re-render. Repaint now, like
                # the sibling toggles apply_colors / apply_markings do unconditionally.
                self._rerender()
            if key == 'osc_clipboard_read' and not enabled \
                    and self._clipboard_read == 'pending':
                # Disabling the feature abandons any in-flight consent: drop the pending
                # state so a still-open dialog's grant answers no stale READ query and
                # the next request (should the feature be re-enabled) asks afresh.
                self._clipboard_read = None

    def osc_enabled(self, key):
        return self._osc.get(key, False)

    def any_osc_enabled(self):
        return any(self._osc.values())

    def _notice_osc(self, data):
        """Advise on each distinct OSC TYPE in `data` (the RAW PTY read bytes), at most
        once per call (the window de-dups per tab). Shares the _osc_split carry AND the
        _OSC_ANY matcher with the enforcement path (_handle_osc), so the advisory
        reassembles and classifies OSCs off the SAME raw bytes -- no str-vs-bytes gap, no
        missed real OSC, no read<->write misclassification. Symmetric across modes: in TUI
        a type the user ENABLED (osc_enabled) is honored, not refused, so it does NOT
        advise; CLI honors nothing (tui_active False), so every type advises. Both the CLI
        line path and the TUI grid branch feed this the raw read, each with its own carry.
        The advisory keeps its OWN carry (_notice_carry), independent of _handle_osc's
        _osc_carry -- both consume the stream (in TUI both run).

        osc8=False here (NOT mirrored from _handle_osc): the OSC-8 opener holdback exists
        only to reassemble a split opener+closer PAIR for _handle_osc's phishing notice, and
        it holds back EVERYTHING from the opener to end-of-buffer. The advisory needs no
        pair (it classifies a code-8 opener directly via _OSC_ANY), so mirroring the
        holdback would let an unclosed opener SUPPRESS the advisory for every OSC after it
        (a program opening one never-closed hyperlink hides its own clipboard/title/etc.
        attempts). Omitting it only OVER-advises OSC-8 (fires on the opener before any
        closer) -- never suppresses a refused OSC."""
        data, self._notice_carry, dropped = self._osc_split(
            data, self._notice_carry, False)
        if dropped:
            # An over-cap open OSC was let go by _osc_split (no unbounded buffer); its type
            # is unknowable from the truncated head, so surface a generic attempt
            # (osc_other is never gated) -- padding an OSC past the cap must not silently
            # evade the notice. Code -1: the truncated head makes the type unknowable.
            self.osc_used.emit('osc_other', -1)
        if b'\x1b]' not in data:
            return
        # Parse with the SAME matcher the enforcement path uses (_OSC_ANY): a full
        # "<code>;<params><BEL|ST>" match. finditer retries at every start position, so the
        # advisory NEVER misses a real OSC embedded after a malformed one and NEVER fires
        # for a payload _handle_osc ignores. Anchored on "\x1b]" and terminator-bounded
        # params, so it is O(n).
        emitted = set()
        for m in _OSC_ANY.finditer(data):
            code = int(m.group(1))
            key = _OSC_CODE_KEY.get(code, 'osc_other')
            if code == 52:
                # write vs read share code 52; a trailing '?' in the params is a READ
                # query. bytes.rstrip() (ASCII whitespace) matches _handle_osc exactly.
                key = ('osc_clipboard_read'
                       if m.group(2).rstrip().endswith(b'?')
                       else 'osc_clipboard')
            honored = self.tui_active() and self.osc_enabled(key)
            if key == 'osc_clipboard_read' and self._clipboard_read is False:
                # A tab that chose Deny (always) has _clipboard_read False, so
                # _osc_clipboard_read refuses EVERY read at the enforcement gate -- the
                # blanket feature toggle being ON (what osc_enabled reads) does NOT mean
                # the read was honored. Advise, so a tab being hammered with blocked
                # clipboard-read probes still surfaces the attempt instead of reading as
                # a silent no-op. Granted (True) / undecided (None) / pending stay
                # suppressed, as before -- only the explicit per-tab denial advises.
                honored = False
            if not honored:
                if key not in emitted:
                    emitted.add(key)
                    self.osc_used.emit(key, code)

    # -- bell (BEL 0x07) -------------------------------------------------------
    # Notification channels are INDEPENDENT (not mutually exclusive): a bell may
    # ring any combination. Empty set = silent (the safe default).
    #   audible  a system beep, or a chosen sound file (see apply_bell_sound)
    #   visual   a window-manager urgency hint / taskbar flash
    #   tray     a passive system-tray popup (dispatched by the window)
    #   tab      a marker on the tab that rang (dispatched by the window), the
    #            in-window peer of the WM urgency hint; cleared when the tab is focused
    BELL_CHANNELS = ('audible', 'visual', 'tray', 'tab')

    @classmethod
    def _parse_bell(cls, spec):
        """Normalise a bell spec (a comma-separated string, an iterable of strings,
        or the legacy 'off'/'audible'/'visual') to a set of valid channels. Any
        malformed value -- e.g. a corrupt session field like 123 or [None] -- is
        treated as no channels, never raises, so a bad session cannot block start."""
        if isinstance(spec, str):
            items = spec.split(',')
        elif isinstance(spec, (list, tuple, set, frozenset)):
            items = list(spec)
        else:
            return set()
        return {c.strip() for c in items
                if isinstance(c, str) and c.strip() in cls.BELL_CHANNELS}

    def apply_bell(self, spec):
        """Set the enabled notification channels for this tab (see BELL_CHANNELS)."""
        self._bell_channels = self._parse_bell(spec)

    def bell_channels(self):
        return set(self._bell_channels)

    def bell_spec(self):
        """The channel set as a stable comma-separated string, for config/session."""
        return ','.join(sorted(self._bell_channels))

    def bell_enabled(self, channel):
        return channel in self._bell_channels

    def apply_bell_sound(self, path):
        """Set the audible-channel sound file. Accepted only if it resolves inside
        an allowed sound directory (so the AppArmor profile stays enforceable); an
        empty or disallowed path falls back to the plain system beep."""
        self._bell_sound = sound_file_allowed(path) or ''   # store the RESOLVED realpath
        self._sound_effect = None       # rebuilt lazily on next ring

    def _ring(self):
        """Fire every enabled notification channel, rate-limited to at most once per
        ~200ms so a BEL flood cannot machine-gun the beep/flash/popup."""
        if not self._bell_channels:
            return
        now = time.monotonic()
        if now - self._last_bell < 0.2:
            return
        self._last_bell = now
        app = cast('QApplication | None', QApplication.instance())
        if app is None:  # pragma: no cover - a running widget always has a QApplication
            return
        if 'audible' in self._bell_channels:
            if not self._play_sound():
                app.beep()              # no/failed sound file -> system beep
        if 'visual' in self._bell_channels:
            win = self.window()
            if win is not None:
                app.alert(win, 0)       # WM urgency hint on our window
        if 'tray' in self._bell_channels:
            self.bell_tray.emit(self._last_title or 'secure-terminal')
        if 'tab' in self._bell_channels:
            self.bell_tab.emit()

    def _play_sound(self):
        """Play the configured sound file via QtMultimedia (a hard dependency).
        Returns True if playback was started, False if there is no sound set or
        playback fails (a bad/unsupported file, no audio device)."""
        if not self._bell_sound:
            return False
        try:
            if self._sound_effect is None:
                from PyQt6.QtMultimedia import QSoundEffect
                from PyQt6.QtCore import QUrl
                eff = QSoundEffect(self)
                eff.setSource(QUrl.fromLocalFile(self._bell_sound))
                self._sound_effect = eff
            self._sound_effect.play()
            return True
        except Exception:               # noqa: BLE001 -- contain any playback error
            return False

    # -- compatibility: "allow title/notifications" == the title + notify OSCs ---
    def apply_allow_title(self, enabled):
        self.apply_osc('osc_title', enabled)
        self.apply_osc('osc_notify', enabled)

    def allow_title_enabled(self):
        return self._osc['osc_title'] or self._osc['osc_notify']

    def tui_active(self):
        return getattr(self, '_tui', False)

    def _text_area(self):
        """The size available for text, i.e. MINUS the document margins. Dividing the raw
        viewport width instead gives the grid one column too many: it overflows by the
        margin and shows a useless horizontal scrollbar (and nano-style apps draw past the
        right edge).

        The vertical scrollbar's width is reserved EVERYWHERE the bar could ever
        appear -- i.e. the whole primary buffer, whether the bar is shown or hidden or
        not-yet-needed (an empty grid that will gain scrollback). Keeping it reserved
        across all three keeps the column count STABLE, so neither an AsNeeded bar toggle
        NOR the no-scrollback -> scrollback transition changes the width -> no SIGWINCH, no
        flicker loop (nano), no reflow the instant the first line scrolls off.

        The ALT SCREEN is the one exception: it is a fixed canvas with NO scrollback
        that can never gain any (leaving alt screen returns to the primary buffer), so
        its bar is permanently off and reserving its width just wastes a column -- the
        child then wraps one column early (the premature-wrap report, e.g. a full-screen
        TUI). There, and only there, we reserve nothing and reclaim the column. The
        width still changes by one column when ENTERING/LEAVING the alt screen, but that
        is already a full mode switch the program redraws around -- not a toggle loop.
        A CLI tab keeps its own scrollback and bar, so output entering the alt screen must
        not drop the reserve there -- unless a session entered in TUI mode is still held
        (_alt_saved): switching the view must not resize its program. Accepted limitation:
        if that program exits while in CLI mode, its width stays until the next resize, and
        the stale _alt_saved gives a later full-screen program in the same tab that width.

        The advisory banner is a TRUE overlay (floated over the top of the viewport by
        _position_banner, reserving NO viewport pixels), so it does not enter this height
        at all: the grid always uses the full viewport, the winsize is stable whether the
        banner shows or hides (no SIGWINCH / re-prompt / reflow), and a full-screen program
        keeps every row -- its bottom line is never clipped by a reserved band. The banner
        briefly covers the top row while shown; Qt repaints that region when it hides."""
        margin = int(self.document().documentMargin())
        # Not the viewport size: that changes when a bar is shown or hidden.
        area = self.contentsRect().marginsRemoved(self.viewportMargins())
        width, height = area.width(), area.height()
        if not (self._alt_screen and (self.tui_active() or self._alt_saved is not None)):
            width -= self.verticalScrollBar().sizeHint().width()
            height = self.viewport().height()
        return (max(1, width - 2 * margin), max(1, height - 2 * margin))

    def _line_pitch(self):
        """The REAL painted vertical pitch of one grid row, in device pixels, as a FLOAT.
        Each row is one block the document paints at QTextLine.height() -- Qt's ceil'd
        ascent+descent for the font, which exceeds fontMetrics().height() by ~1px at some
        zooms (23 vs a 22 font height). Dividing the available height by THIS, not
        fontMetrics().height(), keeps rows * pitch <= viewport_height so the bottom row is
        never clipped; the mouse hit-test in _event_cell divides by the same value so
        hit-test and grid stay in step.

        Measured from a probe QTextLayout at the current font -- a stable function of the
        FONT, not of whichever row is scrolled into view. Reading the live first visible
        block instead would make the pitch (and thus the winsize) FLAP as the user scrolls,
        because a fallback-glyph row (e.g. a CJK line) lays out taller than an ASCII one;
        the canonical monospace cell is the primary-font 'M' box, which the probe gives
        directly and content-independently (so the first winsize is right before any
        content too). Returned as a float and floored ONLY at the row division (never
        truncated here), so a fractional height cannot round UP into an over-count that
        re-clips the bottom row. fontMetrics().height() is the last-resort non-zero floor.
        NOT blockBoundingRect().height() -- that is the whole block (N * line when
        wrapping)."""
        probe = QTextLayout('M', self.font())
        probe.beginLayout()
        line = probe.createLine()
        line.setLineWidth(1 << 24)
        probe.endLayout()
        pitch = float(line.height())
        return pitch if pitch > 0 else float(self.fontMetrics().height() or 1)

    def _grid_size(self):
        """Columns and rows that fit the viewport at the current font. Used for
        the LINE-mode winsize, so it tracks the actual text width (scrollbar
        excluded), matching how the shell wraps and fills the prompt."""
        # cols from the FRACTIONAL advance: the document engine lays glyphs out at the
        # font's real (fractional) advance, but horizontalAdvance('M') is qRound()ed.
        # Flooring the rounded value gave one column too many whenever the true advance
        # rounded down -> `cols` glyphs laid out wider than the text area and the last
        # column(s) clipped with no h-scrollbar (the zoom right-truncation bug). Flooring
        # width / fractional-advance guarantees cols * advance <= width at every size.
        char_wf = QFontMetricsF(self.font()).horizontalAdvance('M') or 1.0
        width, height = self._text_area()
        cols = max(2, int(width / char_wf))
        # rows against the REAL painted pitch (see _line_pitch), so rows * pitch <= height
        # and the bottom row is never clipped off the viewport. Float pitch, floored here.
        rows = max(2, int(height // self._line_pitch()))
        return cols, rows

    def _tui_grid_size(self):
        """Columns and rows for the pyte grid: the text area (viewport minus the
        document margins) at the current font. TUI mode now keeps the vertical
        scrollbar (the grid has scrollback), so its width is part of the viewport
        and is not reclaimed."""
        # cols from the FRACTIONAL advance: the document engine lays glyphs out at the
        # font's real (fractional) advance, but horizontalAdvance('M') is qRound()ed.
        # Flooring the rounded value gave one column too many whenever the true advance
        # rounded down -> `cols` glyphs laid out wider than the text area and the last
        # column(s) clipped with no h-scrollbar (the zoom right-truncation bug). Flooring
        # width / fractional-advance guarantees cols * advance <= width at every size.
        char_wf = QFontMetricsF(self.font()).horizontalAdvance('M') or 1.0
        width, height = self._text_area()
        cols = max(2, int(width / char_wf))
        # rows against the REAL painted pitch (see _line_pitch), so rows * pitch <= height
        # and a full-screen program's bottom row is never clipped. Float pitch, floored here.
        rows = max(2, int(height // self._line_pitch()))
        return cols, rows

    def _set_winsize(self, cols, rows):
        # The winsize fields are unsigned short: clamp to 0xFFFF FIRST and store the CLAMPED
        # value, so self._cols/_rows never exceed what the kernel/child actually got at an
        # extreme viewport (a mouse report clamps its cell against these, and dump_state
        # reports them). Also stops an UNCAUGHT struct.error crashing the resize.
        cols = min(cols, 0xFFFF)
        rows = min(rows, 0xFFFF)
        # Remember the size we tell the child: the width so line-mode output wraps
        # at the same column the shell formats to (see self._cols / _feed_line), and
        # the height so a mouse report clamps its row to the child's screen.
        self._cols = cols
        self._rows = rows
        if self._fd is None:
            return
        # struct.error is caught too, as belt-and-suspenders for any other pack failure.
        try:
            fcntl.ioctl(self._fd, termios.TIOCSWINSZ,
                        struct.pack('HHHH', rows, cols, 0, 0))
        except (OSError, struct.error):
            pass            # a closed/invalid pty or bad size just misses this resize

    def _history_size(self):
        """Depth of the pyte scrollback. Bounded so that entering the grid view
        (which renders the whole history once) does not stall on a huge buffer:
        ~2000 lines rebuild in a few hundred ms, and interactive output only ever
        renders the small per-frame delta after that."""
        cap = self._scrollback or 2000
        return max(200, min(cap, 2000))

    def _make_screen(self):
        cols, rows = self._tui_grid_size()
        self._screen = _SafeHistoryScreen(cols, rows,
                                          history=self._history_size(), ratio=0.5)
        # Route pyte's BEL to the tab's bell policy. MUST be set BEFORE the Stream
        # below: pyte's parser binds the screen's event handlers BY VALUE at attach
        # time (Stream construction), so a .bell assigned afterward would never be
        # dispatched for this screen -- the first TUI screen's bell would be dead.
        # pyte tracks OSC state across feeds, so a BEL that merely terminates a
        # (possibly split) OSC title is consumed as the terminator and never reaches
        # here -- only a real bell does.
        self._screen.bell = self._pyte_bell
        self._stream = _Utf8CharsetByteStream(self._screen)
        self._set_winsize(cols, rows)
        self._reset_grid_view()

    def _pyte_bell(self):
        """pyte dispatched a BEL in TUI mode. Ring per policy, unless we are
        replaying retained output to seed the grid (those bells already happened)."""
        if not self._seeding:
            self._ring()

    def _reset_grid_view(self):
        """Start the grid view from a clean document: the next render rebuilds the
        whole scrollback + grid (all history rows count as new)."""
        self.clear()
        if self._screen is not None:
            self._screen.unrendered_rows = max(self._screen.unrendered_rows,
                                               len(self._screen.history.top))
        self._top_rows = []
        self._grid_rows = 0
        self._grid_row_ids = []
        self._grid_row_sig = []
        self._row_sig_cache = {}      # buffer swap (alt enter/leave), seed, resize-rebuild
        # The document was just cleared with no repaint yet, so the last-painted snapshot no
        # longer matches it. Invalidate it: if the following _render_tui() is deferred by a held
        # selection (theme/mode/markings/scrollback-cap/restart all clear then re-render), a dump
        # falls back to the live grid rather than serving the stale pre-clear frame.
        self._painted_screen = None
        # The document was just cleared, so a shift-click anchor into the OLD content now points
        # at unrelated text -- drop it, so a Shift+click after a rebuild starts fresh at the click.
        self._shift_click_anchor = None
        self._tui_follow = True       # a fresh grid view follows the tail until the user scrolls

    def _on_scroll_value(self, value):
        """Update the TUI auto-follow intent from USER scrolling. _render_tui's own
        follow/rebuild writes set _programmatic_scroll so they do not clear the intent; a user
        wheel/drag/key that lands anywhere but the very bottom stops the auto-follow, and
        returning to the bottom resumes it."""
        if self._programmatic_scroll:
            return
        # Connected to the bar's OWN valueChanged, so the bar exists here.
        self._tui_follow = value >= self.verticalScrollBar().maximum()

    def _sync_tui_size(self):
        if self._screen is None:
            return
        cols, rows = self._tui_grid_size()
        if (cols, rows) == (self._screen.columns, self._screen.lines):
            return                        # no real change -> no destructive resize
        # pyte.resize() clears the alternate screen; the running program redraws
        # on the SIGWINCH from the new winsize, so do not force a render here (that
        # would flash a blank frame). The document keeps the last frame until the
        # program's redraw arrives.
        if self._alt_screen:
            # Alt screen: a plain clip -- the full-screen program repaints on SIGWINCH,
            # and preserving would pollute the primary history the snapshot restores on
            # exit.
            self._screen.resize(rows, cols)
        else:
            # Primary screen: preserve the clipped top rows into scrollback on a shrink
            # for a bottom-anchored (shell) frame, so a transient shrink (the copy/paste
            # review bar opening then closing) never destroys the output above the prompt.
            # The method itself no-ops the preservation for a program-managed canvas.
            self._screen.resize_preserving_scrollback(rows, cols)
        self._set_winsize(cols, rows)

    def _pyte_qcolor(self, color, default, bright=False):
        if not color or color == 'default':
            return QColor(default) if default is not None else None
        idx = _PYTE_COLOR.get(color)
        if idx is not None:
            # bold promotes a BASE colour (0-7) to its bright variant; a name that is
            # ALREADY bright (8-15, e.g. a bright bg) must not promote past the palette.
            real = idx + 8 if bright and idx < 8 else idx
            return QColor(self._osc_palette.get(real, ANSI_PALETTE[real]))
        col = QColor('#' + color)          # 256/truecolor as a 6-hex string
        if col.isValid():
            return col
        return QColor(default) if default is not None else None

    def _pyte_format(self, cell, structural=None):
        # A structural block/half-block glyph IS its own pixels: skip the fg-vs-bg
        # readability guard so its truecolor background is filled verbatim (a
        # half-block colour ramp sets fg near bg on purpose; clamping bands it). That
        # bypass is valid ONLY where the glyph is DISPLAYED as itself (Show mode). A
        # caller rendering a MARKING passes the effective (display-context) value, so a
        # structural source char NEUTRALIZED to a placeholder in a strict mode keeps the
        # guard -- else a program could set fg==bg to hide the placeholder. Default
        # (None): judge by the source glyph, for the direct non-marking render path.
        if structural is None:
            structural = len(cell.data) == 1 and is_structural(ord(cell.data))
        key = (cell.fg, cell.bg, cell.bold, cell.reverse, cell.underscore, structural)
        fmt = self._fmt_cache.get(key)
        if fmt is not None:
            return fmt
        theme_bg, theme_fg = THEMES.get(self._theme, THEMES['dark'])
        base_bg = self._osc_palette.get('bg', theme_bg)   # OSC 11 default bg
        base_fg = self._osc_palette.get('fg', theme_fg)   # OSC 10 default fg
        fg = self._pyte_qcolor(cell.fg, base_fg, bright=cell.bold)
        bg = self._pyte_qcolor(cell.bg, None)
        if cell.reverse:
            fg, bg = (bg if bg is not None else QColor(base_bg)), \
                     (fg if fg is not None else QColor(base_fg))
        if fg is None:  # pragma: no cover - _pyte_qcolor always returns a non-None default here
            fg = QColor(base_fg)
        eff_bg = bg if bg is not None else QColor(base_bg)
        if not structural and too_close(_rgb(fg), _rgb(eff_bg)):
            # force a readable foreground for the ACTUAL background, so a program
            # cannot hide text by setting fg == bg -- even by moving the default
            # colours together via OSC 10/11 (the fallback must NOT be a
            # program-set colour, or the guard could be defeated).
            fg = QColor('#000000') if luminance(_rgb(eff_bg)) > 127 \
                else QColor('#e6e6e6')
            if bg is not None and too_close(_rgb(fg), _rgb(bg)):  # pragma: no cover - the forced fg already maximises contrast vs bg
                bg = None
        fmt = QTextCharFormat()
        fmt.setForeground(fg)
        if bg is not None:
            fmt.setBackground(bg)
        if cell.bold:
            fmt.setFontWeight(QFont.Weight.Bold)
        if cell.underscore:
            fmt.setFontUnderline(True)
        # Keyed by (fg, bg, ...) with truecolor fg/bg, so untrusted SGR spam would grow
        # this toward the 2^48 colour space -- admission-cap it like the sibling marking
        # caches so a flood cannot leak formats without bound.
        return _cache_bounded(self._fmt_cache, key, fmt)

    def _end_sync_update(self):
        """End a synchronized-output hold (its ESC[?2026l arrived, or the watchdog
        fired) and paint the completed frame at once."""
        if not self._sync_update:
            return
        self._sync_update = False
        self._sync_timer.stop()
        if self._grid_mode():
            # A backlog renders now, not via the timer: the next BEGIN would stop it.
            if self._render_active or self._hidden_backlog():
                self._render_tui()
            else:
                self._render_deferred = True

    def _render_frozen(self):
        """Paint the FROZEN expanding-mode frame once, from the SNAPSHOT taken at freeze time
        (self._frozen_screen), NOT the live pyte screen -- which keeps advancing under the freeze
        (reads never stop), so painting from it would leak newer content into the "frozen" view and
        desync dump-tab from dump-state. Each cell renders as its per-mode <U+XXXX> badge (reveal/
        detail badge non-ASCII and keep ASCII; state badges every char), tinted per mode -- state by
        the program's REAL SGR attributes, reveal/detail by the risk class. Same badge+tint contract
        as the CLI cells_to_runs path, so the frozen TUI view matches the CLI view of the bytes."""
        screen = self._frozen_screen
        if screen is None:
            return
        risk_on = self._markings and self._mode != 'state'   # reveal/detail: risk tint; state: SGR
        self._programmatic_scroll = True
        try:
            self.setUpdatesEnabled(False)
            cur = self.textCursor()
            cur.movePosition(QTextCursor.MoveOperation.End)
            run_text, run_fmt = '', None
            for y in range(screen.lines):
                row = screen.buffer[y]
                for x in range(screen.columns):
                    cell = row[x]
                    badge = render_output(cell.data, self._mode) or ' '
                    cp = marking_cp_for_cell(cell.data) if (risk_on and badge != cell.data) else None
                    if cp is not None:
                        fmt = self._fmt_from_key((MARK_KEY, marking_class(cp), cp))
                    else:
                        # state (real SGR), a passed-through ASCII char, markings-off, or a
                        # badged cell with no single markable code point (marking_cp_for_cell
                        # None -> nothing to risk-tint; render the badge in the program's SGR).
                        fmt = self._grid_cell_format(cell, badge)
                    if run_text and fmt is run_fmt:   # coalesce by cached-format identity
                        run_text += badge
                    else:
                        if run_text:
                            cur.insertText(run_text, cast(QTextCharFormat, run_fmt))
                        run_text, run_fmt = badge, fmt
                if run_text:
                    cur.insertText(run_text, cast(QTextCharFormat, run_fmt))
                    run_text, run_fmt = '', None
                if y != screen.lines - 1:
                    cur.insertBlock()
        finally:
            self.setUpdatesEnabled(True)
            self._programmatic_scroll = False
        # The frozen badge document is NOT the live grid: each cell expanded to a wide <U+XXXX>
        # badge (state badges EVERY char), so a screen-width row runs far past the viewport. The
        # live-grid policy (_sync_wrap_mode's NoWrap, and _apply_vscroll_policy forcing the vertical
        # bar OFF on a fixed canvas) would strand most badges unreachable. Give the paused document
        # its OWN policy: SOFT-wrap to the viewport (matching the CLI expanding view; inserts no
        # document newline, so copy/transcript are unchanged) and allow a vertical scrollbar. The
        # soft wrap removes all horizontal overflow, so the grid's horizontal-bar-off stays as-is
        # (no bar needed). Unfreeze reverts the wrap/v-policy: _rerender(full=True) -> _sync_wrap_mode
        # (NoWrap) and _render_tui_body -> _apply_vscroll_policy (v-policy for the live canvas).
        self.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        self.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self.viewport().update()

    def _render_tui(self):
        """Repaint the TUI view: the scrolling history ABOVE the live pyte grid.
        A scrolled-off history line never changes, so it is appended to the
        document ONCE; only the live grid (screen.lines rows) is re-rendered each
        frame, so the cost is independent of how deep the scrollback is. Every
        cell is still tui_cell-filtered, so a program can position and colour text
        but cannot smuggle a deceptive glyph."""
        screen = self._screen
        if screen is None:
            return
        if self._frozen:
            # FROZEN: suppress the PAINT (stage 2). This is the SINGLE paint choke point -- it
            # covers the render timer, the _shot path, set_render_active's catch-up, and the
            # sync-update flush. The pyte model keeps advancing from stage-1 reads (never
            # suppressed), so the child never blocks; unfreeze clears _frozen and re-enters here
            # to catch up. The frozen frame was painted once by _render_frozen (expanding modes)
            # or is simply the last live grid (box/show).
            return
        # Freeze the rebuild while a text selection is active (being dragged, or held after
        # release): _delete_grid + _append_grid rewrites the document each frame, which
        # re-anchors an in-progress selection and drags it to the bottom (the reported bug),
        # and setTextCursor in the follow path would collapse a completed one. Output keeps
        # feeding the pyte model; clearing the selection (a click / keypress) re-arms a render
        # that catches up. This holds the view still during selection, as a real terminal does.
        if self._mouse_selecting or self.textCursor().hasSelection():
            self._render_deferred = True
            return
        # If the user has scrolled up into the history to read it while output is
        # still arriving, do NOT yank the view back to the bottom on every frame
        # (and do not clobber a selection); only auto-follow when the user is at the
        # end. _tui_follow tracks that intent (set by _on_scroll_value on real user
        # scrolling), so a 1-2 line wheel scroll is no longer mistaken for "at bottom".
        bar = self.verticalScrollBar()
        at_bottom = self._tui_follow
        prev_scroll = bar.value() if bar is not None else 0
        # Everything below is OUR write: guard it so the scrollbar changes the rebuild and the
        # follow cause do not fire _on_scroll_value and clobber the user's follow intent.
        self._programmatic_scroll = True
        try:
            self._render_tui_body(screen, bar, at_bottom, prev_scroll)
        finally:
            self._programmatic_scroll = False
        self._render_deferred = False
        screen.unrendered_rows = 0
        screen.evicted.clear()
        self.viewport().update()
        # Retain a stable copy of the frame just painted. A dump taken while a later render is
        # deferred (an active selection freezes the rebuild above) pairs THIS grid with the
        # same-frame promoted document, so _collect_state never stitches newer live-grid rows
        # onto older scrollback (the two-frame dump this guards against).
        self._painted_screen = self._snapshot_grid()

    def _render_interval(self):
        """Coalesce window for the render/paint debounce: interactive 16ms for the
        foreground tab, a slow cadence for a hidden one (see _render_active)."""
        return 16 if self._render_active else self._HIDDEN_RENDER_MS

    def _hidden_backlog(self):
        """True when a hidden tab must render although nobody looks: enough rows scrolled
        into pyte's bounded history since the last render that later output could evict
        them before they reach the document, which may keep more rows than pyte does."""
        screen = self._screen
        # The alternate screen has no scrollback; the primary was rendered on entry.
        return (screen is not None and self._alt_saved is None
                and screen.unrendered_rows >= screen.history.size // 4)

    def _schedule_render(self):
        """Output advanced the pyte model: arrange for the document to follow. A hidden tab
        only notes that it is behind (_render_deferred); set_render_active and
        _force_current_frame catch up. The backlog render stays on the slow cadence, so a
        flooding hidden tab cannot starve the visible one."""
        if not self._render_active:
            self._render_deferred = True
            if not self._hidden_backlog():
                return
        if not self._render_timer.isActive():
            self._render_timer.start(self._render_interval())

    def set_render_active(self, active):
        """Mark this tab foreground (fast repaint) or background (slow cadence).
        Called by the window on every tab switch. Going foreground repaints the
        latest frame immediately rather than waiting out a slow hidden interval,
        so a switched-to tab is current at once (no stale frame)."""
        active = bool(active)
        if active == self._render_active:
            return
        self._render_active = active
        if not active:
            return
        if self._fd is None:
            # Torn down: shutdown() nulled the fd. A window close tears tabs down and
            # THEN the QTabWidget teardown can emit currentChanged -> _update_render_active
            # -> here; rendering into a half-freed widget (shutdown does not null _screen)
            # would fault. Nothing live to catch up on, so return.
            return
        # Foreground now: render the newest frame at once. The pyte model / _raw
        # were kept current while hidden, so this is a single catch-up repaint.
        if self._grid_mode():
            self._render_timer.stop()
            self._render_tui()
        else:
            self._flush_paint()      # paints any lines coalesced while hidden
        # Qt discards a hidden QPlainTextEdit viewport's backing store, so on show it
        # must repaint the whole viewport from the (intact) document. The catch-up
        # render above ends in an ASYNC viewport().update(), which lands a frame LATER
        # -- so the switched-to tab briefly shows a blank default-background viewport
        # that then visibly fills in (the reported tab-switch flash / partial
        # re-render). Force the paint SYNCHRONOUSLY here, on the activation path ONLY
        # (steady-state output keeps the coalesced async update), so the tab is drawn
        # in one frame. Cheap: the catch-up render only re-renders rows whose cells
        # changed, so an unchanged hidden tab's activation repaint is near-free.
        self.viewport().repaint()

    def _render_tui_body(self, screen, bar, at_bottom, prev_scroll):
        self.setUpdatesEnabled(False)
        if self._alt_screen:
            # A full-screen program holds the alternate screen: it is a fixed
            # canvas with no scrollback, so render ONLY the grid. History above it
            # would push the grid's bottom row (e.g. tmux's status bar) below the
            # viewport and add a spurious scrollbar. Clear the carried-in scrollback
            # exactly once, on the frame the view enters this state.
            if not self._alt_view:
                self._reset_grid_view()
                self._alt_view = True
            # A fixed canvas never scrolls to history, so there is nothing to
            # promote: reconcile the whole grid in place, re-rendering only the
            # rows whose runs changed (htop / a full-screen colour app repaints a
            # small region, not every cell).
            columns = screen.columns
            target = [screen.buffer[y] for y in range(screen.lines)]
            # Fixed canvas: no trailing-blank trim (the program owns every row),
            # so keep the full grid; _grid_signatures reuses unchanged rows.
            tsig, _ = self._grid_signatures(screen)
            self._reconcile_grid_tail(target, tsig, columns)
        else:
            # Left the alternate screen: rebuild the scrolling view from a clean
            # document so the restored primary scrollback is shown once.
            if self._alt_view:
                self._reset_grid_view()
                self._alt_view = False
            self._render_primary_grid(screen)
        self._trim_row_cache(screen)
        self.setUpdatesEnabled(True)
        # Alt-screen has no scrollback -> no vertical scrollbar; primary keeps it.
        # Re-applied every frame so it tracks alt<->primary flips AND a zoom (which
        # re-renders) can never leave a grown range behind.
        self._apply_vscroll_policy()
        if self._grid_fixed_canvas():
            # A fixed canvas (alt screen, or a primary full-screen frame with no promoted
            # scrollback): its row 0 is the TOP of the program's screen and must always be
            # visible, exactly as a real terminal shows it. Any off-by-one between the pyte
            # grid and the viewport height (an exact-fit fencepost) leaves a small scroll
            # range, and following the TAIL there scrolls row 0
            # off the top -- so a SHORT full-screen frame (a one-line status program, or the
            # alt-screen demo shot whose payload draws a single line at row 0) renders as an
            # empty viewport even though the document holds the content. Pin to the top.
            self._place_grid_cursor(screen)
            if bar is not None:
                bar.setValue(bar.minimum())
        elif at_bottom:
            self._place_grid_cursor(screen)
            if bar is not None:
                # Follow the tail: setTextCursor alone does not reliably scroll the
                # viewport (the CLI path adds an explicit ensureCursorVisible for the
                # same reason), so pin the view to the newest line when at the bottom.
                bar.setValue(bar.maximum())
        elif bar is not None:
            bar.setValue(min(prev_scroll, bar.maximum()))

    def _grid_cell_format(self, cell, disp):
        """Format for one grid cell. A cell that is NOT a marking takes the
        program's own SGR (_pyte_format). A MARKING -- a cell neutralized to the box
        placeholder (box / detail / reveal, or an invisible/bidi/control in show
        mode), OR a non-ASCII glyph SHOWN as itself in show mode (a line-drawing
        border, a homoglyph, foreign text) -- ALWAYS carries its source code point
        (_CP_PROP), so hover/click names the real character in EVERY mode and
        whether or not markings are on, at parity with the CLI line renderer
        (cells_to_runs tags the code point even with markings off). Before, hover on
        a neutralized cell reported the box glyph itself (U+25A1).

        When markings are ON the cell is also coloured by risk class
        (MARKING_COLORS, keyed by code point since the colour follows the class);
        when OFF it keeps the program's SGR (keyed by code point + the SGR attrs, so
        two cells sharing a code point but not a colour do not collide). The cache
        is admission-capped (_cache_bounded), and cleared wherever _fmt_cache is.

        The one exception is a SHOW-mode box-drawing / block-element glyph
        (is_structural): it is shown as its real glyph in the program's OWN SGR, never
        a risk tint, because a line or a bar cannot pose as ASCII, hide, or reorder --
        it is honest structure, not a deception. It is still tagged with its code
        point so hover/click can name it. Strict modes keep risk-colouring it."""
        cp = marking_cp_for_cell(cell.data)
        if cp is None or not (disp == BOX or self._mode == 'show'):
            # colors=false hardening: strip the program's ANSI colour (fg/bg/reverse)
            # from a plain grid cell -- the same monochrome treatment the CLI path
            # (cells_to_runs, colors=False) applies -- so a TUI program cannot deceive
            # with colour. Keeps bold/underscore (shape). _rerender clears the caches.
            pcell = cell if self._effective_colors() else cell._replace(
                fg='default', bg='default', reverse=False)
            if self._mode == 'state':
                # STATE badges EVERY cell (ASCII included) and tints by the program's OWN
                # SGR, never a risk class -- so it skips the marking branch below. But
                # hover/click must still name the character, at parity with the CLI state
                # path (cells_to_runs tags every badge with its source code point) and the
                # frozen reveal/detail view (whose _fmt_from_key marking carries it). The
                # frozen grid is the only state-mode grid renderer (expanding modes freeze).
                return self._state_cp_format(pcell)
            return self._pyte_format(pcell)
        # box-drawing / block elements shown as their real glyph in SHOW mode are
        # purely structural, not a deception: they wear the program's OWN SGR like a
        # real terminal, never a risk-class tint -- yet still carry their source code
        # point so hover/click can name them. Strict modes (box/detail/reveal) keep
        # neutralizing and risk-colouring them, so the ASCII-only guarantee is intact.
        structural = self._mode == 'show' and is_structural(cp)
        risk = self._markings and not structural
        if risk:
            key = cp                          # colour depends only on the risk class
        else:
            key = (cp, cell.fg, cell.bg, cell.bold, cell.reverse, cell.underscore)
        fmt = self._grid_mark_cache.get(key)
        if fmt is None:
            if risk:
                fmt = QTextCharFormat()
                spec = self.MARKING_COLORS[self._theme][marking_class(cp)]
                fmt.setForeground(QColor(spec['fg']))
                if spec['bg'] is not None:
                    fmt.setBackground(QColor(spec['bg']))
            else:
                # Pass the EFFECTIVE structural (Show-only): a strict-mode placeholder is
                # not displayed as its glyph, so it must keep the contrast guard. Gate the
                # program's ANSI colour by _effective_colors() exactly as the plain-cell main
                # path above: colours=false strips fg/bg/reverse (keeps bold/underscore shape)
                # so a structural glyph or a markings-off cell cannot show PROGRAM colour. The
                # risk-class branch above (unicode/control tints) is independent of this and
                # stays coloured. _rerender clears _grid_mark_cache on a colours toggle.
                pcell = cell if self._effective_colors() else cell._replace(
                    fg='default', bg='default', reverse=False)
                fmt = QTextCharFormat(self._pyte_format(pcell, structural))   # program SGR
            fmt.setProperty(_CP_PROP, cp)
            return _cache_bounded(self._grid_mark_cache, key, fmt)
        return fmt

    def _state_cp_format(self, cell):
        """Program-SGR format for a frozen STATE-mode grid cell, tagged with its source
        code point (_CP_PROP) so hover/click names the character -- parity with the CLI
        state path (cells_to_runs) and the frozen reveal/detail view. The cell's colours
        are already gated by _effective_colors() at the call site. Copy the shared cached
        _pyte_format (never mutate it) and cache per (cp, SGR) so identical adjacent cells
        still coalesce by format identity in _render_frozen."""
        cp = ord(cell.data) if len(cell.data) == 1 else marking_cp_for_cell(cell.data)
        key = ('state', cp, cell.fg, cell.bg, cell.bold, cell.reverse, cell.underscore)
        fmt = self._grid_mark_cache.get(key)
        if fmt is None:
            fmt = QTextCharFormat(self._pyte_format(cell))
            fmt.setProperty(_CP_PROP, cp)
            return _cache_bounded(self._grid_mark_cache, key, fmt)
        return fmt

    def _ws_dot_format(self):
        """Shared grid format for a whitespace-anomaly cell: the _WS_DOT_PROP flag only -- the
        cell keeps its real space (copy-safe) and paintEvent draws the faint dot. One cached
        instance so a run of flagged spaces coalesces (run coalescing is by format identity).
        Theme-independent (no colour), so it is never cleared with the colour caches."""
        fmt = getattr(self, '_grid_ws_fmt', None)
        if fmt is None:
            fmt = QTextCharFormat()
            fmt.setProperty(_WS_DOT_PROP, True)
            self._grid_ws_fmt = fmt
        return fmt

    def _grid_space_is_visible(self, cell):
        """A space you can SEE -- painted a background that DIFFERS from the terminal's
        own background -- is a program bar (nano's title bar, a status line, colour
        art), not hidden padding, so it is never a whitespace anomaly. Judged on the
        EFFECTIVE painted format (via _grid_cell_format, the same path the cell renders
        through), not the raw cell: with colours OFF the program bg is stripped, and a
        bg set to the theme background paints as ordinary padding -- both must still be
        dotted. Reverse video that swaps a distinct fg into the bg stays visible.

        Memoized by the cell SGR identity (fg, bg, bold, reverse) -- the inputs that drive
        the painted background (bold promotes fg to its bright variant, which reverse then
        swaps into the bg). Within one render the theme/OSC bg and mode/colours are fixed
        (a change clears _space_vis_cache alongside _fmt_cache), so the verdict is a pure
        function of that identity. A full-history rebuild (session exit, ~2000 padded rows)
        otherwise recomputes the format resolve + luminance compare for every space cell."""
        key = (cell.fg, cell.bg, cell.bold, cell.reverse)
        cached = self._space_vis_cache.get(key)
        if cached is not None:
            return cached
        brush = self._grid_cell_format(cell, ' ').background()
        if brush.style() == Qt.BrushStyle.NoBrush:
            visible = False                     # no distinct bg painted -> padding
        else:
            theme_bg = THEMES.get(self._theme, THEMES['dark'])[0]
            base_bg = self._osc_palette.get('bg', theme_bg)
            # PERCEPTUAL, not exact: a bg a hair off the terminal background (e.g. #fffffe
            # on a #ffffff theme) is indistinguishable from padding, so it must still dot.
            visible = not too_close(_rgb(brush.color()), _rgb(QColor(base_bg)))
        # Admission-capped like _fmt_cache: untrusted truecolor SGR spam cannot grow the
        # (fg, bg, ...) key space without bound.
        return _cache_bounded(self._space_vis_cache, key, visible)

    def _grid_row_runs(self, row, columns):
        """The (text, format) runs one pyte row renders to, same-format cells
        coalesced. This IS both the row's render and its incremental signature:
        two rows with equal runs render to an identical block, so a block whose
        stored runs equal the freshly computed runs is reused as-is. Format
        objects are cached and shared, so an unchanged row's runs hold the SAME
        format objects and compare equal by identity (fast); a theme / mode /
        marking / colour change rebuilds the cached formats, so the runs differ
        and the row is correctly re-rendered."""
        chars = [tui_cell(row[x].data, self._mode) for x in range(columns)]
        # Whitespace anomalies in the grid: INTERIOR runs of >= 2 spaces only. Leading and
        # trailing are suppressed (flag_leading/flag_trailing False) -- a grid pads every row
        # out to the width with spaces (trailing = structural fill) and positions content with
        # leading spaces (indentation), so dotting either would fill the screen; a run of >= 2
        # spaces BETWEEN visible tokens is the real "hidden extra spacing" anomaly. Gated on the
        # risk-marking toggle, like the CLI path. A flagged space keeps its real space (copy-safe)
        # under the dot-flagged format; paintEvent draws the dot.
        # A styled space (reverse video / non-default bg) is a VISIBLE program-painted
        # bar (nano's title bar, a status line), not hidden padding, so it must never be
        # dotted -- mask it out of the char-only anomaly scan (the CLI path does the same
        # via sanitize._space_is_visible). Only plain default-bg spaces stay candidates.
        if self._markings:
            scan = ['\x00' if chars[x] == ' ' and self._grid_space_is_visible(row[x])
                    else chars[x] for x in range(columns)]
            flagged = whitespace_anomaly_cols(scan, flag_trailing=False, flag_leading=False)
        else:
            flagged = ()
        runs: list = []
        run_text = ''
        run_fmt = None
        for x in range(columns):
            ch = chars[x]
            fmt = self._ws_dot_format() if x in flagged else self._grid_cell_format(row[x], ch)
            if run_text and fmt is run_fmt:
                run_text += ch
            else:
                if run_text:
                    runs.append((run_text, run_fmt))
                run_text, run_fmt = ch, fmt
        if run_text:
            runs.append((run_text, run_fmt))
        if getattr(row, 'no_newline', False):
            # Fold the no-trailing-newline flag into the row's runs (its reconcile
            # signature) so a pure-flag change re-renders the row; _gridrow_blockdata
            # strips this sentinel into _GridRow.no_newline rather than emitting text.
            runs.append(('', _NO_NL_SENTINEL))
        return runs

    def _cached_row_runs(self, row, columns):
        """_grid_row_runs(row, columns), reusing the runs computed for this row OBJECT while
        everything they are built from is unchanged. A scroll moves the row objects, so a row
        that only moved still hits.

        The hit test compares the cells, it does not consult pyte's `dirty` set: pyte marks
        the whole screen dirty on a scroll. The comparison is cheap because an unwritten cell
        is still the same object. `default` is compared because DECSCNM (reverse screen)
        changes what an unwritten column shows without touching the cells."""
        entry = self._row_sig_cache.get(id(row))
        no_newline = getattr(row, 'no_newline', False)
        if (entry is not None and entry.columns == columns
                and entry.no_newline == no_newline
                and entry.default == row.default and entry.cells == row):
            return entry.runs
        runs = self._grid_row_runs(row, columns)
        self._row_sig_cache[id(row)] = _RowRuns(
            row, dict(row), row.default, no_newline, columns, runs)
        return runs

    def _trim_row_cache(self, screen):
        """Forget the rows that left the live grid. Runs after the reconcile, whose promote
        check still looks up the rows that have just scrolled into history."""
        live = {id(row) for row in screen.buffer.values()}
        self._row_sig_cache = {key: entry for key, entry in self._row_sig_cache.items()
                               if key in live}

    def _grid_signatures(self, screen):
        """Run-lists for every live grid row (0..lines-1), reusing the cross-frame
        cache for any row whose cells did not change (_cached_row_runs),
        plus `last` -- the highest row that renders as non-blank, or the cursor row
        (for the primary view's trailing-blank trim, Bug #64). This is the single
        per-frame cell pass: it feeds BOTH the reconcile signature and the
        blank-row trim."""
        columns = screen.columns
        # pyte's resize() does NOT reposition the cursor on a shrink, so cursor.y can be left
        # BELOW the resized screen (out of bounds). Clamp it: an OOB cursor_y would make
        # `max(last, cursor_y)` return a row past screen.lines, so _render_primary_grid builds
        # a `target` LONGER than the signatures -> _grid_rows overcounts -> grid_top drifts and
        # later frames overwrite committed (immutable) scrollback. A caret cannot render below
        # the screen; _place_grid_cursor clamps at the document level for the same reason.
        cursor_y = min(screen.cursor.y, screen.lines - 1)
        all_runs = []
        last = cursor_y
        for y in range(screen.lines):
            runs = self._cached_row_runs(screen.buffer[y], columns)
            all_runs.append(runs)
            # A row is blank iff every rendered run is spaces. tui_cell maps
            # U+00A0 / tab / ideographic space to visible placeholders (non-space),
            # so a lone marked space keeps its row -- matching the old tui_cell test.
            if any(text.strip(' ') for text, _ in runs):
                last = y
        return all_runs, max(last, cursor_y)

    def _gridrow_blockdata(self, cell_runs):
        """(joined block text, _GridRow run tuples) for one row's (text, fmt) runs.
        Offsets/lengths are UTF-16 code units, to match Qt document positions and
        QSyntaxHighlighter.setFormat; each run keeps its SOURCE code point (which
        layout formats do not expose via charFormat) for hover / copy / transcript."""
        runs = []
        parts = []
        offset = 0
        no_newline = False
        for text, fmt in cell_runs:
            if fmt is _NO_NL_SENTINEL:
                # Synthetic no-trailing-newline marker (see _grid_row_runs): record it as
                # a block annotation and drop it -- it contributes no text, so the marker
                # never enters the document (unforgeable + copy-safe).
                no_newline = True
                continue
            length = len(text) + sum(ord(ch) > 0xFFFF for ch in text)   # UTF-16 units
            # _grid_row_runs always yields a real QTextCharFormat (pyrefly types it Optional).
            cp = fmt.property(_CP_PROP)  # pyrefly: ignore[missing-attribute]
            runs.append((offset, length, fmt, None if cp is None else int(cp)))
            parts.append(text)
            offset += length
        return ''.join(parts), runs, no_newline

    def _insert_grid_row(self, cursor, row, columns, cell_runs=None):
        """Insert one pyte row at the cursor as PLAIN text, recording its format
        runs on the block for the grid highlighter to paint. This is far cheaper
        than a per-cell cursor.insertText(text, fmt) on a distinct-colour board.
        `cell_runs` is the row's already-computed (text, fmt) runs (the reconcile
        signature) -- reused here to avoid a second _grid_row_runs classification
        pass over the same cells; None recomputes them (the rebuild/scrollback paths)."""
        if cell_runs is None:
            cell_runs = self._grid_row_runs(row, columns)
        block_pos = cursor.position()
        text, runs, no_newline = self._gridrow_blockdata(cell_runs)
        cursor.insertText(text)
        block = self.document().findBlock(block_pos)
        block.setUserData(_GridRow(runs, no_newline))
        self._grid_hl.rehighlightBlock(block)

    def _replace_grid_rows(self, start, cell_runs_list):
        """Rewrite the text + _GridRow of live grid blocks [start, start+len) IN
        PLACE, leaving the surrounding blocks untouched. Used when a frame keeps the
        same row count (a full-screen program repainting a band): editing only the
        changed blocks avoids deleting and re-inserting every row below the first
        change -- the dominant insertText/rehighlight cost when a top status line
        updates each frame. A row's rendered text holds no newline, so an in-place
        replace never changes the block count and block numbers stay stable."""
        doc = self.document()
        grid_top = doc.blockCount() - self._grid_rows
        for i, cell_runs in enumerate(cell_runs_list):
            num = grid_top + start + i
            text, runs, no_newline = self._gridrow_blockdata(cell_runs)
            cur = QTextCursor(doc.findBlockByNumber(num))
            cur.movePosition(QTextCursor.MoveOperation.StartOfBlock)
            cur.movePosition(QTextCursor.MoveOperation.EndOfBlock,
                             QTextCursor.MoveMode.KeepAnchor)
            cur.insertText(text)                 # replaces the selected old row text
            block = doc.findBlockByNumber(num)   # same block (no newline added)
            block.setUserData(_GridRow(runs, no_newline))
            self._grid_hl.rehighlightBlock(block)

    def _delete_grid(self, keep=0):
        """Remove the live grid down to its first `keep` blocks (default: all of
        it), plus the newline that joins the removed span to what precedes it, so
        the document ends at the kept block (or the scrollback) with no trailing
        empty block."""
        n = self._grid_rows - keep
        if n <= 0:
            return
        doc = self.document()
        first = doc.blockCount() - n
        cur = QTextCursor(doc.findBlockByNumber(max(0, first)))
        cur.movePosition(QTextCursor.MoveOperation.StartOfBlock)
        if first > 0:                     # also eat the newline before the span:
            # move the WHOLE cursor (anchor too) back over it, so the End
            # selection below starts before the newline. With KeepAnchor the
            # anchor stayed at the block start and the newline was never
            # selected, leaving the preceding row with a trailing newline --
            # a spurious empty block that double-spaced every scrolled row.
            cur.movePosition(QTextCursor.MoveOperation.PreviousCharacter)
        cur.movePosition(QTextCursor.MoveOperation.End,
                         QTextCursor.MoveMode.KeepAnchor)
        cur.removeSelectedText()
        self._grid_rows = keep

    def _render_primary_grid(self, screen):
        """Incrementally reconcile the scrolling (primary-screen) grid.

        Two properties keep this linear in output, not quadratic per PTY read:
        a row that has scrolled off the top of the live grid into pyte's history
        is IDENTICAL (same object) to the block already rendered for it, so its
        block is kept and reclassified as permanent scrollback (promotion)
        instead of deleted and re-appended; and the still-live grid rows are
        reconciled by a positional signature diff, so only the changed tail is
        re-rendered. A distinct-truecolour board therefore renders each row about
        once as it is drawn, not once per read."""
        columns = screen.columns
        # One cached cell pass yields both the per-row signatures and `last`, the
        # last non-blank / cursor row. `last` trims trailing blank rows BELOW the
        # cursor so the document ends at the prompt/last output; without it the full
        # grid pads ~screen.lines empty rows below and you can scroll into empty
        # space (Bug #64). Blankness is by RENDERED content (tui_cell), not
        # cell.data.strip(), so a lone U+00A0 / tab / ideographic-space placeholder
        # keeps its row rather than being trimmed away and hidden.
        all_runs, last = self._grid_signatures(screen)
        # Screen==viewport invariant (how xterm/VTE/kitty/alacritty avoid dup/blank rows on
        # resize): when committed scrollback sits ABOVE the live grid, render the FULL grid so
        # it fills the viewport and the committed old-frame rows stay above the fold. Trimming
        # trailing blanks there lets a SHORTER post-SIGWINCH repaint (a zoom-in on a
        # full-screen primary-buffer app that repaints its canvas) under-fill the viewport and
        # surface the promoted old rows as duplicates/blanks. Gate on pyte scrollback existing
        # (history.top) -- NOT blockCount > _grid_rows, which false-fires on a fresh grid (an
        # empty QPlainTextEdit document reports blockCount 1 while _grid_rows is 0). With no
        # scrollback above, keep the trim (Bug #64: no scrolling into empty space below a short
        # frame). A no-op in the common scroll case (cursor at the bottom -> last already
        # lines-1); it only changes a short frame that has history above.
        # Only fill when the block cap can actually hold the whole grid: under a
        # scrollback cap smaller than the viewport (reachable only via the raw
        # apply_scrollback API, never the shipped >=1000 choices) the padded trailing
        # blanks would evict the leading non-blank rows as Qt prunes to the cap, so fall
        # back to the trim there (content survives over a cosmetic fill).
        cap = self.document().maximumBlockCount()
        if screen.history.top and (cap == 0 or cap >= screen.lines):
            last = screen.lines - 1
        target = [screen.buffer[y] for y in range(last + 1)]
        tsig = all_runs[:last + 1]

        hist = screen.scrolled_rows()
        new_hist = self._new_history_rows(hist)
        # Promote the leading grid rows that have scrolled into history: their
        # blocks are already in the document, in order, so keep them as permanent
        # scrollback rather than re-render. Verify BOTH identity and that the
        # row's rendered runs still match what we stored -- a row mutated between
        # its last render and the scroll (all within one un-rendered read) is
        # then NOT promoted, so it can never be kept stale.
        promote = 0
        while (promote < len(self._grid_row_ids)
               and promote < len(new_hist)
               and self._grid_row_ids[promote] == id(new_hist[promote])
               and self._cached_row_runs(new_hist[promote], columns)
                   == self._grid_row_sig[promote]):
            promote += 1
        if promote != len(new_hist):
            # A scrolled-off row is not a promotable leading grid block -- a
            # screen clear, a cursor-addressed rewrite, or the first render of a
            # seeded view. Fall back to the correct full rebuild.
            self._delete_grid()
            self._append_scrollback(screen)
            self._append_grid(screen, last_row=last)
            self._set_grid_model(target, tsig)
            return
        self._grid_rows -= promote
        # The promoted rows are now permanent scrollback. Hold the current history
        # top by reference (which contains them), as _append_scrollback does, so an
        # evicted row's id cannot be recycled and its objects do not leak.
        self._top_rows = list(hist)
        self._reconcile_grid_tail(target, tsig, columns,
                                  self._grid_row_sig[promote:])

    def _reconcile_grid_tail(self, target, tsig, columns, cur_sig=None):
        """Bring the live grid to `target` by keeping the longest unchanged
        leading run of blocks and re-rendering only the divergent tail. `cur_sig`
        is the signatures of the blocks currently in the grid region (defaults to
        the whole recorded grid; the primary path passes the post-promotion
        slice)."""
        if cur_sig is None:
            cur_sig = self._grid_row_sig
        d = 0
        while d < len(cur_sig) and d < len(tsig) and cur_sig[d] == tsig[d]:
            d += 1
        if len(cur_sig) == len(tsig):
            # Same row count (a full-screen program repainting in place, the common
            # alt-screen case): keep the unchanged leading AND trailing blocks and
            # rewrite only the divergent middle band in place. A leading-prefix-only
            # match deletes and re-inserts every row below the first change, so a top
            # status line updating each frame re-inserted the whole grid every frame
            # -- the dominant insertText/rehighlight cost.
            n = len(tsig)
            s = 0
            while s < n - d and cur_sig[n - 1 - s] == tsig[n - 1 - s]:
                s += 1
            if d + s < n:
                self._replace_grid_rows(d, tsig[d:n - s])
            self._set_grid_model(target, tsig)
            return
        self._delete_grid(keep=d)
        self._append_grid_rows(target[d:], columns, tsig[d:])
        self._set_grid_model(target, tsig)

    def _append_grid_rows(self, rows, columns, runs_list):
        """Append `rows` as new grid blocks at the end of the document, reusing each
        row's already-computed signature (`runs_list`) so the append does not
        reclassify cells the reconcile just classified."""
        if not rows:
            return
        cur = self.textCursor()
        cur.movePosition(QTextCursor.MoveOperation.End)
        have = self.document().characterCount() > 1
        appended = 0
        for row, cell_runs in zip(rows, runs_list):
            if have:
                cur.insertText('\n')
            self._insert_grid_row(cur, row, columns, cell_runs)
            have = True
            appended += 1
        # Bump by the ACTUAL number appended, not len(rows): zip truncates to the shorter of
        # rows / runs_list, so len(rows) can exceed what was inserted and inflate _grid_rows
        # (drifting grid_top into committed scrollback). Still clamp to blockCount(): a
        # scrollback cap smaller than the grid makes Qt prune blocks as they are inserted, and
        # an over-counted _grid_rows would make the next _delete_grid compute a negative start.
        self._grid_rows = min(self._grid_rows + appended,
                              self.document().blockCount())

    def _set_grid_model(self, target, tsig):
        """Record which rows now occupy the grid blocks. If the scrollback cap
        pruned the oldest grid blocks (a scrollback smaller than one screen),
        only the trailing _grid_rows survive, so keep the model's tail in step."""
        ids = [id(r) for r in target]
        n = self._grid_rows
        if n < len(target):
            ids = ids[len(ids) - n:]
            tsig = tsig[len(tsig) - n:]
        self._grid_row_ids = ids
        self._grid_row_sig = tsig

    def _new_history_rows(self, current):
        """The history-top rows not yet rendered as scrollback, by IDENTITY.
        `_top_rows` holds references to the already-rendered set, so those objects
        stay alive and their id() cannot be recycled for a NEW row -- an id()-only
        set would risk dropping a new row whose id was reused after pyte evicted an
        old one (two LIVE objects always have distinct ids, so comparing a live
        `current` row's id against the held set is exact)."""
        seen = {id(r) for r in self._top_rows}
        return [r for r in current if id(r) not in seen]

    @staticmethod
    def _history_render_width(row, columns):
        """Render width for a scrolled-off HISTORY row: max(current columns, the row's
        own written extent). pyte's Screen.resize truncates only the LIVE buffer, never
        history.top, so a history row keeps the width it was written at. A shrink then a
        full-document rebuild (a theme / mode / colour / markings toggle, apply_scrollback,
        an alt-screen enter+leave, or a keep_screen restart -- all of which redraw
        scrollback from pyte's history via _reset_grid_view) would render each history row
        at the SMALLER screen.columns and silently DROP the off-screen-right content pyte
        still holds. Expanding to the row's own extent preserves it (reachable by horizontal
        scroll, as a real no-reflow terminal keeps it). For the common case (extent <=
        columns) this equals columns, so a promoted live row and a rebuilt one stay
        byte-identical (the incremental-vs-rebuild equivalence invariant)."""
        return max(columns, max(row.keys(), default=-1) + 1)

    def _append_scrollback(self, screen):
        """Append the newly scrolled-off history rows (identified by object, so
        only the new tail is rendered) at the end of the document."""
        current = screen.scrolled_rows()
        new_rows = self._new_history_rows(current)
        if new_rows:
            cur = self.textCursor()
            cur.movePosition(QTextCursor.MoveOperation.End)
            have = self.document().characterCount() > 1
            for row in new_rows:
                if have:
                    cur.insertText('\n')
                # A history row wider than the current grid (a shrink after it scrolled
                # off) renders at its OWN extent, so a full rebuild never truncates it.
                self._insert_grid_row(cur, row,
                                      self._history_render_width(row, screen.columns))
                have = True
        self._top_rows = list(current)

    def _append_grid(self, screen, last_row=None):
        """Append the live grid at the end of the document. last_row (the last row
        that carries content or holds the cursor) trims the trailing BLANK grid rows
        below the cursor in the primary/line-TUI view -- otherwise the full
        screen.lines grid pads the document with empty, scrollable rows below the
        last output, so you can scroll into empty space. A full-screen alt-screen
        program passes None and keeps all rows (it owns the whole fixed canvas)."""
        cur = self.textCursor()
        cur.movePosition(QTextCursor.MoveOperation.End)
        have = self.document().characterCount() > 1
        rows = screen.lines if last_row is None else last_row + 1
        for y in range(rows):
            if have:
                cur.insertText('\n')
            self._insert_grid_row(cur, screen.buffer[y], screen.columns)
            have = True
        # Actual block count, not rows: if the scrollback block cap is smaller than
        # the grid (a tiny /scrollback on a tall display), Qt prunes blocks as they
        # are inserted, and a stale _grid_rows would make the next _delete_grid
        # compute a negative start and wipe the whole document.
        self._grid_rows = min(rows, self.document().blockCount())

    def _place_grid_cursor(self, screen):
        if screen.cursor.hidden:
            # DECTCEM: the program hid the cursor. Stop drawing ours and erase a
            # previously-drawn one (leave _out_cursor where it was).
            if self._cursor_visible:
                self._cursor_visible = False
                self._update_cursor_region()
            return
        self._cursor_visible = True
        doc = self.document()
        grid_top = doc.blockCount() - self._grid_rows
        # Clamp cursor.y: pyte's resize() can leave it below a shrunk screen (the same OOB
        # class fixed in _grid_signatures). Unclamped, screen.buffer[cursor.y] fabricates a
        # blank defaultdict row -> the width sum below is 0 -> the caret is drawn at column 0
        # instead of its true column until the program's next redraw. Bounds BOTH the block
        # lookup and the per-cell width sum (the block lookup was already min()-clamped to the
        # last block; the row read below was not).
        cy = min(screen.cursor.y, screen.lines - 1)
        block = doc.findBlockByNumber(min(grid_top + cy, doc.blockCount() - 1))
        if block.isValid():
            # The caret's document offset is the WIDTH of the rendered cells left of
            # it, not the cell column: a cell that renders to more than one UTF-16 unit
            # (an astral glyph in show mode, a multi-codepoint placeholder) advances the
            # document by more than one position, so `+ cursor.x` drifts the caret left.
            # Sum each left cell's render width exactly as _insert_grid_row records it.
            col = min(screen.cursor.x, screen.columns)
            row = screen.buffer[cy]
            offset = sum(display_len(tui_cell(row[x].data, self._mode))
                         for x in range(col))
            pos = block.position() + offset
            tc = self.textCursor()
            tc.setPosition(min(pos, doc.characterCount() - 1))
            self.setTextCursor(tc)
            self._out_cursor = QTextCursor(tc)   # anchor our blinking cursor here (TUI)
            self._mark_cursor_moved(tc.position())   # solid while the caret MOVES; blinks idle
            # setTextCursor calls ensureCursorVisible, which follows the caret RIGHT when a
            # Show-mode wide glyph renders past the base-font cell width the grid advertised
            # to the child -- parking the view mid-grid and hiding column 0. A TUI grid is a
            # fixed viewport-wide canvas that always fits by construction, so column 0 must
            # stay visible -- the horizontal analog of the alt-screen top-pin (row 0). Unlike
            # a CLI line, which can genuinely exceed the width (so _paint_line follows the
            # caret when it must), the grid never scrolls horizontally: pin home every frame.
            hbar = self.horizontalScrollBar()
            if hbar is not None:
                hbar.setValue(hbar.minimum())

    # -- optional ANSI colours ------------------------------------------------
    def apply_colors(self, enabled):
        if bool(enabled) == self._colors:
            return
        self._colors = bool(enabled)
        self._sgr_reset()
        self._rerender()      # re-colour (or un-colour) the existing buffer too

    def colors_enabled(self):
        return self._colors

    # -- line-local editing escapes ------------------------------------------
    def apply_line_editing(self, value):
        """Switch the line-editing level (full / read-safe / append-only). See the
        `line_editing` entry in `30_defaults.conf` for what each level is for.

        The RENDERER change alone is not the whole setting: the child shell must also stop
        EMITTING redraws the renderer would now drop on the floor, or a completion reprints
        mangled instead of degrading to a plain append. So the matching terminfo entry is
        re-advertised to the running shell -- but ONLY when the entry actually changes (full
        uses `secure-terminal`; read-safe and append-only both use `secure-terminal-noedit`,
        so switching between those two is a display-only change). Same reachability guard as a
        CLI/TUI switch: only a login-shell CLI tab sitting at its prompt can be re-exported
        into, since `export TERM=...` is typed input and any other target gets it as data."""
        if value not in LINE_EDITING_MODES:
            value = 'full'
        if value == self._line_editing:
            return
        term_changed = (value == 'full') != (self._line_editing == 'full')
        self._line_editing = value
        self._rerender()      # replay the retained output under the new rule
        if not term_changed:
            return            # read-safe <-> append-only: same terminfo, display only
        if self._preview or self._tui or self._pid is None or self._command is not None:
            return
        if self.has_foreground_program():
            self._advise('Line editing changed for the display only: a program is '
                         'running and owns the terminal, so the shell was not told '
                         'about it. Change it again at a shell prompt (or open a '
                         'new tab) to update the shell too.')
            return
        self._reexport_term()

    def line_editing(self):
        return self._line_editing

    def _effective_colors(self):
        return self._colors and colors_allowed()

    # -- coloured risk markings (the box / <U+XXXX> badge, by risk class) -------
    def apply_markings(self, enabled):
        if bool(enabled) == self._markings:
            return
        self._markings = bool(enabled)
        self._rerender()      # re-colour (or un-colour) the existing markings

    def markings_enabled(self):
        return self._markings

    def _sgr_reset(self):
        # palette indexes (or None for default) + bold; folded by parse_sgr.
        self._sgr = {'fg': None, 'bg': None, 'bold': False}

    def _reset_vt_to_prompt_baseline(self):
        """Restore the terminal to a clean prompt baseline WITHOUT clearing the
        buffer/scrollback, so a program that exits -- or a restart_as_shell -- cannot
        leak its VT state into the returning shell prompt. Shared by the ordinary
        foreground-exit edge (_read_and_render) and restart_as_shell so BOTH routes
        leave the identical baseline (the reset asymmetry between them was the bug).

        Model state only, never the theme/contrast-guarded display colours:
        - the pyte screen (when one exists): the DEC/ANSI mode set back to a fresh
          screen's defaults -- which drops a stuck bracketed-paste bit (DEC 2004), an
          origin/reverse/autowrap-off mode, and any mouse DECSET pyte tracks; the
          scroll region (DECSTBM margins); a hidden cursor (DECTCEM); the SGR pen; the
          G0/G1 charset designation (an ESC ( 0 special-graphics selection would else
          render the shell's ASCII q/x/j/k/l/m/n as box-drawing at the prompt); the tab
          stops; the DECSC savepoints (so an ESC 8 cannot restore the charset/DECOM);
          and a DECCOLM (?3h) grid width;
        - the wrapper flags pyte does not model: mouse reporting, the CLI SGR pen,
          cursor visibility, and the OSC 4/10/11/12 palette override -- which, when one
          was set, also needs the theme QPalette restored + a repaint (the colour is
          baked into the QPalette and cached cell formats, not just the dict).

        A direct `screen.mode` assignment is used (not pyte set_mode/reset_mode) so the
        buffer + scrollback survive; because that bypasses pyte's cursor-visibility and
        SGR bookkeeping, cursor.hidden and cursor.attrs are cleared explicitly here.
        pyte does not model DECCKM (application cursor keys) or the application keypad,
        so those are outside this reset -- CLI strips them, TUI ignores them."""
        screen = self._screen
        if screen is not None:
            # The VT-state fields pyte's own Screen.reset() touches, applied WITHOUT its
            # buffer.clear() so the scrollback survives. A direct `mode` reassignment (not
            # pyte set_mode/reset_mode) is why cursor.hidden and the DECCOLM width below
            # must be undone by hand -- the assignment bypasses pyte's side effects.
            screen.mode = set(_DEFAULT_DEC_MODES)
            screen.margins = None
            screen.cursor.hidden = False
            screen.cursor.attrs = screen.default_char
            screen.charset = 0
            screen.g0_charset = pyte.charsets.LAT1_MAP
            screen.g1_charset = pyte.charsets.VT100_MAP
            # A DECSC savepoint (ESC 7) holds the charset + DECOM the program set; a later
            # ESC 8 would pop it back onto the clean prompt, re-selecting special-graphics.
            screen.savepoints.clear()
            if screen.saved_columns is not None:
                # DECCOLM (?3h) widened the grid to 132 and stashed the prior width; the
                # bare `mode` reassignment drops the bit but not the width, leaving the grid
                # wider than the pty. Restore the pre-DECCOLM width (buffer preserved).
                screen.resize(screen.lines, screen.saved_columns)
                screen.saved_columns = None
            screen.reset_tabstops()
        self._mouse_modes = set()
        self.setMouseTracking(False)
        self._mouse_report_btns = set()
        self._mouse_report_cell = None
        self._sgr_reset()
        self._cursor_visible = True
        if self._osc_palette:
            # An OSC 4/10/11/12 override outlives the dict: it is baked into the QPalette
            # (Base/Text) and the cached cell formats, so clearing _osc_palette alone leaves
            # the returning prompt in the program's colours. Restore the theme palette and
            # repaint, exactly as disabling osc_colors does (apply_osc). Guarded so an exit
            # with no override pays no repaint.
            self._osc_palette = {}
            self.apply_theme(self._theme)
            self._rerender()
        if self._clipboard_read == 'pending':
            # A program that raised an OSC 52 clipboard-READ consent dialog and then
            # exited to the prompt (this foreground-exit edge) or was replaced
            # (restart_as_shell) has abandoned that request. Drop the pending state so a
            # late "Allow" on the still-open dialog replies NO clipboard into the
            # RETURNING shell's pty (grant_clipboard_read treats a non-'pending' state as
            # stale and no-ops). Only the in-flight 'pending' is cancelled -- a decided
            # True/False (an explicit per-tab always-allow) is the user's standing choice
            # and survives across a foreground program's exit.
            self._clipboard_read = None

    def _reset_leftover_sgr(self, text):
        """Guard the shell prompt against a finished command's leftover colour.

        A program can set an SGR colour and exit without resetting it; a normal
        terminal then leaves it "stuck", bleeding into the shell's next prompt
        (here readable, contrast-guarded, but still the attacker's colour). Inject
        an SGR reset at each prompt-start marker so the prompt renders in the
        default palette; the program's own colour, before the marker, is untouched.
        The reset is a no-op when nothing is stuck, and a colour the prompt itself
        (a coloured PS1) sets after the marker still applies. Injected into the
        retained raw too, so a mode re-render stays consistent. Shells that do not
        enable bracketed paste simply keep the old (stuck-but-readable) behaviour."""
        if PROMPT_START in text:
            return text.replace(PROMPT_START, '\x1b[0m' + PROMPT_START)
        return text

    def _sgr_qcolor(self, val, default):
        """A parse_sgr colour value -> QColor: a 16-colour palette INDEX (int,
        honouring an OSC 4 override), a '#rrggbb' 256-colour / truecolor string, or
        None -> the default (or None)."""
        if val is None:
            return QColor(default) if default is not None else None
        if isinstance(val, int):
            return QColor(self._osc_palette.get(val, ANSI_PALETTE[val]))
        return QColor(val)                # '#rrggbb' from color_256 / truecolor

    def _format_for(self, state, structural=False, glyphless=False):
        """Build the QTextCharFormat for an SGR state dict, guarding against an
        unreadable foreground/background combination.

        A STRUCTURAL block/half-block glyph (U+2500-U+259F) IS its own pixels --
        there is no hidden text behind it to protect, so the fg-vs-bg readability
        guard must NOT run for it: a half-block colour ramp deliberately sets a
        cell's fg (its top pixel) and bg (its bottom pixel) near-equal, and clamping
        them would drop the truecolor background and band the gradient. For a
        structural glyph, fill both colours verbatim.

        `glyphless` (a whitespace-only run) likewise carries no foreground ink to
        hide, so the guard has nothing to protect -- running it only drops the
        program's background (a dark bg-only space in the light theme went white)."""
        fmt = QTextCharFormat()
        fg_i, bg_i, bold = state['fg'], state['bg'], state['bold']
        if fg_i is None and bg_i is None and not bold:
            return fmt
        base_bg, base_fg = THEMES.get(self._theme, THEMES['dark'])
        fg = self._sgr_qcolor(fg_i, base_fg)
        bg = self._sgr_qcolor(bg_i, None)
        if not structural and not glyphless:
            eff_bg = bg if bg is not None else QColor(base_bg)
            if too_close(_rgb(fg), _rgb(eff_bg)):
                fg = QColor(base_fg)          # never let the text vanish
                if bg is not None and too_close(_rgb(fg), _rgb(bg)):
                    bg = None                 # base text collides with the bg -> drop it
        fmt.setForeground(fg)
        if bg is not None:
            fmt.setBackground(bg)
        if bold:
            fmt.setFontWeight(QFont.Weight.Bold)
        return fmt

    def _fmt_from_key(self, key, glyphless=False):
        """QTextCharFormat for a cell's SGR key (a sorted-items tuple), or the
        default format for None. `glyphless` (a whitespace-only run) skips the
        fg-vs-bg readability guard so a bg-only space keeps the program's background
        (only meaningful on the plain-SGR path; a marking is a visible glyph).
        A (MARK_KEY, colour, codepoint) key colours a
        neutralized / revealed marking -- by its risk class (a class-name string),
        by the program's own SGR (an items-tuple, when colored markings are off but
        ANSI colours are on), or not at all (None) -- and carries the source code
        point so hover/click can describe it. Cached; a theme change clears it."""
        if key is None:
            return QTextCharFormat()
        if isinstance(key, tuple) and len(key) == 3 and key[0] == MARK_KEY:
            color = key[1]
            if not (isinstance(color, tuple) and color):
                # WS/TAB overlay flag, risk-class tint, structural or None: the shared
                # marking format (the review box renders these identically).
                return self._marking_format(key)
            fmt = self._line_fmt_cache.get(key)
            if fmt is None:
                # the program's own SGR items-tuple: a structural block/half-block glyph
                # SHOWN in its own SGR keeps its truecolor bg -- the contrast guard must not
                # band the gradient. Gate on Show: in a strict mode the same source glyph is
                # a neutralized placeholder that MUST keep the guard (else fg==bg hides it).
                fmt = self._format_for(
                    dict(color),
                    structural=(self._mode == 'show' and is_structural(key[2])))
                fmt.setProperty(_CP_PROP, key[2])
                return _cache_bounded(self._line_fmt_cache, key, fmt)
            return fmt
        cache_key = (key, 'glyphless') if glyphless else key
        fmt = self._line_fmt_cache.get(cache_key)
        if fmt is None:
            fmt = self._format_for(dict(key), glyphless=glyphless)
            return _cache_bounded(self._line_fmt_cache, cache_key, fmt)
        return fmt

    # -- mouse reporting (konsole/xterm parity) -------------------------------
    # A child that enables mouse tracking (1000/1002/1003) + SGR encoding (1006) has
    # its mouse and wheel events REPORTED to it, at the cell under the pointer, so a
    # mouse-aware UI (Claude Code, vim, htop, tmux) behaves as in konsole. Shift is
    # the LOCAL override throughout: Shift+wheel scrolls this terminal's scrollback,
    # Shift+click/drag selects text, Shift+middle pastes -- none of those are
    # forwarded. Only genuine user events are ever reported; there is no path from
    # program output to a report except the modes it explicitly set.
    _SGR_BUTTON = {
        Qt.MouseButton.LeftButton: 0,
        Qt.MouseButton.MiddleButton: 1,
        Qt.MouseButton.RightButton: 2,
    }

    def _mouse_input_allowed(self):
        """Whether output-armed mouse reporting may reach the child in the CURRENT mode.
        Mouse tracking is an OUTPUT-armed INPUT channel: untrusted output printing
        ?1000h/?1006h/?1004h arms _mouse_modes for ANY chunk (the scan is deliberately
        mode-agnostic, so the state tracks the child's request across a mode switch). In
        default CLI mode -- whose contract is "output cannot affect input" -- a click,
        drag, wheel or focus change must therefore NOT become pty bytes. Gate on
        tui_active() ONLY: _tui is set solely by apply_tui() (the user's explicit TUI
        mode) and is never output-armed, whereas _alt_screen is set by the child's
        ?1049h -- so trusting _alt_screen let output alone re-open this channel for a
        click/button/focus report (the wheel alternateScroll path is likewise gated on
        tui_active()). A full-screen program gets mouse input once the user is in TUI
        mode. Gate the CONSUMPTION here (re-evaluated per event); the scan is untouched."""
        return self.tui_active()

    def _mouse_report_on(self):
        """True when the child has enabled mouse tracking WITH SGR encoding AND the mode
        permits reporting, so its mouse/wheel events are reported. Shift (the local
        override) is checked per handler, not here."""
        return (bool(self._mouse_modes & _MOUSE_BUTTON_MODES)
                and _MOUSE_SGR_MODE in self._mouse_modes
                and self._mouse_input_allowed())

    def _event_cell(self, event):
        """1-based (col, row) of the terminal cell under a mouse/wheel event, for an
        SGR report -- the on-screen cell coordinate a real terminal sends. Clamped to
        the grid so a report never names a cell off the left/top edge or past the
        column count."""
        metrics = self.fontMetrics()
        char_w = metrics.horizontalAdvance('M') or 1
        off = self.contentOffset()
        margin = self.document().documentMargin()
        pos = event.position()
        # COLUMN from the geometric cell width: a click in an EMPTY cell must still report its
        # grid column (xterm parity), which a character hit-test cannot give. contentOffset().x
        # does NOT include the left document margin (unlike y), so col subtracts it here.
        col = int((pos.x() - margin - off.x()) // char_w) + 1
        # ROW from the REAL painted line pitch (_line_pitch), not fontMetrics().height():
        # QTextLine rounds the line UP by ~1px at some zooms (23px vs a 22px font height at
        # zoom 170), so a fontMetrics().height() step DRIFTS and, near a cell's lower edge in
        # the lower rows, names the row BELOW -- the off-by-one that left Claude Code's "jump
        # to bottom" pill non-clickable while the line ABOVE was. _line_pitch is the same
        # value the winsize rows are computed against, so hit-test and grid stay in step
        # (float, so a fractional pitch floors the same way the row count does). The geometric
        # step still EXTRAPOLATES a click below the content to a high row (then clamped to the
        # grid height), matching a real terminal's blank cells.
        row = int((pos.y() - off.y()) // self._line_pitch()) + 1
        cols = self._cols if self._cols and self._cols > 0 else self._MAX_LINE
        rows = self._rows if self._rows and self._rows > 0 else self._MAX_LINE
        col = min(col, cols) if col > 1 else 1
        row = min(row, rows) if row > 1 else 1
        return col, row

    def _button_code(self, base, mods, motion=False):
        """The SGR button byte: `base` (0/1/2 button, 3 none, 64+ wheel) plus the
        motion flag (+32) and the Ctrl (+16) / Alt (+8) modifier bits. Shift is NEVER
        encoded -- it is the local-selection override and never reaches a report."""
        if motion:
            base += 32
        if mods & Qt.KeyboardModifier.ControlModifier:
            base += 16
        if mods & Qt.KeyboardModifier.AltModifier:
            base += 8
        return base

    def _report_mouse(self, base, event, pressed, motion=False):
        col, row = self._event_cell(event)
        code = self._button_code(base, event.modifiers(), motion)
        self._write(sgr_mouse_report(code, col, row, pressed).encode('ascii'))

    def _mouse_reporting(self):
        """True when a press/motion/wheel must be REPORTED to the child: tracking +
        SGR are on AND no paste/copy review is up. Input to the child is suspended
        during a review (as keyPressEvent refuses keys), so the report paths -- which
        also TRACK the pressed button -- must not fire, or a press reported (or a
        button tracked) mid-review leaves the child an unmatched event."""
        return self._mouse_report_on() and not self._review_active

    def wheelEvent(self, event):
        mods = event.modifiers()
        if mods & Qt.KeyboardModifier.ControlModifier:
            delta = event.angleDelta().y()
            if delta:
                self.zoom_step.emit(1 if delta > 0 else -1)
            event.accept()
            return
        # Shift+wheel is the LOCAL override: it scrolls this terminal's own Qt
        # document instead of reporting to / scrolling the child, and so must precede
        # the reporting/application branches below. In CLI/normal mode that is the
        # scrollback. In the alt screen the document holds only the pinned grid
        # (primary scrollback behind a full-screen app is not yet exposed -- a konsole-
        # parity follow-up), so there it is a no-op rather than reaching history.
        if mods & Qt.KeyboardModifier.ShiftModifier:
            super().wheelEvent(event)
            return
        # ACCUMULATE the delta and act only past a notch (~120 units), carrying the
        # remainder -- a high-resolution trackpad streams many tiny deltas, so acting
        # on EACH would fire per micro-event (uncontrollable hyperscroll).
        self._wheel_accum += event.angleDelta().y()
        self._wheel_accum_x += event.angleDelta().x()
        if self._mouse_reporting():
            # Report the wheel as a real SGR wheel event at the cell under the pointer
            # (konsole/xterm): 64 up / 65 down, 66 left / 67 right. One event per notch
            # so the program scrolls line-by-line at its own granularity.
            for accum_attr, pos_btn, neg_btn in (
                    ('_wheel_accum', 64, 65), ('_wheel_accum_x', 67, 66)):
                accum = getattr(self, accum_attr)
                events = int(accum / 120)
                if events:
                    setattr(self, accum_attr, accum - events * 120)
                    base = pos_btn if events > 0 else neg_btn
                    for _ in range(min(abs(events), 8)):   # cap a single huge jump
                        self._report_mouse(base, event, pressed=True)
            event.accept()
            return
        # A full-screen program the user is VIEWING that did NOT request the mouse (a
        # plain pager in the alt screen): translate the wheel to arrow-key line scrolls,
        # like xterm's alternateScroll -- the surrogate it understands. ~3 lines per notch.
        # Gated on tui_active() as well as _alt_screen: _alt_screen alone is output-armed
        # (untrusted CLI output printing ?1049h sets it mode-agnostically), so without the
        # tui_active() check a plain wheel in default CLI mode would inject arrow bytes
        # into the child -- the same output-armed input channel the report path gates. In
        # CLI mode the wheel falls through to the local scrollback scroll below.
        if self._alt_screen and self.tui_active():
            lines = int(self._wheel_accum / 40)
            if lines:
                self._wheel_accum -= lines * 40
                # input suspended during a paste/copy review (as in _report_mouse):
                # drain the accumulator but do not write the arrow surrogate.
                if not self._review_active:
                    seq = b'\x1b[A' if lines > 0 else b'\x1b[B'
                    self._write(seq * min(abs(lines), 8))    # cap a single huge jump
            event.accept()
            return
        super().wheelEvent(event)

    def _child_term(self):
        """The child's TERM and terminfo dir for the CURRENT mode, decided BEFORE
        the fork (so no tic runs in the post-fork child). The shell is told, over
        the normal terminfo protocol, exactly what the mode can show:

        - CLI mode -> the restricted `secure-terminal` entry: no cursor addressing,
          no alternate screen. A program then LISTS completions plainly and never
          draws an in-place menu or full screen that line mode would strip into
          garbage. Falls back to xterm-256color if the entry does not resolve.
        - CLI mode, read-safe or append-only -> `secure-terminal-noedit`, which also
          cancels el/el1/cuf/cuf1/cub/hpa. Those four ops are STRIPPED in both levels,
          so advertising them would have the shell emit redraws we drop on the floor.
          cub1 (\b) stays advertised: it is a raw control byte (honoured in read-safe;
          neutralized display-side in append-only, which terminfo cannot express).
        - TUI mode -> xterm-256color, so full-screen programs (and ssh) work.

        The terminfo DIR is returned in BOTH modes (so TERMINFO_DIRS always resolves
        both entries), which lets a mode switch re-export TERM into the running shell
        without a restart (see apply_tui). An installed system also ships the entry
        in the system terminfo db (/usr/share/terminfo), so it resolves without
        TERMINFO_DIRS; this dir covers a source checkout. Safety never rests on TERM
        -- line mode strips every escape regardless."""
        tdir = cli_terminfo_dir()
        if not self._tui and tdir:
            if self._line_editing == 'full':
                return 'secure-terminal', tdir
            return 'secure-terminal-noedit', tdir
        return 'xterm-256color', tdir

    # -- child process over a pseudo-terminal ---------------------------------
    # A normal exec answers in microseconds (the child execs, or on failure writes one byte
    # then _exit). Only a pre-exec os.chdir into a dead/hung mount -- a session-restored,
    # user-editable cwd on an unresponsive NFS/automount -- stalls the handshake, and it
    # stalls UNINTERRUPTIBLY in the child. Bound the parent's wait so that never freezes the
    # Qt main thread: generous vs any live spawn, short vs a human's patience.
    _EXEC_HANDSHAKE_TIMEOUT = 5.0

    @staticmethod
    def _poll_ready(fd, events, timeout_s):
        """poll() one fd for `events` up to timeout_s; True if ready, False on timeout.
        poll(), NOT select(): an fd at/above FD_SETSIZE (1024, reachable with many tabs
        open) makes select() raise ValueError, but poll() handles any fd."""
        poller = select.poll()
        poller.register(fd, events)
        return bool(poller.poll(timeout_s * 1000))                 # poll() timeout is in ms

    def _await_exec(self, exec_r, pid):
        """Read the child's exec-detection handshake with a BOUNDED wait, so a child wedged
        in a pre-exec os.chdir (a restored cwd on a dead mount) cannot freeze the Qt main
        thread. Returns True when the tab must fail closed -- the exec FAILED (child wrote a
        byte) OR the child WEDGED before exec (the poll timeout fired) -- and False on a
        clean exec (the CLOEXEC pipe closed -> EOF). A wedged child is SIGKILLed (best
        effort: a D-state child dies the instant its blocked syscall returns, before it can
        exec) and left in _LIVE_PTY_PIDS for the SIGCHLD reaper, so no late-waking shell
        surprises the failed tab. Reachability CANNOT be predicted ahead of the chdir
        (os.stat uses AT_NO_AUTOMOUNT so it disagrees with chdir on an automount, and any
        path can be swapped after a probe), so bound the WAIT rather than guess."""
        if not self._poll_ready(exec_r, select.POLLIN, self._EXEC_HANDSHAKE_TIMEOUT):
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass    # already gone / unkillable -> the SIGCHLD reaper still evicts it
            return True
        return bool(os.read(exec_r, 1))

    def _spawn_child(self, grid=None):
        """Fork+exec the deferred child, sized to `grid` before it exec's. Fired by the
        first real geometry (resizeEvent/showEvent) or eagerly from the ctor when a test
        passes initial_grid. Every caller gates on `_spawn_pending` (so the several
        resizeEvents a show/maximize fires spawn only one child); it is cleared here."""
        self._spawn_pending = False
        self._start(self._spawn_command, grid=grid)
        if self._tui:
            # A tab that STARTS in TUI must enter the grid view (seed the pyte screen from
            # any restored scrollback, set _grid_shown and the scrollbar) or the first
            # output would clear the history unseeded and a later switch to CLI would not
            # rebuild the line document.
            self._sync_display()

    def _start(self, command, keep_screen=False, grid=None):
        term, terminfo_dir = self._child_term()
        # Parse in the PARENT so a malformed / whitespace-degenerate command (argv is
        # None) is known here, on EVERY path (CLI, IPC, GUI new-tab, session restore):
        # it must never become a login shell. restart_as_shell() refuses a malformed
        # tab, so the 127-exiting child below closes the tab instead of dropping to a
        # shell. The CLI (_parse_launch_args) additionally exits with a message pre-Qt.
        argv = _argv_for_command(command)
        self._command_malformed = argv is None
        # Exec-detection pipe: distinguish a program that ran and exited 127 (restart as
        # a shell, a real terminal's disposition) from a program that could NEVER exec --
        # a missing / non-executable -e binary -- which must fail CLOSED (close the tab,
        # no shell), like a malformed command. The write end is close-on-exec: a
        # successful execvp() closes it silently, so the parent reads EOF; a failed
        # execvp() writes one byte before _exit, so the parent reads it and knows the
        # child never became the requested program. This is subprocess.Popen's own
        # exec-failure handshake -- exit status 127 alone cannot tell the two apart.
        # os.pipe() fds are close-on-exec by default (PEP 446): both survive fork() into
        # the child, and a successful execvp() closes exec_w for us -- exactly what the
        # handshake needs.
        exec_r, exec_w = os.pipe()
        # Go-pipe barrier (parent -> child): the child blocks on this AFTER joining the
        # cgroup and BEFORE it exec's, so the parent can set the PTY winsize to the final
        # grid FIRST. The shell then draws its first prompt at the real width and there is
        # no corrective startup SIGWINCH (the duplicate-prompt race). The parent closes the
        # write end to release the child (EOF = go); a parent that dies first also closes
        # it, so the child never wedges. os.pipe() fds are close-on-exec (PEP 446).
        go_r, go_w = os.pipe()
        # Write end of the tab's cgroup.procs (None when isolation is off). The CHILD
        # writes its own pid here first thing, before it can fork, so a fork bomb is
        # bounded to the tab from birth. O_CLOEXEC drops it on a successful execvp.
        cg_fd = resource_isolation.open_procs(self._cg_path)
        # If pty.fork() itself fails (near the fd/proc limit, ENOMEM), the pipe fds
        # would leak for the life of the process -- compounding the very exhaustion
        # that triggered it. Close them and re-raise.
        try:
            pid, fd = pty.fork()
        except BaseException:
            os.close(exec_r)
            os.close(exec_w)
            os.close(go_r)
            os.close(go_w)
            if cg_fd is not None:
                os.close(cg_fd)
            raise
        if pid == 0:  # pragma: no cover
            # (no cover: this branch runs in the pty.fork child and immediately
            # execvp()s or os._exit()s, so the parent's coverage tracer never
            # receives its line data; the child setup is exercised end-to-end by
            # the widget tests that spawn a real command and read its output.)
            # Join the tab cgroup BEFORE anything else so this child and every
            # descendant are limited from the start; best-effort, never blocks exec.
            if cg_fd is not None:
                resource_isolation.place_pid(cg_fd, os.getpid())
            # Barrier: wait for the parent to size the PTY before exec'ing, so this child is
            # born at the final width (see the go-pipe above). Close our write copy first or
            # the read never sees EOF; then read until EOF (parent closed ITS write end).
            os.close(go_w)
            try:
                while os.read(go_r, 1):
                    pass
            except OSError:
                # Barrier read failed (pipe error/race) -- end it early and exec anyway;
                # a failed size handshake must not abort the just-forked child.
                pass
            os.close(go_r)
            os.environ['TERM'] = term
            if terminfo_dir:
                # prepend our dir; a trailing empty entry keeps the system defaults
                prev = os.environ.get('TERMINFO_DIRS', '')
                os.environ['TERMINFO_DIRS'] = terminfo_dir + ':' + (prev or '')
            # Scrub terminal-fingerprint vars + our own app-config vars from the child
            # (shared denylist, see sanitize.CHILD_ENV_SCRUB) so neither the host
            # emulator's identity nor this process's screenshot/solid-cursor/transcript
            # modes ride into the child, a host it ssh's into, or a NESTED secure-terminal.
            scrub_child_env()
            # We render 24-bit colour faithfully (with a contrast guard) in both
            # modes, so advertise it -- a fixed value, not inherited, so it is not a
            # fingerprint. Programs then emit truecolor instead of down-mapping.
            os.environ['COLORTERM'] = 'truecolor'
            # The decode side assumes UTF-8; make the child emit UTF-8 (else a wide-char
            # program renders each byte as <ffffffff>). No-op when the ambient locale is
            # already UTF-8.
            ensure_utf8_ctype()
            if argv is None:
                # Malformed / whitespace-degenerate command (argv computed in the
                # parent): fail closed -- exit 127, never a shell. restart_as_shell()
                # refuses this tab (self._command_malformed), so it CLOSES rather than
                # dropping to a login shell on IPC / GUI / a hand-edited session path.
                os._exit(127)
            if not argv:
                argv = [os.environ.get('SHELL') or '/bin/bash']
            if self._cwd:
                # restore a session tab's working directory; a vanished dir OR a
                # malformed one falls back to the inherited cwd rather than failing the
                # spawn. ValueError/UnicodeEncodeError: _cwd comes from session-restore
                # JSON validated only as a non-empty str, so an embedded NUL or a lone
                # surrogate reaches here -- os.chdir raises ValueError (a ValueError
                # subclass for the surrogate), which uncaught would crash this forked
                # child and spoof the exec-detection handshake below (parent reads EOF
                # and wrongly concludes exec succeeded).
                try:
                    os.chdir(self._cwd)
                except (OSError, ValueError):
                    pass   # keep the inherited cwd; a gone/malformed dir must not fail the spawn
            try:
                os.execvp(argv[0], argv)
            except (OSError, ValueError):
                # The requested program could not be run (missing / non-executable, or
                # ValueError from an embedded NUL in argv). Signal the parent through the
                # exec-detection pipe BEFORE exiting so it fails the tab closed instead
                # of dropping to a login shell (a bare `except OSError` let a NUL-bearing
                # argv escape unsignalled -> fail-open) -- a real
                # program that ran and exited 127 leaves this pipe empty (closed on a
                # successful exec) and still restarts as a shell.
                try:
                    os.write(exec_w, b'x')
                except OSError:
                    # Best-effort: a one-byte write to a pipe whose read end the parent
                    # is actively blocked on does not fail in practice. If it somehow
                    # did, the parent reads EOF and treats the exec as successful -- but
                    # we _exit(127) either way, so there is nothing to recover; never let
                    # a write error escape the child as an uncaught traceback.
                    pass
                os._exit(127)
        self._pid = pid
        # The child forked with its own copy of the cgroup.procs fd; drop the parent's
        # so it does not leak one fd per spawn (restart_as_shell re-opens it each time).
        if cg_fd is not None:
            os.close(cg_fd)
        os.close(go_r)          # parent's read copy; the child holds the other read end
        self._fd = fd           # _set_winsize (and the reader below) need the master fd
        # Size the PTY to the FINAL grid BEFORE releasing the child to exec, so the shell
        # (or a full-screen program) is born at the real width and there is no corrective
        # startup SIGWINCH / zsh reprint (the duplicate-prompt race), nor a raceful 0x0 for a
        # TUI child before _make_screen sizes it below. grid is the caller's real geometry
        # (initial_grid, or the first sizing); None on restart_as_shell, where the shown
        # widget's current grid is right. For a deferred TUI spawn grid == _tui_grid_size(),
        # so _make_screen re-applies the SAME size (a no-op) with no window at 0x0.
        grid = grid if grid is not None else (
            self._tui_grid_size() if self._tui else self._grid_size())
        self._set_winsize(*grid)
        os.close(go_w)          # release the child -> it chdir/execvp's at the sized grid
        # Parent: the write end is the child's; a successful exec closes it (CLOEXEC) ->
        # read EOF; a failed exec writes one byte -> read it. BOUNDED (see _await_exec): a
        # child wedged in a pre-exec os.chdir on a dead mount would otherwise block this read
        # on the Qt main thread forever, freezing the whole app; on timeout the wedged child
        # is killed and the tab fails closed instead.
        os.close(exec_w)
        try:
            self._command_exec_failed = self._await_exec(exec_r, pid)
        finally:
            os.close(exec_r)
        # Baseline the child's /proc exe now that the exec has succeeded: this is the real
        # binary of the shell (or -- PROGRAM) we launched, captured before the user can
        # `exec` anything. has_foreground_program compares the live exe against it to catch
        # a login shell REPLACED via the `exec` builtin (same pid + pgrp). exe is used, not
        # comm, because comm is child-writable (spoofable) and exe is not.
        self._spawn_exe = None if self._command_exec_failed else self._read_exe(pid)
        # Baseline the child's /proc start-time too: reap_pty_children (SIGCHLD) frees the
        # pid for OS reuse the instant the child exits, but self._pid is not cleared until
        # the EOF-driven _release_pty -- so in that window a pid-trusting reader must confirm
        # the pid still names THIS child. starttime (field 22) is unique per pid incarnation.
        self._spawn_starttime = (None if self._command_exec_failed
                                 else self._pid_start_time(pid))
        SecureTerminal._LIVE_PTY_PIDS.add(pid)   # the app SIGCHLD handler reaps it
        # self._fd was set right after fork (the winsize barrier needs it before release).
        # Close-on-exec: pty.fork()'s master fd is INHERITABLE by default, so a LATER tab's
        # forked shell would inherit THIS tab's pty master -- a program in that tab could then
        # scan /proc/self/fd and read another tab's output or inject keystrokes into it, a
        # cross-tab isolation break. set_inheritable(False) sets FD_CLOEXEC so a subsequent
        # execvp drops it. (The exec-detection pipe + cgroup fd are already close-on-exec.)
        os.set_inheritable(fd, False)
        flags = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, flags | os.O_NONBLOCK)
        self._notifier = QSocketNotifier(cast(Any, fd), QSocketNotifier.Type.Read, self)
        self._notifier.activated.connect(self._on_readable)
        if self._tui:
            if keep_screen and self._screen is not None:
                # restart_as_shell: preserve the exited program's primary buffer +
                # scrollback for the new shell. A fresh _make_screen would clear() the
                # document. Rebind only the parser to the surviving screen; the NEW pty was
                # already sized to `grid` (the current geometry) before the child was
                # released above, so no separate winsize is needed here.
                self._stream = _Utf8CharsetByteStream(self._screen)
                # SECURITY: the reused screen carries the EXITED program's DEC modes,
                # scroll region, hidden cursor and charset -- a fresh _make_screen would
                # not. restart_as_shell has already baselined them via
                # _reset_vt_to_prompt_baseline() before calling us (the sole keep_screen
                # caller); the buffer + scrollback are preserved. Do NOT re-scrub here.
            else:
                self._make_screen()

    def _on_readable(self):
        # A full-screen program can enter/leave the alternate screen during this read
        # (the _alt_screen flips inside _read_and_render). Snapshot around it and emit on a
        # real transition so the window can refresh the alt-state indicator live -- one site
        # here, rather than every _alt_screen assignment.
        _was_alt = self._alt_screen
        self._read_and_render()
        if self._alt_screen != _was_alt:
            self.alt_screen_changed.emit()
        # Refresh the live transcript file after output settles (debounced). No-op unless
        # SECURE_TERMINAL_TRANSCRIPT_FILE is configured.
        if self._transcript_file:
            self._transcript_timer.start()

    def alt_active(self):
        """True while a full-screen program holds the alternate screen in a TUI tab: the
        visible screen is that program's to repaint and the primary scrollback is hidden
        and frozen behind it. Gated on tui_active() -- _alt_screen alone is output-armed
        (see _child_raw_mode / the OSC gate), so it is meaningful only in TUI mode."""
        return self._alt_screen and self.tui_active()

    def _read_and_render(self):
        fd = self._fd
        if fd is None:
            # teardown race: the fd was closed before a queued notifier event
            # drained; os.read(None) would TypeError (uncaught below).
            return
        try:
            data = os.read(fd, self._PTY_READ_MAX)
        except BlockingIOError:
            return                        # nothing ready yet (non-blocking fd)
        except OSError:
            # After the child exits, reading a pty master raises EIO on Linux
            # rather than returning b''. Treat any read error as end-of-file, or a
            # level-triggered notifier on the errored fd spins a core forever.
            data = b''
        if not data:
            # The child exited. feed_chunk_carry may be holding a trailing run in
            # _esc_carry that MIGHT have been an incomplete escape awaiting more bytes
            # (CLI mode). No bytes are coming now, so flush it as the program's final
            # output rather than drop it silently: the line renderer strips a genuine
            # dangling control intro and shows the rest (e.g. 'ESC' + text -> the
            # text). An over-cap discard (_esc_drop) is intentionally-stripped and not
            # recovered. Empty in TUI mode, so this is a no-op there.
            if self._esc_carry:
                tail, self._esc_carry = self._esc_carry, ''
                self._raw += tail
                self._cap_raw()
                self._feed_line(tail, defer=False)
            if self._notifier is not None:
                self._notifier.setEnabled(False)
            self.shell_exited.emit()
            return
        # Real output arrived (the child exited above on empty). Signal it so the window
        # can mark a BACKGROUND tab as having unseen output. Idempotent downstream, so
        # firing per chunk is fine.
        self.activity.emit()
        # output arriving is how a returning prompt looks from here, so it is the
        # cue to retry a re-export deferred by a pending line. No-ops (one flag
        # test) unless a mode switch is actually waiting.
        self._flush_reexport()
        # Foreground-program True->False edge: a program that set VT state (bracketed
        # paste, mouse, charset, scroll region, palette, a hidden cursor) then exited must
        # not leak it into the returning shell prompt. Only NOTE the edge here; the alt
        # restore + baseline reset run BELOW, AFTER this chunk is fed -- so the exited
        # program's OWN tail in a coalesced read (a mouse DECSET, ESC ( 0, an OSC palette
        # right before it died) cannot re-arm the just-cleaned prompt.
        fg = self.has_foreground_program()
        exited = self._bracket_had_fg and not fg
        if fg != self._bracket_had_fg:
            # ANY foreground-program transition invalidates a HELD multi-line paste's
            # reviewed context, so drop the remainder proactively:
            #  - rising (bare prompt -> program): the held lines belonged to the shell
            #    prompt they were pasted at, not this program -- e.g. line 1 was sudo -i
            #    (the paste gesture also refuses while fg, but this clears it the moment
            #    the program appears).
            #  - falling (program -> bare prompt): a non-bracketed TUI child force-reviews
            #    a multiline paste and stages the remainder as ITS input; once it exits, a
            #    paste gesture at the RETURNING shell prompt would insert those
            #    program-reviewed lines as shell commands. Drop them when it is gone.
            self._staged_paste = []
        self._bracket_had_fg = fg
        text = self._decoder.decode(data)
        # The bell is rung where each mode consumes the stream, NOT here: in TUI via
        # pyte's BEL dispatch (_pyte_bell), in CLI on the carry-aware renderable text
        # (below). Ringing on the raw chunk would false-fire whenever a shell's OSC
        # title -- BEL-terminated -- split across a read, seeing the terminator as a
        # standalone bell.
        # Track whether a full-screen program holds the alternate screen. While it
        # does, keep the pyte screen fed even in line mode, so flipping to TUI mode
        # shows its current frame at once (no restart, the program keeps running).
        # Resolve enter/leave by LAST occurrence in the chunk, so a chunk that
        # carries both (one program quits and another starts) ends in the right
        # state rather than always enter-wins.
        # Scan a tail-carried probe so an alt-screen marker split across an os.read()
        # boundary is still seen (as the sync-2026 scan below does). F6.
        alt_probe = self._alt_scan_carry + text
        # Carry the incomplete-private-CSI tail of the JOINED probe (the str twin of the
        # TUI feed carry, _alt_partial_tail): slicing the joined buffer keeps the introducer
        # of a marker split across three or more reads ("\x1b[?1","04","9h" -> carry
        # "\x1b[?1" then "\x1b[?104"), and using the SAME incomplete-CSI rule as the byte
        # path means the two agree on a combined/numeric split marker (ESC[?47;1049h,
        # ESC[?01049h). A COMPLETE marker is not carried, so it is scanned once, not re-fired.
        _k = _alt_scan_partial_tail(alt_probe)
        self._alt_scan_carry = alt_probe[len(alt_probe) - _k:] if _k else ''
        entered = wants_full_screen(alt_probe)
        left = leaves_full_screen(alt_probe)
        if entered or left:
            # LAST occurrence wins (a chunk carrying both: one program quits, another starts).
            # Use the combined-CSI-aware scan, not exact-marker rfind, so ESC[?1047;1049h counts.
            last_enter = last_leave = -1
            for _s, _e, _kind in alt_screen_transitions(alt_probe):
                if _kind == 'enter':
                    last_enter = _s
                else:
                    last_leave = _s
            self._alt_screen = last_enter > last_leave
            # Drop any stale wheel-scroll remainder at an alt-screen transition:
            # a leftover sub-line delta must not carry into the next full-screen
            # session, where the first small wheel event could cross the per-line
            # threshold and emit a spurious arrow key. BOTH axes feed the SGR wheel
            # report, so clear the horizontal remainder too (else a spurious ESC[<66/67).
            self._wheel_accum = 0
            self._wheel_accum_x = 0
            if not self._alt_screen:
                self._tui_hint_shown = False   # a later full-screen app re-advises

        # Track the child's mouse-reporting request (button/motion tracking + SGR
        # encoding), carrying an escape split across this read boundary so a divided
        # DECSET is not missed. The SCAN is deliberately mode-agnostic: a full-screen
        # program requests the mouse whether or not this terminal is showing its frame,
        # so the state must persist across a mode switch. What is mode-gated is the
        # CONSUMPTION -- clicks/drags/motion/wheel/focus only become pty reports when
        # _mouse_input_allowed() (TUI mode or a live alt screen), so untrusted CLI-mode
        # output cannot arm an input channel in the "output cannot affect input" mode.
        mouse_body = self._mouse_scan_carry + text
        mouse_body, self._mouse_scan_carry = split_trailing_escape(mouse_body)
        self._mouse_modes = scan_mouse_modes(mouse_body, self._mouse_modes)
        # Any-event tracking (1003) needs button-less pointer motion, which Qt only
        # delivers when the widget has mouse tracking on. Enable it exactly while the
        # child asks, so no motion is watched otherwise.
        self.setMouseTracking(_MOUSE_MOTION_MODE in self._mouse_modes)

        # Synchronized output (DECSET 2026): resolve the LAST marker, carrying the
        # tail so a marker split across reads is still seen. Apply BEGIN now (drop a
        # pending partial paint, take the hold); defer END until AFTER pyte is fed
        # the closing chunk, so _end_sync_update paints the COMPLETED frame.
        probe = self._sync_scan_carry + text
        # Same as the alt-screen carry above: slice the joined probe, so a marker
        # spanning three or more reads keeps its introducer.
        self._sync_scan_carry = probe[-(len(_SYNC_BEGIN) - 1):]
        sync_end = False
        if _SYNC_BEGIN in probe or _SYNC_END in probe:
            if probe.rfind(_SYNC_BEGIN) > probe.rfind(_SYNC_END):
                # (Re)arm on ENTER, or when an END preceded this BEGIN in the same
                # read (a NEW frame) -- but NOT on a bare repeated BEGIN while held,
                # which must not extend the watchdog's bound.
                if not self._sync_update or _SYNC_END in probe:
                    self._sync_update = True
                    self._render_timer.stop()  # drop a pending partial paint
                    self._sync_timer.start(150)   # bound an update that never closes
                else:
                    self._sync_update = True
            else:
                sync_end = True

        # Feed pyte ONLY in TUI mode -- never in the safe CLI mode, so the escape
        # interpreter is kept out of the default path. On CLI->TUI the screen is
        # rebuilt from the retained raw output (see _seed_grid), so no CLI-period
        # output is lost. _feed_stream handles the alternate-screen snapshot/restore
        # inline (at the byte boundary), so this works for live output and the seed.
        if self.tui_active():
            if self._screen is None:
                self._make_screen()
            # Hold back a possible split alt-screen marker tail so _feed_stream never
            # snapshots/restores on HALF a marker; it is reunited with the next read
            # (flushed at EOF below). F6.
            feed = self._alt_feed_carry + data
            k = _alt_partial_tail(feed)         # hold back ONLY a split-marker tail
            self._alt_feed_carry = feed[len(feed) - k:] if k else b''
            stream = feed[:len(feed) - k] if k else feed
            if self._feed_prompt_aware(stream):
                # ONLY when this read hit the _ALT_TRANSITIONS_MAX cap: past the cap the
                # snapshot machine STOPPED mutating while the flag's scan ran unbounded, so a
                # >cap flood strands the flag vs _alt_saved -- flag False + a held snapshot
                # wedges the next genuine _alt_enter's nesting guard (its primary is never
                # snapshotted, the stale one is restored on exit -- corrupt scrollback) and is
                # skipped by the exited-owner cleanup below; flag True + no snapshot arms alt
                # rendering/mouse with nothing to restore. Bind the flag to the authoritative
                # machine state. NOT on a normal read: there the scan resolves combined/numeric
                # split markers (ESC[?47;1049h, ESC[?01049h) the byte-feed carry misses, so the
                # scan flag is the better source and must not be clobbered.
                self._alt_screen = self._alt_saved is not None
        else:
            self._alt_feed_carry = b''          # CLI mode does not stream-feed; drop any tail
        if sync_end:
            self._end_sync_update()            # closing chunk fed -> paint the frame

        # OSC side-effects (title, notify, clipboard, colours, cwd, iTerm2) are a
        # TUI-mode feature, each honored only when the user enabled it.
        if self.tui_active() and self.any_osc_enabled():
            self._handle_osc(data)

        # The foreground program has GONE (owner dead: a Ctrl-Z SUSPENDED alt owner is
        # still alive, so its held frame AND its modes are kept for resume). Now that this
        # chunk is fully applied -- so the exited program's OWN tail cannot re-arm what we
        # clear -- leave a stranded alt screen, then restore the clean VT baseline. Same
        # baseline restart_as_shell restores; the two exit routes must not diverge.
        if exited and self._alt_owner_dead():
            if self._alt_screen:
                self._alt_leave()
                self._alt_screen = False
                self._alt_view = False
                self._alt_owner_pgrp = None
            self._reset_vt_to_prompt_baseline()

        # Track WHO armed bracketed paste (DEC 2004) now that this chunk (and any exit
        # reset above) is fully applied. On the bit's RISING edge, snapshot the foreground
        # pgid leader's /proc exe -- an unforgeable identity (see _read_exe). An in-place
        # exec of that program keeps the pgid, so no fg transition ever clears 2004, but the
        # exe flips: the mismatch is what _bracketed_paste_active checks so a successor that
        # never asked for bracketed paste cannot inherit the trust. /proc is read only on the
        # rising edge (rare); a bare re-send while already armed keeps the original owner.
        if self._screen is not None:
            if _BRACKETED_PASTE_MODE in self._screen.mode:
                if self._bracket_owner is None:
                    _bpg = self._foreground_pgrp()
                    self._bracket_owner = ((_bpg, self._read_exe(_bpg))
                                           if _bpg is not None else None)
            else:
                self._bracket_owner = None

        # Retain the raw output in BOTH modes -- for a mode re-render (TUI->CLI)
        # and for seeding the TUI grid (CLI->TUI) -- so neither switch loses output.
        text = self._absorb_caret(text)         # drop a shell's duplicate ^C echo

        if self._grid_mode():
            # Advise on a refused OSC in TUI too, so the yellow banner is symmetric with
            # CLI (an enabled type is honored by _handle_osc above and gated out of the
            # advisory inside _notice_osc). Feed the RAW read bytes -- _notice_osc scans
            # and reassembles off bytes, exactly as _handle_osc does.
            self._notice_osc(data)
            # Keep the retained raw prompt-clean, like the CLI branch below, so a TUI
            # re-render (replayed through _feed_stream from _raw) does not re-stick a
            # finished command's leftover colour onto the prompt.
            self._raw += self._reset_leftover_sgr(text)
            self._cap_raw()
            # hold the paint during a synchronized update (the model keeps updating);
            # _end_sync_update renders the completed frame.
            if not self._sync_update:
                if self._shot:
                    self._render_tui()           # shot mode: render NOW (byte-stable capture)
                else:
                    self._schedule_render()
            return

        # CLI line mode: display through the escape-stripping pipeline. Prepend any
        # escape tail held back from the previous chunk and hold back a new
        # incomplete tail, so a sequence split across reads (a long OSC title is the
        # usual victim) is never leaked as literal text. An over-long string
        # sequence (a Sixel image is the worst case) switches to a discard state so
        # it is stripped whatever its length, without buffering it unbounded.
        text, self._esc_carry, self._esc_drop, self._esc_dropped = feed_chunk_carry(
            text, self._esc_carry, self._esc_drop, self._esc_dropped)
        # A long unterminated string sequence keeps suppressing output (nothing is
        # rendered, so no escape byte leaks). That is safe but LOOKS like a freeze,
        # so once the suppressed run passes the configured threshold, fire a one-time
        # notice (the window de-dups per tab). Re-arm when the run ends.
        if not self._esc_drop:
            self._esc_notified = False
        elif (self._escape_limit and not self._esc_notified
              and self._esc_dropped >= self._escape_limit):
            self._esc_notified = True
            self.escape_suppressed.emit()
        # Ring on a standalone BEL (a real bell) in the carry-reassembled text.
        # feed_chunk_carry has rejoined a split sequence, so has_bell() -- which
        # strips complete OSC/DCS sequences before looking for a BEL -- never
        # false-fires on a shell's BEL-terminated title, split across reads or not.
        if self._bell_channels and has_bell(text):
            self._ring()
        # An OSC (ESC ]) is refused in CLI mode; advise each distinct TYPE seen. The
        # TUI grid branch calls the SAME helper on the SAME raw read bytes, so the
        # advisory is symmetric across modes (an OSC refused in CLI is equally refused in
        # the fixed TUI grid). It carries the raw stream itself (_notice_carry) and
        # surfaces an over-cap OSC generically, so padding past the cap cannot evade the
        # notice -- no separate feed_chunk_carry discard emit is needed here.
        self._notice_osc(data)
        # Reset a finished command's leftover colour before it reaches the shell's
        # next prompt. Injected into the retained raw too, so a later mode
        # re-render reproduces the clean prompt rather than re-sticking the colour.
        text = self._reset_leftover_sgr(text)
        self._raw += text
        self._cap_raw()                     # drop the oldest output
        self._feed_line(text, defer=True)   # coalesce the paint to ~60fps
        # A program that draws in place -- a full-screen app (htop, vim, on the
        # alternate screen) OR an in-place vertical repaint without it (the shell's
        # interactive completion menu, a progress grid, a cursor-addressed TUI) --
        # is unusable in line mode, whose append-only renderer strips the redraw and
        # leaves garbage. Point the user at TUI mode once per such program. The
        # repaint case (zsh/readline menu-select especially) uses no alternate
        # screen, so wants_full_screen alone misses it.
        if not self._tui_hint_shown and (
                entered or wants_screen_repaint(text)
                or (wants_line_clears(text) and self.has_foreground_program())):
            self._tui_hint_shown = True
            self._advise('This program is drawing in place -- a full-screen '
                         'interface, or a completion menu or progress display that '
                         'repaints -- which the safe CLI mode cannot show. Turn on '
                         'TUI mode to see it.')
        # In read-safe / append-only the child runs under `secure-terminal-noedit`,
        # which cancels el/el1 on top of the base entry's cup/cuu/smcup -- so
        # every escape-based detector above is structurally dead: a curses program
        # emits no alternate screen, no cursor motion and no EL burst, and the
        # advisory would never fire at all. Fall back to a terminfo-independent
        # signal: the pty in raw mode with a program (not the shell's own line
        # editor) in the foreground means that program is driving the screen
        # itself. Used only outside 'full', so an ordinary readline REPL in full
        # CLI mode -- which line editing renders fine -- is not nagged.
        elif (not self._tui_hint_shown and self._line_editing != 'full'
                and self.has_foreground_program() and self._child_raw_mode()):
            self._tui_hint_shown = True
            self._advise('This program has taken over the keyboard and is drawing '
                         'its own screen. With line editing off the safe CLI mode '
                         'shows almost nothing it draws. Turn on TUI mode to see '
                         'it.')
        # A whole-screen clear or reset (from `clear`, Ctrl+L or `reset`) is a
        # no-op here BY DESIGN: line mode is append-only, so nothing -- not a
        # program, not a stray clear -- can erase what you have already seen. Note
        # it once per tab, so a clear that "did nothing" is explained rather than
        # a silent surprise. Skipped when a full-screen or repainting program is on
        # (its own TUI advisory covers it, and there its clear is part of drawing).
        elif (not self._clear_notice_shown and wants_clear(text)
                and not self._alt_screen and not entered
                and not wants_screen_repaint(text)):
            self._clear_notice_shown = True
            self._advise('A program tried to clear the screen. The safe CLI mode '
                         'keeps output append-only, so nothing can erase what you '
                         'have already seen. Turn on TUI mode if you need a program '
                         'to control the screen.')

    def _feed_prompt_aware(self, stream):
        """Feed TUI output, treating the shell's bracketed-paste prompt-start
        specially. At every prompt-start we inject an SGR reset so a finished
        command's leftover colour cannot tint the prompt (the CLI path does this in
        _reset_leftover_sgr). When the PRIMARY-screen cursor sits mid-line with
        prompt text still to follow (bash order: the marker precedes the prompt) we
        ALSO inject a CR/LF, so the prompt starts on its own row instead of gluing
        onto a command's un-terminated last line -- the TUI mirror of the CLI
        feed_line_edits nicety (sanitize.py). Skipped on the alt screen (a
        full-screen program owns the rows), at column 0 (nothing to break), when the
        line already filled the width (pyte wraps the prompt itself), and in the zsh
        order where the marker trails the prompt (nothing printable follows) -- the
        same guard the CLI uses. Feeding per prompt segment keeps _alt_saved and the
        cursor current at each boundary (unlike a blanket replace). Returns True iff any
        feed hit the alt-transition cap (see _feed_stream)."""
        if _PROMPT_START_BYTES not in stream:
            return self._feed_stream(stream)
        parts = stream.split(_PROMPT_START_BYTES)
        capped = self._feed_stream(parts[0])
        for part in parts[1:]:
            prefix = _SGR_RESET_BYTES
            scr = self._screen
            if (scr is not None and self._alt_saved is None
                    and 0 < scr.cursor.x < scr.columns
                    and _printable_follows(part.decode('latin-1'), 0)):
                # Flag the un-terminated row for the left gutter, then break (mirrors the
                # CLI cell path). The flag rides the pyte ROW OBJECT, so it scrolls into
                # history with the row (identity preserved) rather than living as cell
                # content -- unforgeable and copy-safe. The row cache compares the flag, so
                # the next frame re-renders the row and stamps the gutter annotation.
                y = min(scr.cursor.y, scr.lines - 1)
                scr.buffer[y].no_newline = True
                prefix = b'\r\n' + prefix
            capped = self._feed_stream(prefix + _PROMPT_START_BYTES + part) or capped
        return capped

    def _feed_stream(self, data):
        """Feed bytes to pyte, handling alternate-screen enter/leave INLINE so the
        primary screen is snapshotted/restored at the exact byte boundary. This is
        used for live output AND the seed replay, so bytes after a leave (the
        shell's next prompt) land on the RESTORED primary, and a full-screen
        program's frames never pollute the scrollback -- pyte itself has no alt
        buffer. Returns True iff the per-read transition CAP was hit (a >cap flood), so
        the caller can reconcile the alt-screen flag to the machine; a normal read returns
        False and leaves the flag's scan result intact."""
        if self._stream is None:
            return False
        pos = 0
        transitions = 0
        capped = False
        # Each enter/leave snapshots or clears the whole screen (pyte has no alt buffer). A
        # process flooding alternating ?1049h/?1049l in one read could otherwise force thousands
        # of full-screen deepcopies and freeze the GUI, so bound the snapshot/restore work per
        # read: past the cap, feed the remainder as ordinary bytes (a real program redraws its
        # own frame). _alt_transitions_bytes is a SINGLE regex pass -> O(n), not a scan-DoS.
        for (end, kind) in _alt_transitions_bytes(data):
            if transitions >= self._ALT_TRANSITIONS_MAX:
                capped = True                        # more transitions than we snapshot/restore
                break
            self._feed_bytes(data[pos:end])          # up to and incl. the alt-screen CSI
            if kind == 'enter':
                self._alt_enter()
            else:
                self._alt_leave()
            transitions += 1
            pos = end
        self._feed_bytes(data[pos:])                 # the remainder (or the whole chunk)
        return capped

    def _feed_bytes(self, chunk):
        """Feed one segment to the pyte parser, containing any error -- pyte parses
        untrusted output and a version quirk (private SGR from htop/vim/tmux) must
        never crash the terminal, worst case a rendering glitch, never a core dump."""
        if not chunk or self._stream is None:
            return
        try:
            self._stream.feed(chunk)
        except Exception:  # noqa: BLE001
            # pyte parses untrusted output: a version quirk (private SGR) or a
            # HOSTILE CSI parameter longer than sys.get_int_max_str_digits() (4300
            # on 3.11+, which pyte's `int(param)` raises ValueError on) must never
            # crash us. But a generator that raised is EXHAUSTED -- every later
            # feed() would then raise StopIteration and be swallowed too, silently
            # and PERMANENTLY desyncing this tab's TUI screen (all further cursor /
            # SGR / clear / text updates dropped). Rebuild the parser so rendering
            # recovers on the next feed; the screen state lives on self._screen and
            # is untouched, so only the crashing byte's in-flight parse is lost.
            self._stream = _Utf8CharsetByteStream(self._screen)

    def _alt_owner_dead(self):
        """True when the pgrp that entered the alt screen from output no longer
        exists, so its alt frame is stale leftover to clear; False when it is still
        alive (a SUSPENDED full-screen program whose held frame must be kept). An
        unknown owner (None) is treated as dead -- there is nothing live to protect."""
        pg = self._alt_owner_pgrp
        if pg is None:
            return True
        try:
            os.killpg(pg, 0)
        except ProcessLookupError:
            return True                   # the program that drew the alt frame is gone
        except OSError:                   # pragma: no cover -- defensive: a pgrp we cannot
            return False                  #   signal (EPERM); exists but not ours -> keep it
        # Something answers to the pgid -- but a reaped owner's pgid can be REUSED by an
        # unrelated process (a new group leader has pid == pgid), which killpg(pg, 0) would
        # read as "owner still alive" and keep a stale frame. If a live leader now holds the
        # pgid with a DIFFERENT start-time than the owner had, the original owner is gone.
        if self._alt_owner_start is not None:
            cur = self._pid_start_time(pg)
            if cur is not None and cur != self._alt_owner_start:
                return True               # a different process reused the pgid -> owner dead
        return False                      # alive (running or stopped) -> keep the frame

    def _alt_enter(self):
        """A full-screen program took the alternate screen: snapshot the primary
        screen so it can be restored intact on exit (pyte has no alt buffer)."""
        if self._alt_saved is not None or self._screen is None:
            return                        # already in the alt screen; do not nest
        # Record the pgrp that entered alt, so a leftover alt frame from an EXITED
        # program (a `cat` of ?1049h with no ?1049l) can be told apart from a still
        # alive SUSPENDED program's held frame when the shell later regains the fg.
        self._alt_owner_pgrp = self._foreground_pgrp()
        # Capture the owner's leader start-time too, so _alt_owner_dead can tell the ORIGINAL
        # owner from an unrelated process that reused the pgid after it exited (a killpg(pg, 0)
        # liveness check alone would read a reused pgid as "owner still alive" and keep a stale
        # alt frame). None if unreadable -> _alt_owner_dead falls back to the liveness check.
        self._alt_owner_start = (self._pid_start_time(self._alt_owner_pgrp)
                                 if self._alt_owner_pgrp is not None else None)
        # Freeze the primary scrollback text NOW, so 'Save Transcript' keeps returning it
        # while the program runs instead of the ephemeral alt grid. Render the pyte model
        # to the document FIRST: _feed_stream fed the pre-marker primary bytes (this read's
        # output right up to the switch) to pyte before calling us, but rendering is
        # debounced, so a bare document walk would drop that final unpainted primary output.
        # Force the PRIMARY render path: _read_and_render already flipped _alt_screen on for
        # this read, and _render_tui_body's alt branch renders ONLY the live grid and
        # _reset_grid_view()s away the carried-in scrollback -- which would drop the
        # pre-existing history from the frozen primary (keeping only the visible rows).
        # This forced primary render dirties the live document (primary content, incl.
        # scrollback history) and, via _render_tui_body's else branch, leaves _alt_view
        # False. Two deliberate points, both fixing the reported viewport "jump" when a
        # full-screen program RE-ENTERS the alt screen -- nano's rmcup+smcup on a
        # SIGWINCH/resize: ?1049l then ?1049h in one read, no render between, so _alt_leave
        # left _alt_view True:
        #  - Restore ONLY _alt_screen, never _alt_view. Leaving _alt_view False makes the
        #    next alt render _reset_grid_view() this primary content away; restoring a
        #    pre-existing True skips that reset and STACKS the grid under the leftover
        #    scrollback (blockCount > grid rows -> a frame pushed off the top-pin it fights).
        #  - _alt_snapshotting keeps the vscrollbar OFF for this render. A shown AsNeeded bar
        #    narrows the viewport -> resizeEvent -> new child winsize -> SIGWINCH -> the
        #    program repaints (re-enters here) -> the bar toggles again: a non-stop
        #    winsize/repaint loop.
        if self._grid_mode():
            _was_alt = self._alt_screen
            self._alt_screen = False
            self._alt_snapshotting = True
            try:
                self._render_tui()
            finally:
                self._alt_screen = _was_alt
                self._alt_snapshotting = False
        self._alt_primary_text = self._walk_document_text()
        s = self._screen
        self._alt_saved = (
            copy.deepcopy(s.buffer),
            s.history._replace(top=copy.copy(s.history.top),
                               bottom=copy.copy(s.history.bottom)),
            copy.copy(s.cursor))
        # Only non-empty when a selection or freeze held the render above.
        self._alt_saved_unrendered = (s.unrendered_rows, s.evicted.copy())
        # Snapshot the primary's margins too (immutable, so no copy). A full-screen alt
        # program that sets a DECSTBM scroll region and exits WITHOUT resetting it would
        # otherwise leave the region set on this shared Screen -- leaking into the primary
        # shell and permanently disabling the scrollback-preserving shrink (which gates on
        # margins is None). _alt_leave restores this.
        self._alt_saved_margins = s.margins
        # Entry grid size: the buffer/cursor snapshot above is at THIS size. A window resize
        # during the alt session leaves the shared Screen at a different size, so _alt_leave
        # replays that resize onto the restored primary (see there).
        self._alt_saved_size = (s.lines, s.columns)
        # The snapshot above hid the scrollbar while _alt_screen was False, so the later
        # alt paint no longer toggles the bar -- and the resize that reclaims the bar's
        # column for the (wider, scrollback-free) alt canvas never fires. Reconcile the
        # winsize to the alt geometry now, so a full-screen program launched from a
        # scrolled-back shell gets the FULL width, not one column short. A no-op on a
        # re-enter (already alt-width), so it does not revive the winsize/repaint loop.
        if self._grid_mode():
            self._sync_tui_size()

    def _alt_leave(self):
        """A full-screen program left the alternate screen: restore the primary
        screen and rebuild the view, so the pre-program screen is back and the
        scrollback is clean."""
        if self._alt_saved is None or self._screen is None:
            return
        # FROZEN: the view is a paused snapshot and the paint is suppressed, yet the pty read
        # (hence this _alt_leave) keeps running under the freeze. Skip every DOCUMENT-touching
        # step -- the forced render below is a no-op while frozen, and the _reset_grid_view()
        # further down would BLANK the frozen frame with nothing to repaint it. The MODEL is
        # still restored below, and unfreeze's _rerender(full=True) rebuilds to the live frame.
        # Tradeoff: a full-screen session that ends while the view is frozen leaves no
        # final-frame transcript snapshot -- acceptable versus a blanked view.
        if not self._frozen:
            # Append ONE final-frame snapshot of the full-screen session as a bounded record,
            # so 'Save Transcript' keeps a trace of what was displayed without logging every
            # frame. Render the alt screen to the document FIRST (same debounce reason as
            # _alt_enter): the whole enter/draw/leave can arrive in one read before the render
            # timer fires, so a bare walk would snapshot a stale (or empty) frame, not the
            # program's actual last screen.
            # Force the ALT render branch (mirror of _alt_enter forcing the primary branch):
            # _read_and_render already flipped _alt_screen OFF for this leaving read, so an
            # unguarded render here would take the primary branch on the still-alt screen and
            # PROMOTE the alt program's history.top as scrollback -- inflating the snapshot with
            # the whole pre-program shell scrollback (a Save-Transcript that lies about what was
            # shown). The alt branch renders only the final grid frame.
            if self._grid_mode():
                _was_alt = self._alt_screen
                self._alt_screen = True
                try:
                    self._render_tui()
                finally:
                    self._alt_screen = _was_alt
            self._append_exit_snapshot(self._walk_document_text())
        self._screen.buffer, self._screen.history, self._screen.cursor = \
            self._alt_saved
        self._screen.unrendered_rows, self._screen.evicted = self._alt_saved_unrendered
        # Reconcile the restored primary to a size the window CHANGED during the alt session.
        # _alt_saved is the ENTRY-size snapshot, but a resize while the full-screen program ran
        # left self._screen at a different size; restoring buffer/cursor verbatim would strand
        # the cursor (and the shell's prompt row) off a shrunk screen -- next linefeed clamps and
        # new output lands mid-screen. Replay the resize through the canonical scrollback-
        # preserving shrink (the same path a live primary resize takes): make the model
        # consistent at the entry size, then resize to the current size so excess top rows scroll
        # into history and the cursor reconciles. margins is None here (the during-alt resize
        # cleared it); the primary region is restored just below. No-op when size is unchanged.
        _cur_size = (self._screen.lines, self._screen.columns)
        if self._alt_saved_size is not None and _cur_size != self._alt_saved_size:
            self._screen.lines, self._screen.columns = self._alt_saved_size
            self._screen.resize_preserving_scrollback(*_cur_size)
        # Restore the primary's margins, undoing any DECSTBM region the alt program left
        # set (see _alt_enter) so the returned-to shell is region-free again. Drop a saved
        # region that no longer FITS: a resize DURING the alt session can shrink the screen
        # below the saved region's bottom, and restoring an out-of-range region would
        # misdirect every subsequent scroll/cursor op until the next resize -- so clamp to
        # None (what pyte's own resize does to margins), matching the just-resized shape.
        _saved_m = self._alt_saved_margins
        if _saved_m is not None and _saved_m.bottom > self._screen.lines - 1:
            _saved_m = None
        self._screen.margins = _saved_m
        self._alt_saved = None
        self._alt_saved_margins = None
        self._alt_saved_unrendered = None
        self._alt_saved_size = None
        self._alt_owner_pgrp = None
        self._alt_primary_text = ''       # the frozen primary is now restored, live again
        if not self._frozen:
            self._reset_grid_view()       # rebuild scrollback from restored history (frozen: held)

    # Cap the accumulated exit snapshots so a long-lived tab that runs many full-screen
    # programs cannot grow the transcript without bound.
    _EXIT_SNAPSHOTS_MAX = 256 * 1024

    def _append_exit_snapshot(self, frame):
        """Record one full-screen session's final frame, headed so it reads as a distinct
        block. Empty frames are skipped; the oldest are dropped past the size cap."""
        if not frame.strip():
            return
        self._alt_exit_snapshots.append(
            '\n----- full-screen application (final screen) -----\n' + frame + '\n')
        self._trim_exit_snapshots()

    def _trim_exit_snapshots(self):
        """Drop the oldest exit snapshots past the bounded size cap (keep at least one)."""
        total = sum(len(s) for s in self._alt_exit_snapshots)
        while total > self._EXIT_SNAPSHOTS_MAX and len(self._alt_exit_snapshots) > 1:
            total -= len(self._alt_exit_snapshots.pop(0))

    def _osc_split(self, data, carry, osc8):
        """Rejoin an OSC split across PTY reads and hold back a new incomplete tail, so a
        sequence spanning two reads (a full-size clipboard payload always does) is acted
        on rather than silently dropped. SINGLE-SOURCED: both the enforcement path
        (_handle_osc, carry=_osc_carry) and the advisory (_notice_osc, carry=_notice_carry)
        reassemble through this ONE helper off the SAME raw bytes -- so the two can never
        diverge on where an OSC begins or ends.

        `carry` is the caller's held tail from the previous read; `osc8` enables the OSC-8
        opener holdback (pass the tab's osc_hyperlink flag). Returns
        (data_to_process, new_carry, dropped):
          - the tail held (new_carry) is the OPEN OSC, taken as the EARLIEST of: the last
            UNTERMINATED "\\x1b]" introducer, a trailing lone "\\x1b" (may begin an
            introducer next read), or (osc8) an unclosed OSC-8 opener -- an earlier
            never-completed introducer is abandoned (a raw ESC in an OSC's params ends it
            under _OSC_ANY, so the trailing well-formed OSC is what completes);
          - `dropped` is True when that open OSC ran PAST the cap: it is NOT buffered (no
            unbounded carry). `data` is left INTACT (not truncated) -- the over-cap tail is
            an UNTERMINATED sequence that _OSC_ANY cannot match anyway, so leaving it in
            place lets any COMPLETE OSC before/after it still parse (enforcement dispatches
            it, the advisory names it); truncating at carry_at would wrongly drop a complete
            OSC sitting after an unclosed OSC-8 opener. `dropped` drives only the advisory's
            generic osc_other, so padding past the cap cannot silently evade the notice.
        NB: a held carry feeds ONLY reassembly (never the render pipeline), so retaining it
        across a cosmetic _rerender is correct; apply_tui, the real CLI<->TUI boundary,
        clears both carries."""
        data = carry + data
        carry_at = len(data) if data.endswith(b'\x1b') else -1
        intro = data.rfind(b'\x1b]')
        if intro != -1 and not _OSC_TERMINATED.search(data[intro + 2:]):
            carry_at = intro
        # An OSC 8 hyperlink spans two SEPARATELY-terminated OSCs; the plain carry above
        # only holds an UNterminated introducer, so a terminated opener whose closer is in
        # the next read is not held and _OSC8 never sees the pair. Hold back an OPEN opener
        # (non-empty URI, no closer after it yet) so the split pair reassembles and the
        # phishing notice still fires. Bounded by the same _OSC_CARRY_MAX check below.
        if osc8:
            opens = list(_OSC8_OPEN.finditer(data))
            if opens and not _OSC8_CLOSE.search(data, opens[-1].end()):
                op = opens[-1].start()
                if carry_at < 0 or op < carry_at:
                    carry_at = op
        if carry_at == len(data):
            carry_at = len(data) - 1          # the trailing lone ESC
        new_carry = b''
        dropped = False
        if carry_at >= 0:
            if (len(data) - carry_at) <= self._OSC_CARRY_MAX:
                new_carry = data[carry_at:]
                data = data[:carry_at]
            else:
                # Over cap: do NOT buffer and do NOT truncate. The open tail is
                # unterminated (or an unclosed OSC-8 opener), so _OSC_ANY / _OSC8 cannot
                # match it; leaving `data` whole keeps any COMPLETE OSC after an unclosed
                # opener parseable, while `dropped` still surfaces the attempt generically.
                dropped = True
        return data, new_carry, dropped

    def _handle_osc(self, data):
        """Dispatch a program's OSC escapes to the features the user has ENABLED
        (each off by default); every value is validated and sanitized first, so a
        title/notification/path can never carry an escape, control or homoglyph.
        Only ever called in TUI mode. Palette (OSC 4/10/11/12) and hyperlinks
        (OSC 8) are display-affecting and handled in the render path, not here."""
        # Reassemble via the shared carry (single-sourced with the advisory). An over-cap
        # open OSC is dropped silently here (nothing dispatches; the advisory surfaces it).
        data, self._osc_carry, _dropped = self._osc_split(
            data, self._osc_carry, self._osc['osc_hyperlink'])
        if self._osc['osc_hyperlink']:
            for m in _OSC8.finditer(data):
                uri = sanitize_title(m.group(1).decode('utf-8', 'replace'))
                text = sanitize_title(m.group(2).decode('utf-8', 'replace'))
                if uri:
                    # Surface the REAL target next to the visible text -- the
                    # display text can differ from where the link points, so seeing
                    # both is the whole anti-phishing value. (pyte has no per-cell
                    # hyperlink model, so inline-clickable rendering is future work.)
                    # The label passes only sanitize_title (printable ASCII), so it can
                    # embed a fake '-> uri' to spoof the target. sanitize_title keeps '->'
                    # verbatim and only collapses whitespace, so a label omitting a space
                    # on either side (realsite->evil) would survive a spaced-only strip.
                    # Strip EVERY '->' regardless of surrounding whitespace, so the ONLY
                    # arrow in the notice is the real separator before the true target.
                    label = re.sub(r'\s*->\s*', ' ', text or uri)
                    self.notified.emit('link: ' + label + ' -> ' + uri)
        for match in _OSC_ANY.finditer(data):
            code = int(match.group(1))
            params = match.group(2)
            if code in (0, 1, 2) and self._osc['osc_title']:
                # OSC 1 sets only the icon name, OSC 2 only the window title, OSC 0
                # both; secure-terminal has one title surface, so all three feed it
                # (OSC 2, if a prompt also sends it, arrives last and wins).
                # Read the title out of the bytes arriving NOW, never out of
                # pyte's screen.title: pyte LATCHES the last title it ever saw, so
                # a title set while osc_title was off would be adopted by the next
                # unrelated OSC once the user enables it, and re-seeding the grid
                # on a CLI->TUI switch replays every historical title out of the
                # retained scrollback -- both adopt a title from output the tab was
                # not showing titles for.
                title = sanitize_title(params.decode('utf-8', 'replace'))
                if title and title != self._last_title:
                    self._last_title = title
                    self.title_changed.emit(title)
            elif code == 9 and self._osc['osc_notify']:
                text = sanitize_title(params.decode('ascii', 'ignore'))
                if text:
                    self.notified.emit(text)
            elif code == 52:
                if params.rstrip().endswith(b'?'):
                    self._osc_clipboard_read()      # READ query: gated per tab
                elif self._osc['osc_clipboard']:
                    self._osc_clipboard(params)     # WRITE
            elif code == 7 and self._osc['osc_cwd']:
                self._osc_cwd(params)
            elif code in (4, 10, 11, 12) and self._osc['osc_colors']:
                self._osc_color(code, params)
            # every other OSC code (iTerm2's OSC 1337 among them) matches no branch
            # and is dropped -- recognized, never acted on, never leaked.

    def _parse_osc_color(self, spec):
        """An OSC colour spec ('rgb:RR/GG/BB', '#RRGGBB', or a name) -> '#rrggbb',
        or None. Only well-formed colours are accepted (never a raw string)."""
        s = spec.decode('ascii', 'ignore').strip().lower()
        m = re.match(r'rgb:([0-9a-f]{1,4})/([0-9a-f]{1,4})/([0-9a-f]{1,4})$', s)
        if m:
            return '#' + ''.join((g * 2)[:2] for g in m.groups())
        if re.match(r'#[0-9a-f]{6}$', s):
            return s
        col = QColor(s)
        return col.name() if col.isValid() else None

    def _osc_color(self, code, params):
        """OSC 4/10/11/12: override a palette index or the default fg/bg/cursor
        colour. The contrast guard in _pyte_format still applies, so a program
        still cannot paint text the same colour as the background to hide it."""
        if code == 4:
            parts = params.split(b';', 1)
            # cap the digit length: int() of a 4300+-digit run raises (a palette
            # index is 0-255, so 8 is far more than enough) -- untrusted output
            # must not crash the OSC handler.
            if len(parts) != 2 or not parts[0].isdigit() or len(parts[0]) > 8:
                return
            idx = int(parts[0])
            col = self._parse_osc_color(parts[1])
            if col is not None and 0 <= idx < 16:      # only the set we render
                self._osc_palette[idx] = col
        else:
            col = self._parse_osc_color(params)
            if col is None:
                return
            role = {10: 'fg', 11: 'bg', 12: 'cursor'}[code]
            self._osc_palette[role] = col
            if role in ('fg', 'bg'):       # make the default colour actually show
                pal = self.palette()
                pal.setColor(QPalette.ColorRole.Base if role == 'bg'
                             else QPalette.ColorRole.Text, QColor(col))
                self.setPalette(pal)
        # Re-resolve cell colours; the render itself is left to the coalescing
        # timer (started after _handle_osc), so a program flooding OSC 4 palette
        # changes cannot force one full re-render per change.
        self._fmt_cache.clear()
        self._space_vis_cache.clear()   # OSC 10/11 move the base bg -> verdict changes
        self._grid_mark_cache.clear()   # markings-off grid formats clone _pyte_format
        self._row_sig_cache.clear()     # palette recolours cells without changing them

    def _osc_clipboard_read(self):
        """OSC 52 READ query. Answering exfiltrates the clipboard (which may hold
        passwords or keys) onto the program's input, so it is gated TWICE: the
        osc_clipboard_read feature must be on, AND the tab must have been GRANTED
        clipboard-read by the user, asked ONCE PER TAB. An un-granted tab only
        raises the ask dialog; it NEVER replies -- so untrusted output in an
        un-approved tab can never exfiltrate the clipboard."""
        if not self._osc.get('osc_clipboard_read'):
            return
        if self._clipboard_read is True:
            self._reply_clipboard()                 # explicitly approved for this tab
        elif self._clipboard_read is False:
            return                                  # explicitly denied for this tab
        elif self._clipboard_read is None:
            if self._clipboard_read_always:
                self._reply_clipboard()             # global always-allow, no prompt
            else:
                now = time.monotonic()
                self._clip_read_times = [t for t in self._clip_read_times
                                         if now - t < _CLIP_FLOOD_WINDOW]
                self._clip_read_times.append(now)
                if len(self._clip_read_times) > _CLIP_READ_FLOOD_COUNT:
                    # Flood: opening one modal per query would freeze the UI and pressure
                    # the user toward "Always". Auto-DENY the excess (return -> NO reply, so
                    # no exfiltration) and advise once; prompting resumes once the burst ends.
                    if not self._clip_read_flood_advised:
                        self._clip_read_flood_advised = True
                        self._advise("A program is rapidly querying the clipboard (OSC 52 "
                                     "read). The extra requests were denied; turn off System "
                                     "clipboard (read) in View if this continues.")
                    return
                self._clipboard_read = 'pending'    # ask once; ignore repeats
                # The connected slot opens a MODAL consent dialog (a nested Qt event loop).
                # Disable this tab's pty notifier across the emit so a child write DURING the
                # dialog cannot re-enter _on_readable and append to _raw out of order --
                # which would scramble Save Transcript and the CLI<->TUI reseed. The kernel
                # pty buffer preserves the bytes; they are read in order once re-enabled.
                _notifier = self._notifier
                if _notifier is not None:
                    _notifier.setEnabled(False)
                try:
                    self.clipboard_read_requested.emit()
                finally:
                    # Skip re-enable if the tab was torn down during the modal (shutdown
                    # nulls _fd and frees the notifier -- re-enabling it would fault).
                    if (_notifier is not None and self._fd is not None
                            and self._notifier is _notifier):
                        _notifier.setEnabled(True)
        # 'pending' (dialog open) -> no reply

    # the clipboard-read decisions the dialog can return
    CLIP_ALLOW_ONCE = 'allow_once'
    CLIP_ALLOW_ALWAYS = 'allow_always'
    CLIP_DENY_ONCE = 'deny_once'
    CLIP_DENY_ALWAYS = 'deny_always'

    def grant_clipboard_read(self, decision):
        """Record the user's clipboard-read decision from the dialog -- one of the four
        CLIP_* choices: allow/deny, each ONCE (this request only, re-ask next time) or
        ALWAYS (remembered for the tab's life). When the answer allows, reply to the
        query that opened the dialog now -- it was consumed when the prompt went up, so a
        one-shot client would otherwise wait forever."""
        if self._clipboard_read != 'pending':
            # Stale dialog: its request was abandoned (osc_clipboard_read toggled off, or it
            # was already resolved), so a late click must NOT establish a tab decision -- a
            # disable + re-enable + stale allow-always would otherwise grant the tab and let
            # the next read reply with no fresh prompt. Drop it; the next read re-asks.
            return
        allow = decision in (self.CLIP_ALLOW_ONCE, self.CLIP_ALLOW_ALWAYS)
        remember = decision in (self.CLIP_ALLOW_ALWAYS, self.CLIP_DENY_ALWAYS)
        # remember -> persist the tab decision; once -> reset to None so the next
        # request asks again.
        self._clipboard_read = allow if remember else None
        # Re-check the feature flag: osc_clipboard_read can be disabled WHILE this consent
        # dialog is open (TOCTOU). The in-flight READ query must not be answered once the
        # feature is off, or an allow click would exfiltrate the clipboard the disable was
        # meant to stop. A recorded allow still stands for a later re-enable.
        if allow and self._osc.get('osc_clipboard_read'):
            self._reply_clipboard()

    def set_clipboard_read_always(self, on):
        """Apply the global 'always allow clipboard read' default to this tab. Does
        not override an explicit per-tab decision already made."""
        self._clipboard_read_always = bool(on)

    def _reply_clipboard(self):
        """Write the clipboard back as an OSC 52 reply -- rate-limited (so a granted
        tab cannot be flood-exfiltrated) and size-capped. The payload is base64, so
        it carries no newline or control byte into the program's input."""
        now = time.monotonic()
        if now - self._last_clip_read < 1.0:
            return
        self._last_clip_read = now
        board = QGuiApplication.clipboard()
        if board is None:  # pragma: no cover - clipboard() is non-None under a running QApplication
            return
        raw = (board.text() or '').encode('utf-8', 'replace')[:_OSC_CLIP_MAX]
        # the byte cap can slice a multi-byte character mid-sequence; drop the
        # trailing partial so the child always receives valid UTF-8 (the source was
        # encoded with 'replace', so decode-ignore removes ONLY that cut fragment).
        raw = raw.decode('utf-8', 'ignore').encode('utf-8')
        reply = b'\x1b]52;c;' + base64.b64encode(raw) + b'\x07'
        if self._write(reply) < len(reply):
            # A slow/gone child left the ~87 KiB reply truncated -- its buffered prefix
            # then lacks the OSC terminator, so a draining reader's own next output
            # would be swallowed into the unterminated string. Best-effort close it
            # (a fully wedged child receives neither, which is correct -- it is not
            # reading). The payload is base64 (no control/newline bytes) and only a
            # user-granted tab ever replies, so a truncated prefix stays contained.
            self._write(b'\x07')

    def _osc_clipboard(self, params):
        """OSC 52 WRITE: <selection>;<base64>. The decoded text is filtered to
        printable ASCII (plus tab and newline) before it reaches the system
        clipboard, and bounded in size -- so a program cannot smuggle a bidi
        override, a zero-width / invisible character or a C0/C1 control onto the
        clipboard (the same hazard the paste path drops), which a later paste into
        any application would otherwise carry. ASCII-only (not the unicode-keeping
        clipboard filter the USER-initiated copy uses): this write is driven by
        untrusted program output with no review, so a homoglyph must not ride onto
        the system clipboard to deceive a paste into another application. (A read
        query is handled separately in _handle_osc, gated per tab.)"""
        parts = params.split(b';', 1)
        if len(parts) != 2:
            return
        payload = parts[1]
        if payload in (b'?', b'') or len(payload) > _OSC_CLIP_MAX:
            return                        # read/clear query or oversized: decline
        try:
            text = base64.b64decode(payload, validate=True).decode('utf-8', 'replace')
        # binascii.Error subclasses ValueError, so ValueError alone covers a bad
        # payload. Reaching through base64.binascii relied on a private re-export
        # (base64 imports binascii for its own use and does not export it), which
        # would raise AttributeError -- inside the handler -- if that ever changed.
        except ValueError:
            return
        board = QGuiApplication.clipboard()
        if board is None:  # pragma: no cover - clipboard() is non-None under a running QApplication
            return         # guard as _reply_clipboard does: an AttributeError here would
                           # propagate out of _handle_osc and drop the rest of the PTY chunk
        board.setText(sanitize_clipboard(text))
        # The write always applies (a throttle would drop legitimate rapid distinct writes);
        # instead REPORT a program flooding the clipboard, ONCE per tab, so a runaway is visible
        # without breaking a real program's rapid writes.
        now = time.monotonic()
        self._clip_write_times = [t for t in self._clip_write_times
                                  if now - t < _CLIP_FLOOD_WINDOW]
        self._clip_write_times.append(now)
        if len(self._clip_write_times) >= _CLIP_FLOOD_COUNT and not self._clip_flood_advised:
            self._clip_flood_advised = True
            self._advise("A program is rapidly overwriting the clipboard (OSC 52). The writes "
                         "are sanitized to plain ASCII; turn off System clipboard (write) in "
                         "View to stop it.")

    def _osc_cwd(self, params):
        """OSC 7: file://HOST/PATH working-directory report. Used for the tab; the
        path is unquoted then stripped to safe, bounded text."""
        url = params.decode('ascii', 'ignore')
        if not url.startswith('file://'):
            return
        # urlparse().path is the PATH after the authority, so a 'file://host/dir'
        # keeps only '/dir' and a malformed 'file://dir' (no leading '/', so 'dir'
        # is the authority) does not smuggle the host in as the path -- unlike a
        # manual url[7:].split('/', 1)[-1], which treated a bare authority as a path.
        try:
            parsed = urllib.parse.urlparse(url)
        except ValueError:
            # A malformed authority (e.g. 'file://[bad-ipv6') makes urlparse raise
            # ValueError('Invalid IPv6 URL'). This runs on the PTY read path from
            # untrusted child output, and every other _handle_osc branch is hardened
            # against malformed input -- ignore rather than crash the read path.
            return
        path = urllib.parse.unquote(parsed.path)
        path = '/' + path if not path.startswith('/') else path
        # percent-decoding can reintroduce control/bidi/zero-width characters, so
        # run the decoded path through the same safe-ASCII sanitizer as titles
        # before it is shown as a tooltip (no control, no homoglyph, no bidi). Pass the
        # bound to the sanitizer: its default limit is 80, so a trailing [:4096] slice
        # would be dead -- a deep cwd path must show up to 4096, not be cut to 80.
        path = sanitize_title(path, limit=4096)
        if path and path != self._reported_cwd:
            self._reported_cwd = path
            self.cwd_changed.emit(path)

    def _release_pty(self, hangup):
        """Detach the notifier, close the master fd, and drop the child pid from the
        reaper registry. hangup=True SIGHUPs a child that MAY still be alive (a tab
        close); False when the child has already exited (restart_as_shell). SIGHUP is
        asynchronous, so a one-shot WNOHANG only mops up a child that has ALREADY died
        (e.g. the widget used without the app's SIGCHLD handler); a child still alive
        stays in _LIVE_PTY_PIDS for the app's reap handler, never lingering defunct."""
        if self._notifier is not None:
            self._notifier.setEnabled(False)
            try:
                self._notifier.activated.disconnect()   # no late readable callback
            except (TypeError, RuntimeError):
                pass                       # already disconnected -> nothing to do
            self._notifier = None
        if self._fd is not None:
            try:
                os.close(self._fd)
            except OSError:
                pass        # already closed -> nothing to do
            self._fd = None
        if self._pid:
            # reap_pty_children (the shared SIGCHLD reaper) may have freed this pid for OS
            # reuse (see #30) before _release_pty runs, so distinguish THREE cases by identity:
            if self._pid_is_current_child():
                # Still OUR child (start-time matches a live child or our own not-yet-reaped
                # zombie): safe to hang up, reap and evict.
                if hangup:
                    try:
                        os.kill(self._pid, signal.SIGHUP)
                    except OSError:
                        pass    # child already gone -> nothing to hang up
                try:
                    reaped = os.waitpid(self._pid, os.WNOHANG)[0]
                except (OSError, ChildProcessError):
                    reaped = self._pid   # reaped between the check and here -> drop it
                if reaped:
                    SecureTerminal._LIVE_PTY_PIDS.discard(self._pid)
            elif self._pid_start_time(self._pid) is None:
                # The pid is GONE (our child exited and was reaped elsewhere -- the shared
                # reaper, or externally): no live process holds it, so evict our stale
                # registry entry, but never waitpid (nothing of ours to reap; ECHILD).
                SecureTerminal._LIVE_PTY_PIDS.discard(self._pid)
            # else: a DIFFERENT live process reused the pid after our child was reaped --
            # touch nothing (#7): a waitpid would steal another tab's child's exit status and
            # a discard would evict that tab's live registry entry.
            self._pid = None

    def shutdown(self):
        """Detach the notifier, close the master fd and hang up the child. Used
        when a tab is closed so the shell does not linger, and on app quit so the
        pty machinery is torn down inside the event loop, not during teardown."""
        self._render_timer.stop()          # no pending paint fires into teardown
        self._render_deferred = False      # nor a getter's catch-up render
        self._blink_timer.stop()           # nor a cursor-blink paint into teardown
        if self._survivor_timer is not None:
            self._survivor_timer.stop()    # a pending grace-SIGKILL must not fire post-close

        if self._transcript_file:
            self._transcript_timer.stop()  # a closing tab must not write its transcript
            #                                AFTER it leaves the tab bar -- that late write
            #                                would clobber the primary tab's base path (#25).
        self._flush_paint()                # paint the last CLI line before we go
        self._release_pty(hangup=True)
        # Remove this tab's cgroup once its child is hung up. Best-effort: a child
        # still dying leaves the (soon-empty) cgroup for systemd to reap when the app
        # scope goes away. NOT done on restart_as_shell -- that reuses the same cgroup.
        resource_isolation.remove_tab(self._cg_path)
        self._cg_path = None

    def _grid_text(self):
        """The retained grid -- scrollback history + the current screen -- as plain
        SOURCE-text lines. Used to reseed _raw after a keep_screen restart so a later
        CLI switch reproduces the exited program's VISIBLE output (the clean final
        frame) rather than the raw redraw stream a TUI program leaves in _raw, which a
        CLI replay would render as garbage. SGR colour is not carried (a re-render of
        already-exited output); the text is, and _feed_line re-sanitizes it on replay.
        Uses the same screen.buffer / history.top / columns accessors as the grid
        render path.

        LOGICAL lines: consecutive rows joined by AUTOWRAP (row.wrapped, set by
        _SafeHistoryScreen.draw) are emitted as ONE line WITHOUT a break, so the reseeded
        _raw re-wraps at the CURRENT width on a later resize / reflow instead of freezing
        the exited program's write-time wrap ("scrollback wrapped in the middle"). An
        explicit newline (an unwrapped row) still ends the line."""
        scr = self._screen
        if scr is None:
            return ''
        # A history row keeps its write-time width (pyte never narrows history), so read each to
        # max(columns, its extent); a live buffer row uses scr.columns. Matches the render path.
        rows = [(r, self._history_render_width(r, scr.columns))
                for r in scr.scrolled_rows()]
        rows += [(scr.buffer[y], scr.columns) for y in range(scr.lines)]
        lines = []
        buf = ''
        for row, width in rows:
            if getattr(row, 'wrapped', False):
                # A wrapped row is full to its WRITTEN extent; read only that. scr.columns can be
                # WIDER than the row after a widen (pyte does not backfill new columns), so
                # reading to `width` would inject trailing spaces into the MIDDLE of the joined
                # logical line.
                extent = max(row.keys(), default=-1) + 1
                buf += ''.join(row[x].data for x in range(extent))   # continues, no break
            else:
                seg = ''.join(row[x].data for x in range(width))
                lines.append((buf + seg).rstrip())                   # explicit line end
                buf = ''
        if buf:                                 # a trailing still-wrapped row with no hard end
            lines.append(buf.rstrip())
        while lines and not lines[-1]:          # trim trailing blank rows
            lines.pop()
        return '\r\n'.join(lines)

    def _reset_child_state(self):
        """Tear down the current child's pty + half-parsed stream/VT state IN PLACE so a fresh
        child can be forked into this SAME widget -- shared by restart_as_shell (-> login shell)
        and relaunch_command (-> the original program). Drops every pending paste/copy review and
        OSC-52 clipboard-read consent FIRST (SECURITY: reviewed input, and a consent dialog, must
        never carry into the new child). Returns whether the alt screen was cleared, so the caller
        can emit alt_screen_changed AFTER the new child is forked. Does NOT touch self._command --
        the caller sets it."""
        # SECURITY: drop any pending paste/copy review FIRST. Its held (reviewed) text must never
        # become dispatchable to the NEW child -- a reviewed multiline paste would then execute.
        if (self._review_active or self._pending_paste is not None
                or self._pending_copy is not None):
            self._pending_paste = None
            self._pending_copy = None
            self._pending_copy_strip = None
            self._review_active = False
            self.paste_review_resolved.emit()
        # SECURITY: a PENDING OSC-52 clipboard-read consent -- a dialog the exiting program opened,
        # still up during the paste-delay countdown -- must not survive into the new child: clicking
        # Allow would then reply the system clipboard into an UNRELATED child's pty. Drop the pending
        # state, and forget an allow-always grant, since the new child is a different context.
        self._clipboard_read = None
        self._clipboard_read_always = False
        # Tear down the current child's pty. SIGHUP it: for restart_as_shell the read that brought us
        # here raised EIO (the child exited) so this is a no-op ESRCH; for relaunch_command the login
        # shell is still LIVE, so the SIGHUP replaces it. A program that CLOSED the tty yet keeps
        # running is reaped either way, matching close_tab.
        self._release_pty(hangup=True)
        # rmcup: if the exiting child was on the ALT screen, restore the pre-program PRIMARY screen
        # (+ its scrollback) so its transient full-screen frame is dropped but the shell output that
        # preceded it survives. Done BEFORE the stream-state reset clears _alt_saved.
        _was_alt = self._alt_screen        # caller emits alt_screen_changed if this clears it
        if self._alt_screen:
            self._alt_leave()
        # Reset the half-parsed per-child stream state so the new child's very first bytes are not
        # corrupted by a stale carry, a stuck alt-screen bit, or the old child's mouse-tracking.
        self._decoder = codecs.getincrementaldecoder('utf-8')('replace')
        self._esc_carry = ''
        self._esc_drop = ''
        self._esc_dropped = 0
        self._esc_notified = False
        self._osc_carry = b''
        self._notice_carry = b''
        self._alt_scan_carry = ''
        self._alt_feed_carry = b''
        self._sync_scan_carry = ''
        self._mouse_scan_carry = ''
        self._alt_screen = False
        self._alt_saved = None
        self._alt_owner_pgrp = None
        self._alt_view = False
        # Clear the VT display/input baseline (mouse reporting, OSC palette, SGR pen, cursor
        # visibility) and -- when a grid screen survives via keep_screen -- its DEC/ANSI modes,
        # scroll region, hidden cursor and G0/G1 charset. The buffer + scrollback are untouched.
        self._reset_vt_to_prompt_baseline()
        self._bracket_had_fg = False
        self._bracket_owner = None       # 2004 cleared above; drop its stale owner too
        self._sync_update = False
        self._line_dirty = False
        # SECURITY: a held multi-line paste for the OLD child must not survive into the new one --
        # else a later paste gesture would insert a line reviewed for the OLD context.
        self._staged_paste = []
        return _was_alt

    def restart_as_shell(self):
        """A launched program (-- PROGRAM tab) exited: drop to a fresh login shell
        IN PLACE instead of closing the tab, so a finished program (a session, an
        ssh, an editor) leaves a usable prompt -- gnome-terminal/konsole's 'restart'
        disposition. Returns True when it restarts. A no-op (False) for a plain
        login-shell tab (self._command is None): typing `exit` there closes the tab,
        as a real terminal does. Keeps every widget setting (theme/zoom/mode/...);
        only the exited child's pty and its half-parsed stream state are reset. Both a
        CLI tab AND a TUI tab keep the exited program's primary-screen output above the
        new prompt as scrollback; a TUI program's transient ALT-screen frame is discarded
        (as a real terminal drops it on rmcup), then the grid shows the handover banner
        and the new shell."""
        if (self._command is None or self._fd is None or self._command_malformed
                or self._command_exec_failed):
            # Fail CLOSED -- do NOT drop to a login shell; the caller closes the tab:
            #  - _command_malformed: the launch command was malformed / whitespace-only.
            #  - _command_exec_failed: the command was well-formed but its program could
            #    not exec (missing / non-executable binary). A locked-down -e launch with
            #    a bad path must not silently become an interactive shell. A program that
            #    genuinely RAN and exited (even 127) leaves this flag False and restarts.
            return False
        _was_alt = self._reset_child_state()
        # Remember what this tab RAN (for the tooltip's "... (exited)" and relaunch_command), then
        # become a plain login-shell tab; a visible separator marks the handover so the new prompt
        # is never mistaken for the exited program's output.
        self._exited_command = self._command
        self._command = None
        _banner = '\r\n[secure-terminal] program exited -- new shell\r\n'
        if self._grid_mode():
            # TUI: keep the exited program's PRIMARY screen + scrollback (its alt frame,
            # if any, was already dropped via _alt_leave above). Fork the new shell
            # WITHOUT a fresh screen (keep_screen), so the document is NOT cleared, then
            # seed the banner into the surviving grid and render -- the exited program's
            # output stays visible above the handover banner and the new prompt.
            # Reseed _raw from the retained grid's CLEAN text (not the raw redraw stream,
            # which a CLI replay would garble) PLUS the handover banner, so a later
            # CLI<->TUI switch reproduces the exited program's visible scrollback WITH the
            # separator -- else the new shell's prompt reads as the exited program's output.
            # _feed_stream feeds only the pyte grid (self._stream), never self._raw, so the
            # banner must be put on _raw here; feeding it below shows it in the live grid now.
            self._start(None, keep_screen=True)
            base = self._grid_text()
            # Rescue the exited program's FINAL full-screen frame into the COPYABLE scrollback
            # ONLY when there is otherwise nothing to show -- a tab launched STRAIGHT INTO a
            # TUI (its primary scrollback is empty), which rmcup would otherwise restart to a
            # bare prompt with the last screen lost. The frame was already captured for Save
            # Transcript (the last snapshot is this program's most recent frame; restart runs
            # once per -- PROGRAM tab). When real primary scrollback exists it is shown as-is,
            # and the alt frame stays in Save Transcript only, exactly as rmcup intends.
            alt_dump = (self._alt_exit_snapshots[-1]
                        if not base.strip() and self._alt_exit_snapshots else '')
            self._raw = base + alt_dump + _banner
            self._cap_raw()
            # The grid needs CRLF to return to column 0; the snapshot is stored LF-only.
            self._feed_stream((alt_dump.replace('\n', '\r\n') + _banner).encode('utf-8', 'replace'))
            self._render_tui()
        else:
            # CLI: the line document keeps the exited program's output as scrollback;
            # append the banner below it, then fork (which does not clear that document).
            self._append(_banner)
            self._start(None)
        # The alt screen was dropped above but only _on_readable emits on a live flip, so
        # notify the UI here too -- else the security indicator keeps reading "TUI (alt)"
        # after a program that exited while still on the alternate screen is restarted.
        if _was_alt and not self._alt_screen:
            self.alt_screen_changed.emit()
        return True

    def relaunch_command(self):
        """A tab that reverted to a login shell (its launched program exited) re-runs that ORIGINAL
        program IN PLACE -- the inverse of restart_as_shell. Used when a --if-absent reopen matches
        this tab: reuse it instead of opening a duplicate or deduping against a dead shell. Returns
        True when it relaunches; a no-op (False) unless this IS a reverted-shell tab (self._command
        is None) that remembers a command (self._exited_command) and still has a live fd. Refuses
        (returns False) when a FOREGROUND PROGRAM is running in the fallback shell -- re-running the
        launch command would SIGHUP it and kill the user's work; the caller then leaves the tab as
        is. (An unsubmitted command LINE typed in an idle shell is not detectable and is discarded,
        as it is on any restart -- the widget cannot introspect the shell's line buffer.)"""
        if (self._command is not None or self._exited_command is None
                or self._fd is None or self.has_foreground_program()):
            return False
        # A reverted login shell is never on the alt screen (a foreground alt program is refused
        # above via has_foreground_program), so _reset_child_state's was-alt result is always False
        # here -- no alt_screen_changed emit is needed; the relaunched program's own _on_readable
        # emits when IT enters the alt screen.
        self._reset_child_state()
        # Restore the remembered command and fork it FRESH (like the initial launch: for a TUI tab
        # _start makes a new screen so the program repaints; the interim login shell's screen is not
        # kept). _start re-derives _command_malformed / _command_exec_failed for it.
        self._command = self._exited_command
        self._exited_command = None
        self._start(self._command)
        if self._tui:
            # A TUI tab must enter grid view after a fresh start (mirror _spawn_child), or the first
            # output clears the unseeded history and a later CLI<->TUI switch mis-renders.
            self._sync_display()
        return True

    def _append(self, text):
        self._feed_line(text)

    def _advise(self, message):
        """Emit a one-line advisory from the terminal itself (not the running
        program). The window shows it as a dismissible banner OUTSIDE the terminal
        document, so it is never mistaken for -- or copied as -- program output."""
        self.advise_signal.emit(message)

    def _echo_caret(self, s):
        """Locally echo a signal key in caret notation (^C, ^\\) so pressing it is
        always visible -- secure-terminal's job is to make the invisible visible,
        and a shell (zsh) may print nothing. To avoid a double under a shell that
        DOES echo (bash's readline prints ^C), remember it briefly so the shell's
        own copy in the next output is absorbed (see _absorb_caret)."""
        self._raw += s
        self._cap_raw()
        self._feed_line(s)
        self._pending_caret.append((s, time.monotonic() + 0.4))

    def _absorb_caret(self, text):
        """If we just locally echoed a caret (^C, ^\\) and the shell's own echo of
        it appears at the very start of the next output, drop that one copy so the
        user sees a single caret, not two. Expires quickly (0.4s) so an unrelated
        later '^C' in normal output is never swallowed."""
        if not self._pending_caret:
            return text
        now = time.monotonic()
        self._pending_caret = [p for p in self._pending_caret if p[1] >= now]
        for entry in list(self._pending_caret):
            token = entry[0]
            idx = text.find(token)
            # Only absorb a caret that leads the chunk: at the start, or preceded by
            # nothing but CR/LF/whitespace (a shell may emit "\r\n^C"). A printable
            # char before it means this is real output that merely contains "^C"
            # (e.g. "a^C-note"), which must NOT be corrupted.
            if 0 <= idx <= 2 and not text[:idx].strip():
                text = text[:idx] + text[idx + len(token):]
                self._pending_caret.remove(entry)
        return text

    def _feed_line(self, text, defer=False):
        """The single line-mode output path: advance the logical cell buffer by
        this raw chunk (feed_line_edits honors \\r, \\b and the line-local CSI
        cursor/erase ops, strips every other escape) and repaint the current line.
        Replaces the old strip-then-QTextCursor path; the cell model is what lets
        a reveal badge edit as one character.

        The model is ALWAYS advanced synchronously (feed_line_edits must see every
        byte). The document REBUILD is painted now by default; the live streaming
        read path passes defer=True to coalesce the rebuild to ~60fps via the paint
        timer (mirroring the grid path). A deferred paint is flushed synchronously
        wherever the document must be current (teardown, transcript, copy, save)."""
        # Hard-wrap at the reported terminal width (never below a sane floor, and
        # capped so a pathological newline-free flood still bounds each block).
        if self._shot:
            defer = False        # shot mode: paint NOW so the capture is byte-stable
        # APPEND-ONLY ONLY: collapse the ONLCR \r\n (the pty encodes an ordinary newline as \r\n)
        # to a plain \n so append-only does not read the \r as a return-to-column-0 overwrite --
        # routine output would otherwise double-space and every line would get a false "redraw
        # attempted" gutter mark. A bare \r (an in-place progress bar) is left intact; a \r split
        # across the read boundary is held in self._cr_pending and rejoined with its \n next chunk.
        # full/read-safe are left byte-identical to the raw stream: they already handle \r\n
        # correctly (the \r resets the column, the \n flushes), so there is nothing to fix there.
        if self._line_editing == 'append-only':
            if self._cr_pending:
                text = '\r' + text
            self._cr_pending = text.endswith('\r')
            if self._cr_pending:
                text = text[:-1]
            text = text.replace('\r\n', '\n')
        wrap = self._cols if 8 <= self._cols <= self._MAX_LINE else self._MAX_LINE
        completed, self._line_cells, self._line_col, self._sgr, wraps, self._line_redraw = \
            feed_line_edits(self._line_cells, self._line_col, self._sgr, text,
                            wrap, self._line_editing, self._line_redraw)
        # Drop a wrapped line's trailing all-blank fill rows so a shell's prompt padding,
        # re-wrapped narrower on a reflow, does not scatter phantom blank rows (task 6).
        # Post-overwrite + trailing-only, so a wiped line stays wiped and mid-line blanks
        # and genuine blank lines are kept.
        completed, wraps = _trim_blank_wrap_fill(completed, wraps)
        # Drop zsh's redundant PROMPT_SP end-of-line-marker frames (a full-width space/
        # marker row left behind when an Enter's newline flushes the marker before the
        # prompt redraws over it), so mashing Enter does not fill the buffer with them.
        completed, wraps = _drop_prompt_sp_frames(completed, wraps, wrap)
        self._paint_pending.extend(completed)
        self._paint_pending_wraps.extend(wraps)
        # Bound the debounced backlog. A hidden tab coalesces at the slow cadence, so a
        # fast producer (yes / cat bigfile) could otherwise buffer an unbounded list and
        # then freeze the GUI rebuilding it in one flush. The document keeps only
        # _scrollback blocks, so completed lines beyond that would be evicted on insert
        # anyway -- drop the oldest here so memory and flush cost stay bounded. Unlimited
        # scrollback (_scrollback == 0): no cap, honouring the user's choice.
        _cap = self._scrollback
        if _cap and len(self._paint_pending) > _cap:
            del self._paint_pending[:-_cap]
            del self._paint_pending_wraps[:-_cap]
        self._paint_dirty = True          # the current line changed too, not just
        if not defer:                     # any completed lines above
            self._flush_paint()
        elif not self._paint_timer.isActive():
            # ~60fps foreground; slow cadence when this tab is hidden
            self._paint_timer.start(self._render_interval())

    def _flush_paint(self):
        """Paint any debounced line output now: the scrollback lines finished since
        the last paint plus the current editable line, then clear the pending
        buffers. Idempotent -- a no-op flush still repaints the current line, which
        is harmless. Called on the 16ms timer, and synchronously wherever the
        document must be current (teardown, transcript, copy, save)."""
        if self._frozen:
            # FROZEN (CLI): keep the document on the frozen frame -- stage-1 reads still advance
            # the line model + _raw, but the painted document is not extended. transcript/copy/
            # save while frozen therefore capture the FROZEN frame (WYSIWYG, the debugging point);
            # unfreeze rebuilds from _raw to catch up. Stop a queued timer so it cannot repaint.
            self._paint_timer.stop()
            return
        if not self._paint_dirty:
            return                        # nothing fed since last paint -> no-op
        self._paint_timer.stop()
        completed = self._paint_pending
        wraps = self._paint_pending_wraps
        self._paint_pending = []
        self._paint_pending_wraps = []
        self._paint_dirty = False
        self._paint_line(completed, wraps)

    def _force_current_frame(self):
        """Make the document reflect the LATEST output now, whatever the render
        cadence. CLI: flush the debounced line paint. GRID: run a pending render -- a
        hidden tab is not rendered at all, so its document can trail the pyte model by
        any amount. Everything that reads the document of a tab that may be hidden
        (toPlainText / transcript_text, search) calls this first."""
        self._flush_paint()
        # A synchronized update is held as a unit, so its half-drawn frame is not shown --
        # except by a hidden tab that was behind before it: its text can be any age.
        deferred = self._render_deferred and not (self._sync_update and self._render_active)
        if self._grid_mode() and (deferred or self._render_timer.isActive()):
            self._render_timer.stop()
            self._render_tui()

    def _paint_line(self, completed, wraps=None):
        """Render the just-finished lines (immutable scrollback) plus the current
        editable line to the document, and place the caret at the display column
        of the logical cursor (a reveal badge is several columns wide)."""
        colors = self._effective_colors()
        runs, prefix = cells_to_runs(completed, self._line_cells,
                                     self._mode, colors, self._markings, wraps)
        cursor = self._out_cursor
        if cursor is None:
            cursor = self.textCursor()
            cursor.movePosition(QTextCursor.MoveOperation.End)
        blk_start = cursor.block().position()
        edit = QTextCursor(cursor)
        edit.setPosition(blk_start)
        edit.movePosition(QTextCursor.MoveOperation.End,
                          QTextCursor.MoveMode.KeepAnchor)
        # One edit block for the whole repaint: a single feed with no newline renders
        # as many runs on one (hard-wrapped) block, and per-run insertText OUTSIDE an
        # edit block re-lays-out the growing block on every call -> O(n^2), a
        # multi-second freeze on a few-KB adversarial line (a render DoS). beginEditBlock
        # coalesces the inserts into a single relayout (undo is already off here).
        edit.beginEditBlock()
        try:
            edit.removeSelectedText()            # drop the old current line
            for text, key in runs:
                if key == WRAP_NL:
                    # a soft-autowrap break: a real newline for display, but the new
                    # block is marked a continuation so copy joins the wrapped rows.
                    edit.insertText('\n')
                    blk = edit.block()
                    blk.setUserState(_blk_flags(blk) | _BLK_WRAP_CONT)
                elif key == _NO_NEWLINE_KEY:
                    # the no-trailing-newline marker: inserts NO text (unforgeable and
                    # copy-safe), only annotates this line's block so the left gutter
                    # paints its glyph. OR-in, so a wrapped last row keeps its cont bit.
                    blk = edit.block()
                    blk.setUserState(_blk_flags(blk) | _BLK_NO_NEWLINE)
                elif key == _REDRAW_KEY:
                    # append-only redraw marker: same zero-text channel; annotates this
                    # block so the left gutter paints the "redraw attempted" glyph.
                    blk = edit.block()
                    blk.setUserState(_blk_flags(blk) | _BLK_REDRAW)
                else:
                    # A whitespace-only run has no fg ink to protect, so keep the
                    # program's background (the fg-vs-bg guard would otherwise drop a
                    # dark bg-only space to the theme default -> white).
                    edit.insertText(text, self._fmt_from_key(key, glyphless=not text.strip()))
        finally:
            edit.endEditBlock()
        disp = cells_display_col(self._line_cells, self._line_col, self._mode)
        target = blk_start + prefix + disp
        cursor.setPosition(min(target, self.document().characterCount() - 1))
        self._out_cursor = cursor
        self._cursor_visible = True          # CLI always shows the cursor
        self._mark_cursor_moved(cursor.position())   # solid while the caret MOVES; blinks idle
        self.setTextCursor(cursor)
        self.ensureCursorVisible()
        # A terminal does not auto-scroll horizontally: anchor the view at the left
        # so the START of every row stays on screen instead of being clipped off the
        # left edge. Left alone, ensureCursorVisible follows the caret's DISPLAY
        # column -- far to the right in Detail/Reveal, where each cell expands to a
        # wide <U+XXXX> badge -- and parks the viewport mid-line, silently hiding the
        # codepoint prefix that names the character. Detail/Reveal wrap to the width
        # (see _sync_wrap_mode) so their caret is always within the viewport and this
        # simply keeps home. Box/Show are NoWrap (glyph line/column stable across a
        # box<->show toggle), so a long INTERACTIVE line of wide glyphs can carry the
        # caret past the right edge -- there the caret must stay visible, so home only
        # when doing so keeps it on screen (else follow it, as ensureCursorVisible
        # did). Vertical tail-follow is preserved either way.
        hbar = self.horizontalScrollBar()
        if hbar is not None:
            # Home only when the WHOLE caret fits at the left, so pinning never clips
            # it against the right edge -- include the drawn cursor WIDTH, not just its
            # left edge (a caret exactly on the boundary would else be pinned and
            # shaved). The native caret is hidden (setCursorWidth 0), so cursorRect()
            # gives the position and _cursor_rect().width() the width WE draw.
            caret_right = (self.cursorRect().x() + self._cursor_rect().width()
                           + hbar.value() - hbar.minimum())
            if caret_right <= self.viewport().width():
                hbar.setValue(hbar.minimum())

    def _export_ascii(self, text):
        """Map the display box (BOX) back to ASCII '_' for any text that LEAVES the
        widget (copy, session restore -- a saved transcript instead
        uses transcript_text, which stays lossless), so neutralized text leaves as
        pure ASCII. Map in every mode EXCEPT Show: Box neutralizes every non-ASCII
        byte to a box, and in a TUI grid Reveal/Detail also fall back to the box
        (a <U+XXXX> badge cannot fit one cell), so both must export '_'. In CLI
        Reveal/Detail the document carries <U+XXXX> badges with no box, so the
        replace is a harmless no-op. Only Show mode keeps the box: there it may be
        a real U+25A1 the program printed, and Show is the opt-in to copy real
        unicode, so its text is left untouched. SPACE_MARK is the ONE exception in
        Show mode: it is our synthetic marker for a neutralized non-ASCII space, not
        a glyph the program printed, so it must never round-trip as its glyph or as a
        plain space -- map it to '_' in every mode, Show included."""
        if self._mode == 'show':
            return text.replace(SPACE_MARK, '_')
        return text.replace(BOX, '_').replace(SPACE_MARK, '_')

    def toPlainText(self):
        # Overrides QPlainTextEdit.toPlainText so every external text getter (save
        # transcript, session cap, ctl-dump IPC) yields ASCII EXCEPT the box/glyphs
        # Show mode keeps: in the default Box mode a neutralized byte collapses to an
        # ASCII '_', while Show is the explicit opt-in to the visible U+25A1 box (the
        # SAFE stand-in the user chose to see -- the raw zero-width/bidi byte never
        # reaches here either way). Qt's own rendering does not go through this method.
        self._force_current_frame()  # never read a stale (debounced/gated) document
        return self._export_ascii(super().toPlainText())

    def _transcript_path(self):
        """Resolve THIS tab's transcript path from the configured base. Every tab writes
        its OWN content, so a shared base path would let multiple tabs clobber each other.
        The SINGLE / primary tab (the lowest live per-tab id) keeps the exact base path --
        so a single-tab window (every shot-harness capture) reads the unchanged env path,
        and the base is always populated as tabs open and close -- while each ADDITIONAL
        tab writes 'base.<id>'. A standalone widget (no MainWindow tab bar) also keeps the
        base. Computed at write time, not __init__: only here is the tab parented, so the
        live count reflects a tab opened LATER."""
        base = self._transcript_file
        if base is None:
            return None                     # no path configured -> nothing to write
        win = self.window()
        tabs = getattr(win, 'tabs', None)
        serials = getattr(win, '_tab_ids', None)
        if tabs is None or not serials:
            return base                     # standalone / preview term: no MainWindow tab bar
        # Only tabs sharing THIS exact base compete for it (all tabs read one process-wide
        # env, so in practice they share it; grouping by base is defensive against any tab
        # carrying a different / None base). The lowest-id tab keeps the exact base path; the
        # rest get 'base.<id>'. A closing tab stops its timer in shutdown(), so a tab removed
        # from the bar never reaches here to elect itself primary and clobber the base.
        group = [w for i in range(tabs.count())
                 if isinstance((w := tabs.widget(i)), SecureTerminal)
                 and w._transcript_file == base]
        if len(group) <= 1:
            return base                     # sole transcript tab (and every shot-harness capture)
        primary = min(group, key=lambda t: serials.get(t, 0))
        return base if self is primary else '%s.%d' % (base, serials.get(self, 0))

    def _write_transcript_file(self):
        """Write this tab's transcript to the configured SECURE_TERMINAL_TRANSCRIPT_FILE,
        atomically. transcript_text() is the lossless plain-ASCII record and walks the
        RENDERED document, so it reflects CLI and TUI (incl. the alternate screen) alike.
        Best-effort: a write failure must never disturb the terminal."""
        path = self._transcript_path()
        if path is None:  # pragma: no cover - the debounce timer only fires when a path is set
            return
        # Force any pending render first, so the transcript reflects the LATEST frame
        # regardless of timer ordering (under load the render debounce can slip past this one).
        self._force_current_frame()
        tmp = None
        try:
            text = self.transcript_text()
            # A UNIQUE temp in the target's own dir, created O_CREAT|O_EXCL + 0o600 by
            # mkstemp: the target may be a user-chosen path in a shared dir, so a
            # co-resident attacker must not be able to pre-plant a world-readable file
            # (a fixed <path>.tmp with only O_TRUNC would be REUSED, keeping the
            # attacker's mode and leaking the transcript) NOR a symlink to redirect the
            # write. An unguessable name created O_EXCL defeats both.
            directory = os.path.dirname(path) or '.'
            fd, tmp = tempfile.mkstemp(dir=directory, prefix='.st-transcript-',
                                       suffix='.tmp')
            with os.fdopen(fd, 'w', encoding='utf-8') as handle:
                handle.write(text)
            os.replace(tmp, path)          # atomic: a reader never sees a half-write
        except OSError:  # pragma: no cover - defensive: a transcript write failure is ignored
            # A failure BEFORE the replace leaves the temp behind (a success renames it
            # away, and nothing after replace can raise), so unlink it if it was created.
            if tmp is not None:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass               # the temp is already gone; nothing to clean up

    def _doc_runs(self, block):
        """Yield (doc_start, doc_end, cp) for each run of a block in document
        (UTF-16) positions: from the block's _GridRow in TUI grid mode (where the
        formats and the source code point live in the layout / block model, not the
        char format), else from the document fragments in CLI line mode (cp on the
        fragment's char format). The single seam the code-point readers -- hover
        (_run_cp_at), copy (_selection_text) and save (transcript_text) -- share, so
        both render paths stay lossless with one implementation."""
        data = block.userData()
        base = block.position()
        if isinstance(data, _GridRow):
            for start, length, _fmt, cp in data.runs:
                yield base + start, base + start + length, cp
        else:
            it = block.begin()
            while not it.atEnd():
                frag = it.fragment()
                if frag.isValid():
                    cp = frag.charFormat().property(_CP_PROP)
                    yield (frag.position(), frag.position() + frag.length(),
                           None if cp is None else int(cp))
                it += 1

    def _run_cp_at(self, docpos):
        """The source code point of the character at document position `docpos`
        (grid model or line fragment), or None for a plain cell. Replaces reading
        _CP_PROP off the char format, which a layout-format grid cell does not
        expose."""
        block = self.document().findBlock(docpos)
        for a, b, cp in self._doc_runs(block):
            if a <= docpos < b:
                return cp
        return None

    def _scrollback_above_grid(self):
        """The scrollback text ABOVE the live grid, for the TUI state dump.

        The document is [promoted scrollback ...][live grid], so the scrollback is
        the blocks before grid_top (blockCount - _grid_rows). The current grid is
        already in the snapshot's per-cell `rows`, so it is deliberately EXCLUDED
        here (no duplication). While a full-screen program holds the alternate
        screen there is no scrollback above the alt grid, so the primary transcript
        frozen at alt entry is returned instead.

        Reflects the LAST COMMITTED FRAME: this reads the promoted Qt document, and
        `_force_current_frame` deliberately does NOT repaint while a render is
        deferred (an active selection, DEC 2026 sync, or a SIGWINCH resize that has
        not yet been redrawn -- see `_render_tui` / `_sync_tui_size`). Rows clipped
        into pyte history by such a resize are still in the pyte model and appear on
        the next render, but are not yet promoted here -- so the dump is the last
        painted frame, not a guaranteed-exhaustive live snapshot."""
        if self._alt_saved is not None:
            return self._alt_primary_text
        self._force_current_frame()      # the dump must include the last unpainted frame
        grid_top = max(0, self.document().blockCount() - self._grid_rows)
        return self._walk_document_text(end_block=grid_top)

    def _collect_state(self):
        """A deterministic snapshot of the CURRENT terminal state, branching on the
        display mode: TUI reads the live pyte grid + its scalar state; CLI (no escape
        interpreter, self._screen is None) reads the line document + the SGR pen. The
        wrapper-level flags pyte does not model -- the alternate screen and mouse
        reporting -- are added in both modes. Volatile fields (the alt-owner pgrp,
        timers) are deliberately excluded so two idle snapshots are identical. See
        secure_terminal.state_dump for the format.

        While a text selection holds the render (see below), TUI reads the LAST-PAINTED grid
        frame instead of the live pyte model, so the grid rows stay coherent with the
        (equally deferred) scrollback document and match what is actually on screen -- the
        on-screen grid is frozen by the same selection guard. This is deliberate; the dump
        catches up when the selection clears and a render re-arms."""
        # Bind the narrowed screen once: `screen is not None` IS the TUI test, so every
        # attribute read below narrows cleanly (no unguarded self._screen.<attr>).
        screen = self._screen if self._grid_mode() else None
        tui = screen is not None
        alt_active = self._alt_saved is not None
        # While a text selection is active, _render_tui bails (a rebuild would drag the
        # selection), so _scrollback_above_grid's document is the LAST-PAINTED frame, not the
        # live one. Reading the live pyte grid for `rows` would then stitch a newer grid onto
        # that older scrollback -- an incoherent two-frame dump. Serve the same-frame painted-grid
        # snapshot so `rows` and `document` are ONE frame. PRIMARY only (alt returns a frozen
        # primary transcript, already decoupled from the live alt grid) and only once a frame has
        # been painted (else nothing coherent to pair -- fall back to the live grid).
        grid = screen
        if (tui and not alt_active and self._painted_screen is not None
                and (self._mouse_selecting or self.textCursor().hasSelection())):
            grid = self._painted_screen
        # A frozen primary is held whenever alt is active, and a TUI->CLI switch leaves it
        # held (apply_tui does not _alt_leave, and _screen is never cleared), so key the
        # saved-primary dims on the LIVE pyte screen, not the grid-mode-gated `screen` --
        # else a CLI dump reports alt_screen:true with saved_primary:null. Report the dims,
        # never the frozen buffer's identity (not a stable value).
        live = self._screen
        saved_primary = ((live.columns, live.lines)
                         if alt_active and live is not None else None)
        return state_dump.collect(
            grid,
            mode='tui' if tui else 'cli',
            columns=grid.columns if grid is not None else self._cols,
            alt_screen=alt_active,
            saved_primary=saved_primary,
            mouse_modes=self._mouse_modes,
            title=self._last_title,
            palette=self._osc_palette,
            cli_pen=None if tui else self._sgr,
            document=self._scrollback_above_grid() if tui else self.transcript_text())

    def dump_state(self, fmt='text', max_bytes=None):
        """The current terminal state as a string: 'text' (human + technical, diffable;
        blank cells/rows elided) or 'json' (machine round-trip). Deterministic -- an
        idle terminal dumps identical bytes on repeat calls. For 'json', max_bytes bounds
        the output by dropping whole rows / truncating the document so it stays VALID
        JSON under a transport frame cap (the text form has no such structural need).

        While FROZEN, returns the snapshot captured at freeze (`_frozen_state`) rather than
        re-reading the still-advancing live model, so `ctl dump-state` gives exactly the frame the
        user froze -- the debugging contract ("freeze a buggy frame, then inspect it")."""
        snap = self._frozen_state if (self._frozen and self._frozen_state is not None) \
            else self._collect_state()
        return state_dump.dump_json(snap, max_bytes=max_bytes) if fmt == 'json' \
            else state_dump.dump_text(snap)

    def transcript_text(self):
        """The CURRENT frame/screen as lossless, pure-ASCII (except the real glyphs Show
        mode keeps) text. In TUI this is the live grid -- what 'Save Current Screen'
        captures and what the session-restore file records. See scrollback_text() for the
        'Save Transcript' append-only history (which excludes the ephemeral alt grid)."""
        self._force_current_frame()  # a save must include the last unpainted/ungated frame
        return self._walk_document_text()

    def scrollback_text(self):
        """The append-only SCROLLBACK for 'Save Transcript'. The alternate screen is NOT
        scrollback (konsole/xterm exclude it): while a full-screen program holds it, the
        primary transcript frozen at entry is returned instead of the live grid, and each
        finished full-screen session leaves ONE final-frame snapshot appended as a bounded
        record. Outside the alt screen this is just the current document."""
        if self._alt_saved is not None:
            base = self._alt_primary_text
        else:
            base = self.transcript_text()
        if not self._alt_exit_snapshots:
            return base
        # A full-screen (alternate-screen) session has no position in the LINEAR
        # scrollback, so its recorded frames are a trailing section, oldest first --
        # deliberately NOT interleaved with the primary scrollback above (there is no
        # scrollback line to interleave them at). Headed so a reader is not misled into
        # reading the order as chronological relative to the primary output.
        return (base + '\n===== full-screen application sessions '
                '(recorded separately, not in scroll order) ====='
                + ''.join(self._alt_exit_snapshots))

    def _walk_document_text(self, end_block=None):
        """Render the CURRENT document to lossless text WITHOUT forcing a frame (a
        read-only walk, safe to call from the feed path). In Box mode the display
        collapses every neutralized byte to an inert box, which toPlainText saves as a
        bare '_' -- losing which codepoint it was. A saved record must not, so walk the
        RENDERED document (line edits, wraps and scrollback already applied -- unlike the
        capped raw stream) and expand each box to its source codepoint named inline
        (<U+XXXX NAME>, the Detail rendering). Non-box display passes through unchanged:
        Reveal/Detail already carry <U+XXXX> badges, and Show keeps the glyph you opted
        into. Works the same in CLI and TUI (both render a document).

        `end_block` bounds the walk to blocks [0, end_block) -- the scrollback ABOVE the
        live grid, used by the state dump so the current grid (already dumped per-cell) is
        not duplicated. None (the default) walks the whole document."""
        doc = self.document()
        out = []
        cur = QTextCursor(doc)
        block = doc.begin()
        first = True
        idx = 0
        while block.isValid():
            if end_block is not None and idx >= end_block:
                break
            idx += 1
            if not first:                       # blocks are newline-separated,
                out.append('\n')                # exactly like toPlainText
            first = False
            # Walk the per-run code points via the shared seam: in TUI grid mode
            # the source cp is in the block's _GridRow (layout formats are not
            # queryable), in CLI line mode it is on the fragment's char format.
            for a, b, cp in self._doc_runs(block):
                cur.setPosition(a)
                cur.setPosition(b, QTextCursor.MoveMode.KeepAnchor)
                text = cur.selectedText()
                if BOX in text:
                    # A real U+25A1 the program printed is kept as its glyph in Show
                    # mode (cp is its own codepoint) -- it is NOT a neutralization
                    # placeholder, so it is left untouched, matching _export_ascii's
                    # Show invariant. Otherwise the box stands in for a neutralized
                    # byte: name its source codepoint inline, or (untagged, e.g. past
                    # the marking cap) the ASCII placeholder.
                    if not (cp == 0x25a1 and self._mode == 'show'):
                        text = (text.replace(BOX, render_output(chr(cp), 'detail'))
                                if cp is not None else text.replace(BOX, '_'))
                if SPACE_MARK in text:
                    # SPACE_MARK stands in for a neutralized non-ASCII space: name its
                    # source codepoint inline (<U+00A0 NO-BREAK SPACE>, the Detail
                    # rendering), so the record stays lossless and a non-breaking space
                    # is unmistakable. A real U+2423 the program printed in Show mode
                    # (cp is its own, non-space code point) is kept as its glyph,
                    # matching the BOX branch; untagged falls back to '_'.
                    if not (cp == 0x2423 and self._mode == 'show'):
                        text = (text.replace(SPACE_MARK, render_output(chr(cp), 'detail'))
                                if cp is not None else text.replace(SPACE_MARK, '_'))
                out.append(text)
            block = block.next()
        return ''.join(out)

    def _export_selection_fragment(self, text, cp, strip=False):
        """Map ONE selected run's display text to what leaves the widget, using its
        recorded SOURCE code point to tell a synthetic marker from a real glyph the
        program printed -- the distinction _export_ascii, a pure string map with no
        code-point context, cannot make.

        Outside Show mode _export_ascii is exact (every non-ASCII byte is a marker),
        so defer to it. In Show mode the SYNTHETIC SPACE_MARK -- our stand-in for a
        neutralized non-ASCII space, whose cp is the SOURCE byte, not 0x2423 -- always
        maps to '_' (it must never round-trip as its glyph or a plain space); a real
        U+2423 the child printed (cp IS 0x2423) is kept.

        `strip` (the ASCII copy paths: PRIMARY/drag + the review's 'stripped' action)
        ALSO collapses a SYNTHETIC BOX (a neutralized invisible, cp != 0x25a1) to '_'.
        A real U+25A1/U+2423 (cp == the glyph) is kept AS ITS GLYPH here and dropped by
        the downstream sanitize_clipboard as ordinary non-ASCII -- so it is no longer
        clobbered into a marker-look-alike '_' (the #5 marker/content collision). The
        UNICODE opt-in path (strip=False) keeps the synthetic BOX as its visible glyph,
        unchanged -- the user chose to copy real unicode."""
        if self._mode != 'show':
            return self._export_ascii(text)
        if SPACE_MARK in text and cp != 0x2423:
            text = text.replace(SPACE_MARK, '_')
        if strip and BOX in text and cp != 0x25a1:
            text = text.replace(BOX, '_')
        return text

    def _selection_text(self, strip=False):
        """The current selection as it would leave the widget: soft-autowrapped
        rows (blocks _paint_line marks with the _BLK_WRAP_CONT bit) are joined so a line that
        wrapped at the terminal width copies as one line, like a real terminal --
        not with a spurious newline at each wrap -- and each neutralized placeholder
        is mapped back to ASCII per _export_selection_fragment. '' if nothing
        selected. Walks FRAGMENTS (not whole blocks) so each carries its own source
        code point, the only way to keep a real Show-mode U+2423/U+25A1 the program
        printed while still collapsing the synthetic markers."""
        cursor = self.textCursor()
        if not cursor.hasSelection():
            return ''
        doc = self.document()
        start, end = cursor.selectionStart(), cursor.selectionEnd()
        parts: list = []
        block = doc.findBlock(start)
        while block.isValid() and block.position() <= end:
            if parts and not (_blk_flags(block) & _BLK_WRAP_CONT):
                parts.append('\n')
            # Walk per-run (grid _GridRow or line fragments) so each carries its own
            # source code point -- the only way to keep a real Show-mode U+2423/U+25A1
            # the program printed while still collapsing the synthetic markers.
            for a, b, cp in self._doc_runs(block):
                lo, hi = max(start, a), min(end, b)
                if lo < hi:
                    # slice with a QTextCursor, whose positions are the same UTF-16
                    # code units as start/end -- Python str slicing counts code points
                    # and mis-slices an astral char.
                    seg = QTextCursor(doc)
                    seg.setPosition(lo)
                    seg.setPosition(hi, QTextCursor.MoveMode.KeepAnchor)
                    parts.append(
                        self._export_selection_fragment(seg.selectedText(), cp, strip))
            block = block.next()
        return ''.join(parts)

    def createMimeDataFromSelection(self):
        cursor = self.textCursor()
        if not cursor.hasSelection():
            return super().createMimeDataFromSelection()
        data = QMimeData()
        # The X11 PRIMARY selection (mouse-select) and drag-and-drop go through here
        # AUTOMATICALLY, with no review UI possible -- so strip to safe ASCII (as the
        # copy review's 'stripped' action does). Otherwise a Show-mode homoglyph would
        # reach a middle-click-paste / drop target unreviewed, exactly the leak the
        # copy review exists to stop. Ctrl+C still routes through copy()'s review, so
        # keeping a real glyph stays an explicit, reviewed choice. The display-aware
        # strip maps a Show-mode box / box-drawing glyph to an ASCII stand-in first, so
        # a selected box copies as '_' instead of collapsing to the surrounding spaces.
        data.setText(sanitize_clipboard_display(self._selection_text(strip=True)))
        return data

    def copy(self):
        """Copy the selection, reviewing it first when it would carry unicode /
        control characters out to the system clipboard (per the copy_warn setting).
        The display is already sanitized -- Box/Reveal/Detail export pure ASCII --
        so a review only arises in Show mode, where real glyphs (a homoglyph, CJK)
        are kept: e.g. after `cat evil-log`, selecting and copying would otherwise
        put the look-alike straight on the clipboard. Reuses the SAME review bar
        and preview as paste; configured SEPARATELY (copy and paste are opposite
        trust directions)."""
        text = self._selection_text()
        if not text or self._review_active:
            return
        has_unicode, has_control = paste_findings(text)
        warn = self._copy_warn
        if warn == 'always' or (warn == 'unicode' and (has_unicode or has_control)):
            self._pending_copy = text
            # Capture the ASCII 'stripped' form now too (selection is about to be frozen
            # under review): it resolves a synthetic BOX to '_' cp-aware, so the later
            # 'stripped' action need not guess from the cp-less preview text.
            self._pending_copy_strip = self._selection_text(strip=True)
            self._review_active = True
            # no countdown for copy: it is not executed, so the anti-fat-finger
            # gate the paste review needs does not apply (delay 0).
            self.copy_review_requested.emit(text, 0)
            return
        # Review off ('never'): the selection already keeps its unicode (a deliberate
        # copy is not stripped); if it was risky, it reaches the clipboard unreviewed,
        # so light the risk lamp.
        if warn == 'never' and (has_unicode or has_control):
            self.unreviewed_risk.emit()
        self._set_clipboard(sanitize_clipboard_unicode(text))

    def dispatch_pending_copy(self, action, edited=None):
        """Resolve a held copy review: 'stripped' copies ASCII only, 'unicode'
        keeps printable non-ASCII, 'reject' copies nothing. Re-enables input and
        tells the window to hide the review bar. A no-op if none pending. `edited`,
        when given, is the review bar's edited buffer, copied in place of the
        originally held selection (still sanitized on the way out)."""
        if not self._review_active:
            return
        text = self._pending_copy if edited is None else edited
        # The 'stripped' action uses the cp-aware ASCII form (synthetic BOX already '_',
        # a real U+25A1/U+2423 left as its glyph for sanitize_clipboard_display to drop);
        # a user-EDITED buffer has no synthetic markers, so it is its own strip source.
        strip_text = self._pending_copy_strip if edited is None else edited
        self._pending_copy = None
        self._pending_copy_strip = None
        self._review_active = False
        self.paste_review_resolved.emit()
        if text is None or action == 'reject':
            return
        safe = (sanitize_clipboard_unicode(text) if action == 'unicode'
                else sanitize_clipboard_display(strip_text))
        self._set_clipboard(safe)

    def _set_clipboard(self, text):
        """Write a DELIVERED copy to BOTH the Ctrl+V clipboard AND, where it exists
        (X11), the PRIMARY selection, so a MIDDLE-CLICK paste yields the REVIEWED text
        too. Without the PRIMARY write the terminal's own mouse-selection -- published
        to PRIMARY, ASCII-stripped, by _publish_primary -- still owns PRIMARY, so a
        middle-click after a copy-review edit pasted the ORIGINAL selection, not the
        user's edits (and a copy-review transform would be silently bypassed). No-op on
        PRIMARY where there is none (Wayland/macOS)."""
        board = QGuiApplication.clipboard()
        if board is not None:    # non-None under a running QApplication; positive form
            board.setText(text)  # keeps the guard's body covered (no dead early-return)
            if board.supportsSelection():
                board.setText(text, QClipboard.Mode.Selection)

    def _reviewed_context_menu(self, pos):
        """The standard context menu, but with Copy/Cut rerouted through our
        reviewed copy(): their default targets are Qt's NON-virtual C++ copy()
        slot, which bypasses the copy() override and would put a raw (Show-mode)
        selection straight on the clipboard. (Paste goes through insertFromMimeData,
        which IS virtual and already reviewed.)"""
        menu = cast(QMenu, self.createStandardContextMenu(pos))
        for act in menu.actions():
            if act.objectName() in ('edit-copy', 'edit-cut'):
                try:
                    act.triggered.disconnect()
                except TypeError:
                    pass   # no prior connection -> nothing to disconnect
                act.triggered.connect(lambda _checked=False: self.copy())
        # Let the owning window append its app-level toggles (system tray, clipboard
        # sanitizer), so they are reachable from the right-click menu too. A preview
        # pane's window() is not a MainWindow and has no such method -> nothing added.
        add = getattr(self.window(), 'add_terminal_context_actions', None)
        if add is not None:
            add(menu)
        return menu

    def contextMenuEvent(self, event):
        self._reviewed_context_menu(event.pos()).exec(event.globalPos())

    def _write(self, data):
        """Write as much of `data` to the pty as the child accepts and return the
        number of BYTES actually written (0..len(data)); a full write returns
        len(data). The single point where anything reaches the child's input
        (keystrokes, paste, the one gated clipboard reply), so it is the choke point
        the reflection-oracle test spies. Retries a partial write / EAGAIN on the
        non-blocking fd (a large clipboard reply is ~87 KiB, more than one os.write
        may accept), bounded so a program that never drains its input cannot hang us.
        A SHORT return (< len(data)) means a wedged/gone or slow child left a tail
        unwritten: the OSC-52 reply path uses it to avoid leaving a dangling escape,
        and the staged-paste path to RESUME from the offset rather than re-send (and
        duplicate) the already-delivered prefix."""
        if self._fd is None:
            return 0
        raw = data if isinstance(data, (bytes, bytearray)) else bytes(data)
        total = len(raw)
        view = memoryview(raw)
        deadline = time.monotonic() + 2.0
        while view:
            try:
                view = view[os.write(self._fd, view):]
            except BlockingIOError:
                if time.monotonic() > deadline:
                    break
                self._poll_ready(self._fd, select.POLLOUT, 0.05)   # wait until writable
            except OSError:
                break           # child gone / pty closed -> the unwritten tail is dropped
        return total - len(view)

    # -- signalling the foreground program ------------------------------------
    def _foreground_pgrp(self):
        """The terminal's foreground process group, or None. This is the running
        command (e.g. nano), not necessarily the shell."""
        if self._fd is None:
            return None
        try:
            pgrp = os.tcgetpgrp(self._fd)
        except OSError:
            return None
        return pgrp if pgrp > 0 else None

    def _child_raw_mode(self):
        """True when the pty is in NON-CANONICAL (raw) mode, i.e. a program has
        taken the keyboard over character-by-character instead of letting the
        kernel cook a line -- what every full-screen and cursor-addressing program
        does. TIOCGETS on the master reports the pty's line discipline, so this
        needs no cooperation from the child and, unlike every escape-based
        detector, does not depend on what the terminfo entry advertises."""
        if self._fd is None:
            return False
        try:
            attrs = termios.tcgetattr(self._fd)
        except (OSError, termios.error):
            return False
        return not attrs[3] & termios.ICANON        # attrs[3] == c_lflag

    def cwd_basename(self):
        """The basename of the foreground process's working directory (the shell's
        when nothing else runs), for a useful default tab label -- "~" for home,
        else the directory name. None if it cannot be read. This is a far more
        informative default than a static "shell": it tracks where you are as you
        cd around."""
        pgrp = self._foreground_pgrp()
        if pgrp is not None:
            pid = pgrp
        elif self._pid is not None and self._pid_is_current_child():
            pid = self._pid
        else:
            return None     # no foreground pgrp, and the shell pid is gone / freed + reused
        try:
            path = os.readlink('/proc/%d/cwd' % pid)
        except OSError:
            return None
        home = os.path.expanduser('~')
        if path == home:
            return '~'
        return os.path.basename(path.rstrip('/')) or '/'

    def shell_cwd(self):
        """The SHELL's full working directory (where the prompt sits), for saving a
        session tab so it restores in the same place. Always the shell pid (not the
        foreground pgrp): that is the canonical prompt location. '' if unreadable."""
        if self._pid is None or not self._pid_is_current_child():
            return ''       # no child, or self._pid was freed and reused by a stranger
        try:
            return os.readlink('/proc/%d/cwd' % self._pid)
        except OSError:                   # pragma: no cover -- defensive: a current child's
            return ''                     #   /proc/<pid>/cwd is normally readable

    @staticmethod
    def _read_exe(pid):
        """The path /proc/<pid>/exe points at -- the real binary the kernel exec'd for
        this pid -- or None. UNLIKE /proc/<pid>/comm (which the child forges with a write
        to /proc/self/comm), exe reflects the actual executable and CANNOT be rewritten by
        the child, so it is a trustworthy process-identity signal."""
        try:
            target = os.readlink('/proc/%d/exe' % pid)
        except OSError:
            return None
        # The kernel appends ' (deleted)' when the binary was unlinked or replaced
        # (an apt upgrade of bash/dash unlinks the old inode). The spawn-time baseline
        # was captured BEFORE that, so a raw compare would see the suffix only on the
        # LIVE read and mis-ID an idle, never-exec'd shell as a foreground program --
        # which the panic Terminate would then kill. Strip it so both reads normalize.
        # Strip ONLY when the suffix is the kernel's synthetic marker, not part of a real
        # filename: the kernel appends it to an UNLINKED path, so the "<name> (deleted)" path
        # does not exist on disk. A file literally named "<name> (deleted)" (exec'd to spoof
        # the strip into matching the baseline) DOES exist, so keep its real path -- else a
        # replaced child would read as "still the original", defeating _child_execd.
        deleted = ' (deleted)'
        if target.endswith(deleted) and not os.path.exists(target):
            return target[:-len(deleted)]
        return target

    @staticmethod
    def _pid_start_time(pid):
        """Field 22 (starttime, clock ticks since boot) of /proc/<pid>/stat, or None. It is
        FIXED for a pid's lifetime and differs for the next process that reuses the pid, so
        (pid, starttime) identifies THIS child even after the pid is freed. field 2 (comm) may
        contain spaces and parentheses, so parse everything AFTER the last ')': field 3
        (state) is then index 0, and starttime (field 22) is index 19."""
        try:
            with open('/proc/%d/stat' % pid, 'rb') as handle:
                data = handle.read()
        except OSError:
            return None
        rparen = data.rfind(b')')
        if rparen < 0:  # pragma: no cover - /proc/<pid>/stat always contains the comm ')'
            return None
        fields = data[rparen + 2:].split()
        try:
            return int(fields[19])
        except (IndexError, ValueError):  # pragma: no cover - a real /proc stat line is well-formed
            return None

    def _pid_is_current_child(self):
        """True only while self._pid still names OUR spawned child, not a reused pid. Guards
        the pid-reuse TOCTOU: after the child exits, reap_pty_children frees the pid before
        _release_pty clears self._pid, so getpgid(self._pid) / /proc/<self._pid> would trust
        whatever process reused the slot. Compare the live /proc start-time to the spawn
        baseline. An exec-failed launch is refused outright (no child ever ran); otherwise
        falls back to True when no baseline was captured for a child that DID exec
        (starttime unreadable at spawn), to preserve the prior behaviour rather than
        over-refuse."""
        if self._pid is None:
            return False
        if self._command_exec_failed:
            # The program never exec'd (missing / non-executable -- PROGRAM): the child
            # wrote its failure byte and exited at once, so self._pid is a corpse whose slot
            # the OS may already have reused. There is no live child of ours to signal or to
            # read /proc for -- refuse, so no caller (SIGHUP, killpg, /proc/<pid>/cwd) trusts
            # a reused pid. _spawn_starttime is None here too, so this MUST precede the
            # unreadable-at-spawn fallback below, which is only for a child that really ran.
            return False
        if self._spawn_starttime is None:
            return True
        return self._pid_start_time(self._pid) == self._spawn_starttime

    def _child_execd(self):
        """True when a LOGIN-shell tab's direct child has been REPLACED via the shell
        `exec` builtin (exec vim, exec ssh ...). `exec` does not fork, so the pid and
        pgrp are unchanged and the tcgetpgrp heuristic still reads 'bare shell prompt' --
        but /proc/<pid>/exe now points at a DIFFERENT binary. exe is the kernel's record
        of the real executable and CANNOT be rewritten by the child -- unlike comm, which
        a write to /proc/self/comm forges (that spoof both killed an idle shell via the
        panic button AND hid a stuck exec'd program from it) -- so comparing the live exe
        to the spawn-time baseline is a trustworthy signal that the shell was replaced.
        The panic button then acts on the exec'd program and the mode-toggle re-export
        refuses to type into it. Residual (inherent, narrow): an exec of the SAME binary
        as the login shell is indistinguishable from the shell itself, exactly like a
        stdin-reading builtin (read/select/here-doc) that shares the process and has no
        reliable signal -- the documented paste residual (see _insert_next_staged)."""
        if self._pid is None or self._spawn_exe is None:
            return False
        exe = self._read_exe(self._pid)
        if exe is None:
            # /proc/<pid>/exe is UNREADABLE on this live child (the sole caller,
            # _is_killable_fg under pgrp == child_pgrp, reaches here only for a
            # foreground child already confirmed current). A bare login shell is
            # same-uid and dumpable, so its exe ALWAYS reads; an unreadable exe means
            # the child dropped dumpability by exec-ing a hardened / setuid-style
            # program (a non-dumpable /proc/<pid>/exe). Fail toward REPLACED so the
            # panic button still terminates it and the mode-toggle re-export refuses to
            # type into it -- treating a non-dumpable exec'd program as the bare shell
            # would let it escape Terminate (a stuck-program footgun).
            return True
        return exe != self._spawn_exe

    def _is_killable_fg(self, pgrp, child_pgrp, our):
        """True when foreground process group `pgrp` is a program Terminate should signal:
        a real program in front -- not our own group, and (for a LOGIN-shell tab) not the
        bare shell's own group unless the shell was `exec`-replaced. A `-- PROGRAM` tab's
        child IS the program (nano, htop), so its own pgrp qualifies. Single source for
        the button-enable check (has_foreground_program) and the kill target (terminate)."""
        if pgrp is None or pgrp == our:
            # None: no foreground / the tty is not taken yet. our: the tty is still OUR
            # group (between pty.fork() and the child's execvp) -- us, not a program to
            # terminate. Without the `our` guard a just-opened tab wrongly reads "busy".
            return False
        if child_pgrp is not None and pgrp == child_pgrp:
            # The direct child's OWN group: a bare LOGIN-shell prompt (nothing to
            # terminate) UNLESS launched as `-- PROGRAM` (_command set) or the shell was
            # replaced via the `exec` builtin (_child_execd, caught by process identity).
            return self._command is not None or self._child_execd()
        return True

    def has_foreground_program(self):
        """True when a program holds the foreground, i.e. there is something for Terminate
        to act on (drives the toolbar/menu button-enable poll)."""
        if self._pid is not None and not self._pid_is_current_child():
            return False                  # our child exited / pid freed + reused by a stranger
        try:
            child_pgrp = os.getpgid(self._pid) if self._pid is not None else None
        except ProcessLookupError:
            return False                  # child already gone (auto-reaped)
        return self._is_killable_fg(self._foreground_pgrp(), child_pgrp, os.getpgrp())

    def _foreground_target(self):
        """The process group Terminate should SIGTERM, or None. Samples the foreground pgrp
        briefly, because it can FLIP: a shell that keeps reclaiming the terminal (an async
        prompt drawing between commands) makes a single tcgetpgrp sometimes catch the SHELL
        even while a job runs -- which would wrongly hit the bare-shell guard and no-op the
        panic button (a field-reported "Terminate does nothing"). Returns the first sample
        that is a killable foreground, so a real job is caught even when other samples show
        the shell; None only when NO killable foreground appears across the window, so a
        true bare prompt stays protected."""
        if self._pid is not None and not self._pid_is_current_child():
            return None
        try:
            child_pgrp = os.getpgid(self._pid) if self._pid is not None else None
        except ProcessLookupError:
            return None
        our = os.getpgrp()
        for i in range(8):
            pgrp = self._foreground_pgrp()
            if self._is_killable_fg(pgrp, child_pgrp, our):
                return pgrp
            if i < 7:
                time.sleep(0.02)          # ~160ms window; a stable foreground returns at once
        return None

    def terminate_foreground(self):
        """Guaranteed escape hatch for a program that ignores Ctrl+C / Ctrl+\\
        (a stuck TUI): SIGTERM the foreground process group now, then SIGKILL any
        survivor after a grace period. A no-op when only the shell is in the
        foreground, so the panic button never kills your shell out from under a
        bare prompt. Returns True when a program was actually signalled.

        The target comes from _foreground_target, which SAMPLES the foreground pgrp (it
        can flip under an async-prompt shell) so a real job is not missed by a single read
        that happened to catch the shell -- while a genuine bare prompt still yields None."""
        signalled, _ = self._terminate_pgrp(self._foreground_target())
        return signalled

    def _terminate_pgrp(self, pgrp):
        """SIGTERM `pgrp` now, then SIGKILL any survivor after a grace period. The single
        kill primitive shared by terminate_foreground AND terminate_debug, so the diagnostic
        reports the outcome of the SAME attempt -- never a parallel recomputation that could
        disagree. Returns (signalled, errno): (False, None) when pgrp is None (nothing to
        terminate), (False, errno) if the SIGTERM raised, (True, None) on a delivered SIGTERM."""
        if pgrp is None:
            return (False, None)
        # Capture the group LEADER's start-time BEFORE the SIGTERM (the leader's pid == the
        # pgid), so the deferred SIGKILL can confirm the SAME group is still there. Sampling
        # it AFTER the kill leaves a window where the SIGTERM'd leader exits and its pgid is
        # reused by an unrelated process (a real race, amplified by our own pty.fork() cadence
        # when a tab is closed and another opened) -- leader_start would then record the
        # STRANGER, and the identity-gated recheck at fire time would SIGKILL it. Sample first.
        leader_start = self._pid_start_time(pgrp)
        try:
            os.killpg(pgrp, signal.SIGTERM)
        except OSError as exc:
            return (False, exc.errno)
        # PARENT the grace timer to self so it is destroyed with the widget: a bare
        # QTimer.singleShot survives a tab close and, ~2s later, fires its lambda against the
        # deleteLater'd C/C++ object -> RuntimeError -> the WHOLE app aborts (as main.py's
        # _tab_is_live guard documents for the same class). shutdown() also stops it, so the
        # close_tab path (shutdown + deleteLater) cancels it deterministically.
        self._survivor_timer = QTimer(self)
        self._survivor_timer.setSingleShot(True)
        self._survivor_timer.timeout.connect(
            lambda: self._kill_pgrp_survivor(pgrp, leader_start))
        self._survivor_timer.start(self._SURVIVOR_GRACE_MS)
        return (True, None)

    def _kill_pgrp_survivor(self, pgrp, leader_start):
        """Deferred SIGKILL of a SIGTERM'd foreground group's survivors, gated on IDENTITY so a
        pgid reused after the original job exited in the grace window is never killed -- WITHOUT
        sparing a stuck group whose leader merely exited while its children ignore SIGTERM.

        A pgid can only be REUSED by a brand-new group leader, and a leader has pid == pgid
        (setsid/setpgid set pgid to the creator's pid). So a live /proc/<pgid> whose start-time
        differs from the one sampled at SIGTERM is the ONLY reuse case -- refuse exactly that.
        When /proc/<pgid> is gone, the pgid was NOT reused (no new leader claimed it), so any
        surviving members are OUR original group's (leader reaped, children lingering) -> kill
        them. leader_start None (leader died before we could sample it) + a live differing
        leader now is treated as reuse; leader_start None + no live leader still escalates."""
        cur = self._pid_start_time(pgrp)
        if cur is not None and cur != leader_start:
            return          # a different LIVE process reused the pgid as its leader -> spare it
        try:
            os.killpg(pgrp, 0)      # any member still alive?
        except OSError:
            return                  # group fully gone -> nothing to kill
        try:
            os.killpg(pgrp, signal.SIGKILL)
        except OSError:
            pass            # exited between the recheck and the kill -> fine

    def terminate_debug(self):
        """A copyable diagnostic for the Terminate action that ALSO performs the real
        Terminate and reports its outcome, so the diagnosis and the action are one and the
        same attempt. Reports every input the kill decision reads, SAMPLES the foreground
        process group several times (a foreground that keeps changing -- e.g. a shell
        reclaiming the terminal for an async prompt -- makes a single-snapshot Terminate
        race), probes signal permission with signal 0, then calls terminate_foreground() and
        reports its result. A `would terminate ... SHOULD signal it` next to a
        `terminate_foreground() False` pinpoints a real disagreement to fix."""
        import errno as _errno
        out = []

        def line(key, val):
            out.append('%-24s %s' % (key, val))

        def err(exc):
            _eno = getattr(exc, 'errno', None)
            code = _errno.errorcode.get(_eno, _eno) if isinstance(_eno, int) else '?'
            return 'ERROR %s: %s' % (code, exc)

        line('pty fd', self._fd)
        our = os.getpgrp()
        line('our process group', our)
        # Sample the foreground pgrp repeatedly (~250ms) to expose a FLIPPING foreground:
        # a stable value means a single read is reliable; alternating values are exactly
        # what makes a single-read Terminate race. Same reader terminate uses.
        samples = []
        for i in range(10):
            samples.append(self._foreground_pgrp())
            if i < 9:
                time.sleep(0.025)
        line('foreground pgrp samples', samples)
        fpg = samples[-1]
        line('child _pid', self._pid)
        line('_command', repr(self._command))
        cpg = None
        if self._pid is not None:
            try:
                cpg = os.getpgid(self._pid)
                line('child process group', cpg)
            except OSError as exc:
                line('child process group', err(exc))
        line('pid is current child', self._pid_is_current_child())
        line('child exec-replaced', self._child_execd())
        line('has_foreground_program', self.has_foreground_program())
        # Distinct FOREGROUND-JOB pgrps seen across the window: OBSERVATIONAL only (a real
        # program in front sits in its own group, != our group and != the shell's). Kept to
        # make a FLIPPING foreground visible; the kill decision is _foreground_target below.
        jobs = sorted({s for s in samples if isinstance(s, int) and s != our and s != cpg})
        line('foreground job pgrps', jobs if jobs else '(none seen -- only shell/self)')
        if len({s for s in samples if s is not None}) > 1:
            line('FLIPPING', 'YES -- the foreground process group is not stable; a single '
                            'read (what a naive Terminate uses) will sometimes catch the '
                            'shell and no-op. _foreground_target samples to avoid this.')
        # The AUTHORITATIVE target: computed ONCE by the SAME function terminate uses, then
        # reported, probed, and killed below -- so the verdict can never disagree with the
        # action (the whole reason the diagnostic performs the real Terminate).
        target = self._foreground_target()
        line('_foreground_target()',
             ('pgrp %d (Terminate will signal this group)' % target) if target is not None
             else 'None (no killable foreground -- Terminate is a no-op)')
        if target is not None:
            verdict = ('a real foreground job runs (pgrp %d) -- Terminate SHOULD signal it'
                       % target)
        elif fpg is None:
            verdict = 'no foreground process group'
        elif fpg == our:
            verdict = 'the foreground group is our own -- nothing to do'
        else:
            verdict = 'only the bare login shell is in front -- nothing to terminate'
        line('would terminate', verdict)
        if target is not None:                    # signal 0 sends NOTHING -- a pure probe
            try:
                os.killpg(target, 0)
                line('killpg(%d, 0) probe' % target, 'ok -- group exists and is signalable')
            except OSError as exc:
                line('killpg(%d, 0) probe' % target, err(exc))
        # Run the real Terminate against the SAME target and report it here, so the decision
        # above and the outcome are ONE attempt -- no parallel recomputation that could differ.
        signalled, errno_val = self._terminate_pgrp(target)
        if errno_val is not None:
            line('killpg(SIGTERM) errno', _errno.errorcode.get(errno_val, errno_val))
        line('terminate_foreground()',
             '%s (True = a real SIGTERM was just sent to the foreground group)' % signalled)
        return '\n'.join(out)

    # Pids of OUR pty shells. The app's SIGCHLD handler reaps ONLY these, never a
    # subprocess.run child -- a blanket SIGCHLD=SIG_IGN would auto-reap those too and make
    # their returncode read 0 (a fail-open: e.g. terminfo `tic ... check=True` would never
    # raise on a real failure).
    _LIVE_PTY_PIDS: set[int] = set()

    @classmethod
    def reap_pty_children(cls):
        """WNOHANG-reap any of our exited pty shells, so a closed tab whose child dies
        asynchronously leaves no defunct process. Driven by the app's SIGCHLD handler
        (main.main). Touches only our registered pids; a subprocess child is left for
        subprocess to reap, keeping its returncode truthful."""
        for pid in list(cls._LIVE_PTY_PIDS):
            try:
                reaped = os.waitpid(pid, os.WNOHANG)[0]
            except (OSError, ChildProcessError):
                cls._LIVE_PTY_PIDS.discard(pid)   # vanished / not ours -> forget it
                continue
            if reaped:
                cls._LIVE_PTY_PIDS.discard(pid)   # reaped -> forget it

    # -- input: printable ASCII + signal-key allowlist ------------------------
    _TUI_KEYS = None      # built lazily below (needs Qt.Key at call time)
    _LINE_KEYS = None     # line-mode cursor/history keys, built lazily
    _NON_CONTENT_KEYS = None   # keys that cannot leave prompt text, built lazily

    def keyPressEvent(self, event):
        if self._preview:
            # A preview has no child to type to; defer to the read-only base so
            # selection, copy and scrolling still work, but nothing is ever sent.
            super().keyPressEvent(event)
            return
        if self._review_active:
            # A pasted OR copied text is held for review: input is suspended so a
            # stray key can never leak into the shell, fire the paste, or release the
            # copy. Enter or Esc rejects (the safe default); everything else is
            # swallowed until a choice. Route to whichever review is actually pending
            # -- a copy review rejected through the paste dispatcher would clear the
            # paste state and strand _pending_copy set (a later copy dispatch no-ops).
            if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter,
                               Qt.Key.Key_Escape):
                if self._pending_copy is not None:
                    self.dispatch_pending_copy('reject')
                else:
                    self.dispatch_pending_paste('reject')
            return
        key = event.key()
        mods = event.modifiers()
        ctrl = mods & Qt.KeyboardModifier.ControlModifier
        shift = mods & Qt.KeyboardModifier.ShiftModifier
        alt = mods & Qt.KeyboardModifier.AltModifier
        # metaSendsEscape (xterm default, matching _tui_key): a plain Alt+key sends an ESC
        # prefix so readline Meta bindings (M-b/f/d, M-DEL) work at a shell prompt in line
        # mode too. Ctrl+Alt keeps its own meta handling in the Ctrl block below.
        alt_esc = b'\x1b' if (alt and not ctrl) else b''

        # Tab navigation is a window action and must work in both modes (even
        # while a full-screen program owns the keyboard): Ctrl+PageUp/Down switch
        # tabs, Ctrl+Shift+PageUp/Down move the current tab. Handled here, before
        # the TUI dispatch, so the program never receives them.
        if ctrl and key in (Qt.Key.Key_PageUp, Qt.Key.Key_PageDown):
            step = -1 if key == Qt.Key.Key_PageUp else 1
            (self.tab_move if shift else self.tab_step).emit(step)
            return

        # Shift+PageUp/PageDown are the LOCAL scrollback override Shift carries
        # throughout (Shift+wheel, Shift+click/drag, Shift+middle): on the PRIMARY
        # buffer they scroll THIS terminal's own scrollback and are ALWAYS consumed
        # here -- NEVER sent to the child -- in TUI mode too, so a full-screen program
        # on the primary buffer cannot steal them (konsole parity: Shift+PageUp is the
        # scrollback key on the primary buffer; an app that wants the raw key owns the
        # screen via the alternate buffer). Precedes the TUI dispatch for exactly that
        # reason; the CLI path's own Shift+scroll handling is below.
        #
        # The ALTERNATE screen is the one exception: it has no scrollback (the app owns
        # paging), so there these fall THROUGH to the child as VT input. Gated on
        # _grid_mode() so a lingering _alt_screen on a CLI tab still scrolls locally.
        #
        # The scroll itself is suppressed -- key still consumed, nothing sent -- when a
        # TUI grid holds no promoted scrollback (its document is entirely the live
        # frame, blockCount <= _grid_rows): such a canvas carries the SPURIOUS 1-row
        # scrollbar range _grid_fixed_canvas documents (the exact-fit fencepost), so a
        # page-scroll would ride it and shove the program's own row 0 off the top.
        # Consuming-without-scrolling avoids both that shove AND leaking the key to the
        # child (bash would read \e[5~ as history-search-backward). CLI mode (no grid)
        # always has a real scrolling document, so it always scrolls. Shift+Home/End are
        # never taken here: in TUI mode they stay modified cursor keys to the child
        # (ESC[1;2H / ESC[1;2F); CLI mode still scrolls them below.
        if (shift and not ctrl and not alt
                and key in (Qt.Key.Key_PageUp, Qt.Key.Key_PageDown)
                and not (self._grid_mode() and self._alt_screen)):
            if not (self._grid_mode()
                    and self.document().blockCount() <= self._grid_rows):
                self._scroll_key(key, True)
            return

        # In TUI mode the running program owns the keyboard: Ctrl+Shift+<key>
        # still reaches the window shortcuts, but everything else is encoded as
        # VT input (arrows, function keys, control bytes) and sent raw.
        if self.tui_active() and not (ctrl and shift):
            # Typing resumes input: clear a held selection so the grid rebuild (frozen by
            # _render_tui while a selection is active) resumes -- TUI keys go straight to the
            # child, never through Qt's editor, so the selection would otherwise persist and
            # freeze the view until a mouse click.
            self._clear_grid_selection()
            self._tui_key(event)
            return

        # Ctrl+Shift+<key> is reserved for the window (copy/paste, new/close tab,
        # zoom); let those fall through to the QAction shortcuts.
        if ctrl and not shift:
            # Ctrl+Alt is Meta: a real terminal (xterm metaSendsEscape, the default)
            # prefixes the control byte with ESC, so an UNBOUND Ctrl+Alt+<key> reaches
            # the child as ESC+byte (M-C-key). A key BOUND to a window shortcut fired
            # its QAction before this, so meta only ever prefixes a byte the child gets.
            meta = b'\x1b' if alt else b''
            # Send the control byte to the pty, exactly as a real terminal does.
            # In cooked mode the line discipline turns 0x03/0x1a/0x1c into
            # SIGINT/SIGTSTP/SIGQUIT for the foreground process group; a raw-mode
            # program (an editor, a pager, Claude Code) instead reads the byte
            # itself -- which is what makes readline's Ctrl+A/W/R/U and an app's
            # own "press Ctrl+C again to exit" work. Sending a real signal here
            # broke that. The Terminate action stays the escape hatch for a raw
            # program that ignores its interrupt. Still one-directional.
            #
            # Caret echo (^C) is the tty/shell's job, not ours -- and we already
            # show it wherever a real terminal does: the tty's ECHOCTL echoes ^C
            # for a cooked program, and bash's readline prints it at the prompt,
            # both arriving here as ordinary printable output. zsh's ZLE chooses
            # not to print it at its prompt (verified: identical in xterm), so we
            # add no local echo -- that would double-print under bash.
            if key == Qt.Key.Key_Backslash:
                self._write(meta + b'\x1c')   # Ctrl+\ -> SIGQUIT (cooked)
                self._echo_caret('^\\')       # make the signal visible
                # SIGQUIT's effect on the pending line is tty/shell-dependent and NOT
                # observable here: with NOFLSH off the tty flushes it, but under `stty
                # noflsh` -- or a shell that traps SIGQUIT, which bash does at its prompt --
                # the line is RETAINED. Clearing the mirror to empty would then let a
                # CR-terminated re-export be typed onto a retained line and submit it. So
                # do NOT clear it; mark the line unmirrorable so _line_pending() keeps
                # deferring the re-export. This is the #34 pattern: KEEP _line_dirty set.
                # (Ctrl+C differs: readline HANDLES SIGINT and discards the line regardless
                # of NOFLSH, so its mirror-clear below stays correct.)
                self._line_dirty = True
                return
            if Qt.Key.Key_A <= key <= Qt.Key.Key_Z:
                byte = key & 0x1f                  # Ctrl+C -> 0x03, Ctrl+L -> 0x0c
                if byte in (0x0a, 0x0d):
                    # Ctrl+J (LF) and Ctrl+M (CR) are accept-line: readline/zle
                    # submit the line exactly like Enter, so reset the line state --
                    # else a stale dirty flag would poison the next prompt. Like Enter,
                    # accept-line never advances a held paste (only a paste gesture does).
                    # Reset ONLY when the byte is fully delivered: a short _write (wedged
                    # child) leaves the line UNSENT, so _line_pending() must keep deferring
                    # a re-export that would otherwise auto-submit the retained line (#34).
                    if self._write(meta + bytes([byte])) >= len(meta) + 1:
                        self._line_buffer = ''
                        self._line_dirty = False
                    return
                self._write(meta + bytes([byte]))
                if key == Qt.Key.Key_C:
                    self._echo_caret('^C')    # make the interrupt visible
                if key == Qt.Key.Key_C:
                    self._line_buffer = ''    # SIGINT discards the whole line
                    self._line_dirty = False
                    self._staged_paste = []   # ...and abandons a held paste
                elif key == Qt.Key.Key_U:
                    # Ctrl+U (kill-line) reaches cursor-to-start (bash unix-line-discard)
                    # or the whole line (zsh kill-whole-line) -- its extent depends on
                    # the cursor position, which we do not track. So clear the mirror but
                    # PRESERVE _line_dirty: only a clean mirror (cursor at end, not dirty)
                    # truly killed the whole line. If the cursor had already moved, the
                    # survivor is unknown, so _line_pending() must keep assuming the
                    # prompt holds text. Regression: resetting the flag let Home then
                    # Ctrl+U leave an invisible survivor _line_pending missed.
                    self._line_buffer = ''
                else:
                    # any OTHER readline control edit (Ctrl+A/E/B/F move, Ctrl+K/W
                    # kill, Ctrl+Y yank, Ctrl+T transpose, Ctrl+D delete, Ctrl+R
                    # search) rewrites the real line without updating _line_buffer,
                    # so mark it unmirrorable: _line_pending reads the flag, and a line
                    # we cannot see is exactly the line a CR-terminated re-export must
                    # not be typed into.
                    self._line_dirty = True
                return
            # The rest of the Ctrl+@..Ctrl+_ range (Ctrl+[ -> 0x1b ESC, Ctrl+] ->
            # 0x1d, Ctrl+^ -> 0x1e, Ctrl+_ / Ctrl+/ -> 0x1f readline-undo, Ctrl+Space
            # / Ctrl+@ -> 0x00 set-mark): forward the control byte Qt already
            # computed for the layout, so the whole range is faithful without a
            # hard-coded keymap. Enter/Tab/Backspace keep their dedicated handling.
            ctl = event.text()
            if len(ctl) == 1 and ord(ctl) < 0x20 and ctl not in '\b\t\n\r':
                self._line_dirty = True       # an unmirrored control edit may desync
                self._write(meta + ctl.encode('latin-1'))
                return

        # Ctrl+Shift is reserved for the WINDOW (like the TUI dispatch at the top and every
        # Ctrl+Shift menu chord): Ctrl+Shift+Return/Backspace/Tab must NOT send a raw byte
        # to the program -- they fall through so a window shortcut (or nothing) handles them.
        if key in (Qt.Key.Key_Return, Qt.Key.Key_Enter) and not (ctrl and shift):
            # Enter submits the line: send CR, then reset the mirror ONLY when it was fully
            # delivered. A dropped CR (a wedged/slow child -> _write short) leaves the line
            # unsent at the prompt, so _line_pending() must keep deferring a re-export that
            # would otherwise be typed onto -- and submit -- the retained line (#34). Enter
            # NEVER advances a held multi-line paste -- the next line is inserted only by an
            # explicit paste gesture at an idle prompt (see _insert_next_staged), so a
            # line reviewed for this shell cannot ride the Enter that launched a program.
            if self._write(alt_esc + b'\r') >= len(alt_esc) + 1:
                self._line_buffer = ''
                self._line_dirty = False
            return
        if key == Qt.Key.Key_Backspace and not (ctrl and shift):
            if alt_esc:
                self._line_dirty = True             # M-DEL kills a WORD, not one char
            else:
                self._line_buffer = self._line_buffer[:-1]
            self._write(alt_esc + b'\x7f')
            return
        if key == Qt.Key.Key_Tab and not (ctrl and shift):
            # Tab completion rewrites the shell's line (path/command completion)
            # without updating _line_buffer, so mark the mirror unreliable for
            # _line_pending().
            self._line_dirty = True
            self._write(alt_esc + b'\t')
            return

        # Line editing and history: forward the cursor/history/delete keys to the
        # shell's own line editor (readline/zle). Up/Down recall previous commands,
        # Left/Right and Home/End move within the line, Delete removes forward.
        # These are input you typed -- sent to the shell, whose redraw returns as
        # ordinary output the renderer sanitizes. Shift+navigation is reserved for
        # scrollback (below), so only the unmodified keys forward here.
        if not shift and not ctrl:
            if SecureTerminal._LINE_KEYS is None:
                SecureTerminal._LINE_KEYS = _build_line_edit_keys()
            seq = SecureTerminal._LINE_KEYS.get(key)
            if seq is not None:
                # History recall / intra-line cursor editing happens inside the
                # shell's line editor, which we do not mirror -- so once one of
                # these is used, _line_buffer no longer reflects the real command.
                # Mark it so _line_pending knows a recalled command is sitting at
                # the prompt even though we never saw it.
                self._line_dirty = True
                self._write(seq)
                return

        # Scrollback navigation reserved for Shift+navigation (the gnome-terminal/
        # konsole convention): Shift+PageUp/Down scroll a page, Shift+Home/End jump
        # to the ends. Plain PageUp/Down forwarded to the shell above via _LINE_KEYS
        # (like a real terminal); only their Shift form scrolls. (TUI mode returned
        # above; there the running program gets these as VT input.)
        if self._scroll_key(key, bool(shift)):
            return

        text = event.text()
        # Typed input is deliberate -- you pressed the key -- so printable
        # non-ASCII (the euro sign, accents, CJK) is sent UTF-8 encoded. The
        # deceptive classes cannot ride in this way: str.isprintable() is False
        # for control, bidi, zero-width and format characters, and those are not
        # reachable from a keyboard anyway. How it then DISPLAYS is still the
        # display mode's call (box shows a placeholder, show shows the glyph).
        if text and all(ch.isprintable() for ch in text):
            if alt_esc:
                # a Meta binding (M-b/f/d ...) edits the line in the shell's editor -- it is
                # NOT literal input, so do not mirror it, and mark the buffer unreliable.
                self._line_dirty = True
                self._write(alt_esc + text.encode('utf-8'))
            else:
                self._line_buffer += text
                self._write(text.encode('utf-8'))
        # non-printable input and arrow/navigation keys are intentionally ignored

    def _scroll_key(self, key, shift):
        """Scroll the scrollback view for a Shift+navigation key in line mode.
        Returns True when `key` was a scroll key and was handled. Shift+PageUp/
        PageDown scroll a page and Shift+Home/End jump to the ends, matching the
        standard terminal bindings; the unmodified keys are left for the shell
        (PageUp/PageDown -> _LINE_KEYS, Home/End line editing)."""
        bar = self.verticalScrollBar()
        if shift and key == Qt.Key.Key_PageUp:
            bar.triggerAction(bar.SliderAction.SliderPageStepSub)
        elif shift and key == Qt.Key.Key_PageDown:
            bar.triggerAction(bar.SliderAction.SliderPageStepAdd)
        elif shift and key == Qt.Key.Key_Home:
            bar.triggerAction(bar.SliderAction.SliderToMinimum)
        elif shift and key == Qt.Key.Key_End:
            bar.triggerAction(bar.SliderAction.SliderToMaximum)
        else:
            return False
        return True

    def _tui_key(self, event):
        """Encode a keystroke as VT input for the program in TUI mode."""
        key = event.key()
        mods = event.modifiers()
        ctrl = mods & Qt.KeyboardModifier.ControlModifier
        shift = mods & Qt.KeyboardModifier.ShiftModifier
        alt = mods & Qt.KeyboardModifier.AltModifier

        if SecureTerminal._TUI_KEYS is None:
            SecureTerminal._TUI_KEYS = _build_tui_keys()
        if SecureTerminal._NON_CONTENT_KEYS is None:
            SecureTerminal._NON_CONTENT_KEYS = _build_non_content_keys()

        # TUI mode does not mirror the shell's line -- a full-screen program may own
        # the keys entirely -- so the CLI line model is not maintained here. Two
        # jobs still keep _line_pending honest (it gates the mode-switch re-export;
        # see _reexport_term):
        #   RELEASE a line a re-export is waiting on. A re-export deferred by a
        #   pending line at a CLI->TUI switch would otherwise wait forever, because
        #   nothing else here clears the flags. Accept-line and the two discard
        #   keys are exactly the keystrokes that empty the prompt. The discard keys
        #   need `not shift` to match the control-byte branch below (Ctrl+Shift+C is
        #   a copy shortcut, not a discard): the window filters Ctrl+Shift before
        #   _tui_key, so this only keeps the two branches self-consistent.
        #   MARK a line a re-export must wait FOR. With no foreground program the
        #   keys reach the shell's line editor, so a content-introducing key (typed
        #   text, a history recall, a completion) leaves text at the bare prompt --
        #   which TUI cannot mirror. Flag it dirty: otherwise a later TUI->CLI
        #   switch fires an immediate CR-terminated re-export that concatenates onto
        #   and SUBMITS that line, an Enter the user never pressed. Pure navigation/
        #   deletion keys (_NON_CONTENT_KEYS) never introduce content, so they do NOT
        #   flag -- else a no-op Backspace/Left at an empty prompt would needlessly
        #   defer the re-export. Gated on "no foreground program" so a program's own
        #   keys never strand the flag (a `less` quit with `q` leaves no prompt line,
        #   yet marking would defer the re-export forever).
        accept_line = (key in (Qt.Key.Key_Return, Qt.Key.Key_Enter)
                or (ctrl and not shift and key in (Qt.Key.Key_J, Qt.Key.Key_M)))
        submit_or_discard = accept_line or (
                ctrl and not shift and key in (Qt.Key.Key_C, Qt.Key.Key_U))
        if submit_or_discard and ctrl and key == Qt.Key.Key_C:
            # SIGINT abandons a held multi-line paste, exactly as the CLI-mode Ctrl+C path
            # does -- else a stale staged line leaks into a later paste gesture. The LINE
            # mirror is settled after the byte is delivered (below), not here.
            self._staged_paste = []

        seq = SecureTerminal._TUI_KEYS.get(key)
        text = event.text()
        if key == Qt.Key.Key_Tab and shift:
            out = b'\x1b[Z'                          # back-tab
        elif (seq is not None and (ctrl or shift or alt)
              and len(seq) == 3 and seq[:2] == b'\x1b[' and 0x41 <= seq[2] <= 0x5a):
            # A MODIFIED cursor / Home / End key (bare form ESC[<final>): encode the
            # modifier in the xterm CSI form ESC[1;<p><final>, p = 1 + shift + 2*alt +
            # 4*ctrl, so the child program actually sees it -- e.g. Ctrl+End -> ESC[1;5F,
            # which claude-code's "jump to bottom" binding expects. The bare table drops
            # the modifier. Ctrl+PageUp/Down never reach here (intercepted for tab
            # switching), so the tilde-form keys need no modifier handling.
            p = 1 + (1 if shift else 0) + (2 if alt else 0) + (4 if ctrl else 0)
            out = b'\x1b[1;%d%c' % (p, seq[2])
        elif seq is not None:
            out = seq
        elif ctrl and not shift and Qt.Key.Key_A <= key <= Qt.Key.Key_Z:
            # Ctrl+letter -> the control byte (Ctrl+C -> 0x03) the program
            # receives; the Terminate action stays the escape hatch. Ctrl+Alt is
            # Meta: prefix ESC (metaSendsEscape), matching the printable branch below.
            out = (b'\x1b' if alt else b'') + bytes([key & 0x1f])
        elif text and len(text) == 1 and ord(text) < 0x20:
            out = (b'\x1b' if alt else b'') + text.encode('latin-1')   # e.g. Ctrl+[ -> ESC
        elif text and all(ch.isprintable() for ch in text):
            out = (b'\x1b' if alt else b'') + text.encode('utf-8')
        else:
            return                                  # non-input key: nothing sent

        # A content key marks the line pending. So does a navigation/deletion key
        # (_NON_CONTENT_KEYS) WHEN a CLI-typed line was carried into TUI (_line_buffer
        # still populated): TUI cannot mirror the edit, so a Home/Delete/Backspace
        # there desyncs that buffer from the real shell line. Marking it dirty keeps
        # _line_pending() deferring the re-export. At an EMPTY prompt (no carried
        # buffer) a no-op key still does not mark, so the re-export is not deferred
        # needlessly.
        if (not submit_or_discard and not self.has_foreground_program()
                and (key not in SecureTerminal._NON_CONTENT_KEYS
                     or self._line_buffer)):
            self._line_dirty = True
        # Genuine input re-arms tail-follow: typing while scrolled up snaps the view
        # back to the bottom on the child's redraw (the konsole convention). A fixed
        # canvas (alt screen) still top-pins in _render_tui_body regardless, so this
        # only affects a primary grid with real scrollback.
        self._tui_follow = True
        wrote = self._write(out)
        if submit_or_discard and wrote >= len(out):
            # accept-line / Ctrl+C / Ctrl+U settle-or-discard the line -- clear the mirror
            # ONLY when the byte was fully delivered, so a dropped write (a wedged child)
            # cannot falsely clear _line_pending() and let a later re-export be typed onto,
            # and submit, the still-resident line (#34). Ctrl+U keeps _line_dirty: its reach
            # is cursor-dependent (untracked), so a survivor must keep deferring the re-export.
            self._line_buffer = ''
            if not (ctrl and key == Qt.Key.Key_U):
                self._line_dirty = False

    def resizeEvent(self, event):
        # Base resizeEvent re-aligns the gutter; extend with the spawn/reflow logic.
        super().resizeEvent(event)
        if getattr(self, '_spawn_pending', False):
            # First real geometry: fork+exec the child NOW, sized to this grid, so the
            # shell draws its first prompt at the final width (no corrective SIGWINCH). A
            # later WM resize is then an ordinary width change (old_cols != 0) that the
            # reflow below rebuilds cleanly -- the race only ever hit the pre-geometry fork.
            self._spawn_child(grid=(self._tui_grid_size() if self._tui else self._grid_size()))
            return
        if self._frozen:
            # FROZEN: do NOT reshape the pyte screen or re-ioctl the child winsize under a frozen
            # frame (a SIGWINCH would make the program repaint out from under the snapshot). The
            # frozen document just clips/scrolls; unfreeze's rebuild calls _sync_tui_size to catch
            # up. (Covers both the TUI and the line-mode branches below.)
            return
        if self.tui_active() or (self._alt_screen and self._screen is not None):
            # TUI mode, or a full-screen program held in the background while in
            # line mode: keep the pyte screen and the pty at the (scrollbar-
            # independent) grid, so a later flip to TUI needs no resize. The running
            # program repaints on the SIGWINCH from the new winsize. Do NOT rebuild the
            # grid here: a re-seed under a live foreground program (claude/tmux -- a
            # NON-alt TUI that still owns the canvas) interleaves the rebuilt frame with
            # the program's ongoing cursor-addressed output and corrupts the buffer.
            self._sync_tui_size()
        else:
            # Plain line mode still needs the pty's winsize kept in step with the
            # widget: the shell reads COLUMNS from it, and zsh pads its prompt
            # with trailing fill to that width. Left at the fork-time default
            # (80), that fill (and the clickable void it creates) lands in the
            # middle of a wider window instead of at the true right edge.
            old_cols = self._cols
            new_cols, new_rows = self._grid_size()
            # Only push a new winsize on a real CHARACTER-grid change. A sub-character
            # pixel resize (or the several resizeEvents one maximize/drag fires, all
            # landing on the same grid) would otherwise re-ioctl the SAME size, SIGWINCHing
            # the child for nothing -- zsh then reprints its prompt, which reads as a stray
            # Enter. The TUI branch (_sync_tui_size) already guards this; keep line mode in step.
            if (new_cols, new_rows) != (self._cols, self._rows):
                self._set_winsize(new_cols, new_rows)
            # REFLOW retained line output to the new width: a long line emitted at the old
            # width otherwise horizontal-scrolls (Box/Show are NoWrap by design). _rerender
            # replays _raw through _feed_line, whose hard-wrap is self._cols, so it re-wraps
            # to the new width; Detail/Reveal re-lay-out under WidgetWidth. Debounced so a
            # resize drag does not re-render per pixel. Only on a genuine width CHANGE
            # (old_cols != 0: nothing to reflow before the first sizing), and only once the
            # timer exists (a resize can fire during construction, before __init__ sets it).
            if old_cols and self._cols != old_cols and getattr(self, '_reflow_timer', None):
                self._reflow_timer.start(self._zoom_debounce_ms)

    def _cp_at(self, pos):
        """The source code point of a neutralized/revealed character under a
        viewport point, or None. First the char format's tagged code point (every
        marked cell carries it, in every mode -- even the box placeholder); then, for a
        readable glyph shown as-is (show mode), the non-ASCII character itself.

        cursorForPosition snaps to the nearest insertion boundary; the glyph under
        the point is the character on one side of it. We navigate by CHARACTER (so
        an astral pair is one step, never split at a surrogate) and pick the side
        whose visual box actually contains the point -- comparing against min/max of
        the two caret rects, so a right-to-left run needs no left-to-right guess."""
        cursor = self.cursorForPosition(pos)
        for step in (QTextCursor.MoveOperation.NextCharacter,
                     QTextCursor.MoveOperation.PreviousCharacter):
            probe = QTextCursor(cursor)
            if not probe.movePosition(step, QTextCursor.MoveMode.KeepAnchor):
                continue
            cp = self._cp_in_box(probe.selectionStart(), probe.selectionEnd(), pos)
            if cp is not None:
                return cp
        return None

    def _cp_in_box(self, a, b, pos):
        """The inspectable code point of the character spanning document positions
        [a, b) if the point falls inside its visual box, else None. The box is the
        span between the two boundary caret rects (min/max, so it is correct in a
        right-to-left run too)."""
        doc = self.document()
        ca, cb = QTextCursor(doc), QTextCursor(doc)
        ca.setPosition(a)
        cb.setPosition(b)
        ra, rb = self.cursorRect(ca), self.cursorRect(cb)
        if rb.top() != ra.top():
            # The trailing caret wrapped to the next visual line (soft wrap in detail/reveal),
            # so Qt collapsed rb.x() to the left margin -- the min/max box would then miss the
            # char's real glyph, exactly at the attacker-steerable wrap boundary. The character
            # actually spans from ra.x() to the RIGHT EDGE of ra's line; test that box instead.
            if not (ra.x() <= pos.x() <= self.viewport().width()
                    and ra.top() <= pos.y() <= ra.bottom()):
                return None
        elif not (min(ra.x(), rb.x()) <= pos.x() <= max(ra.x(), rb.x())
                  and min(ra.top(), rb.top()) <= pos.y() <= max(ra.bottom(), rb.bottom())):
            return None
        cp = self._run_cp_at(a)
        if cp is not None:
            return int(cp)
        fwd = QTextCursor(doc)
        fwd.setPosition(a)
        fwd.setPosition(b, QTextCursor.MoveMode.KeepAnchor)
        text = fwd.selectedText()
        # a readable non-ASCII glyph (show mode) keeps no tag but IS its own code
        # point; skip Qt's block/line separators (U+2028/U+2029). A whole astral
        # char comes back as one Python code point here (grapheme-aware nav).
        if len(text) == 1:
            o = ord(text)
            if o > 0x7F and not 0xD800 <= o <= 0xDFFF and o not in (0x2028, 0x2029):
                return o
        return None

    def _hover_tip_window(self):
        """The MainWindow if it exposes the shared InfoTip hover API (the app case);
        None for a bare terminal outside a window (fall back to the plain QToolTip)."""
        win = self.window()
        return win if hasattr(win, 'show_hover_tip') else None

    def _glyph_rect(self, pos):
        """Global visual box of the glyph under viewport point pos -- anchors the hover tip
        AND scopes its leave-poll. The native caret is hidden (setCursorWidth 0), so a single
        cursorRect is 0-width; build the box from the two boundary caret rects (min/max), the
        same way _cp_in_box does, or the leave-poll would treat only a ~12px sliver at the
        cell's left edge as 'on the glyph' and self-dismiss over a wide cell / at high zoom."""
        cursor = self.cursorForPosition(pos)
        doc = self.document()
        for step in (QTextCursor.MoveOperation.NextCharacter,
                     QTextCursor.MoveOperation.PreviousCharacter):
            probe = QTextCursor(cursor)
            if not probe.movePosition(step, QTextCursor.MoveMode.KeepAnchor):
                continue
            ca, cb = QTextCursor(doc), QTextCursor(doc)
            ca.setPosition(probe.selectionStart())
            cb.setPosition(probe.selectionEnd())
            ra, rb = self.cursorRect(ca), self.cursorRect(cb)
            if min(ra.x(), rb.x()) <= pos.x() <= max(ra.x(), rb.x()):
                box = QRect(min(ra.x(), rb.x()), min(ra.top(), rb.top()),
                            max(abs(rb.x() - ra.x()), 1),
                            max(ra.height(), rb.height()))
                return QRect(self.viewport().mapToGlobal(box.topLeft()), box.size())
        rect = self.cursorRect(cursor)
        return QRect(self.viewport().mapToGlobal(rect.topLeft()),
                     QSize(max(rect.width(), 1), rect.height()))

    def event(self, e):
        # Hovering a neutralized/revealed character explains what it actually is --
        # name, category, escape -- because the display (a box, a <U+XXXX> badge, or
        # a look-alike glyph) does not, on its own, reveal its identity. Route through the
        # window's InfoTip (selectable + zoomable), anchored at the hovered glyph; fall back
        # to the plain QToolTip only for a terminal used outside the app window.
        if e.type() == QEvent.Type.ToolTip:
            pos = self.viewport().mapFromGlobal(e.globalPos())
            cp = self._cp_at(pos)
            win = self._hover_tip_window()
            if cp is not None:
                if win is not None:
                    win.show_hover_tip(self, describe_codepoint(cp), self._glyph_rect(pos))
                else:
                    QToolTip.showText(e.globalPos(), describe_codepoint(cp), self)
                return True
            if win is not None:
                win.hide_hover_tip(self)
            else:
                QToolTip.hideText()
            e.ignore()
            return True
        return super().event(e)

    def mouseDoubleClickEvent(self, event):
        # When the child grabs the mouse, a double-click is REPORTED as another press
        # (its release follows via mouseReleaseEvent), not used for a local word-select
        # or the character popup; Shift is the local override.
        if self._mouse_reporting() and not self._shift(event):
            base = self._SGR_BUTTON.get(event.button())
            if base is not None:
                self._report_mouse(base, event, pressed=True)
                self._mouse_report_btns.add(event.button())
                event.accept()
                return
        # Double-clicking a neutralized/revealed character opens an ACTIVE popup
        # (unlike the passive hover tooltip): its text can be selected and copied,
        # and it stays open while you work. A double-click elsewhere selects a word
        # as usual.
        point = event.position().toPoint()
        cp = self._cp_at(point)
        # State mode tags EVERY cell with its source code point (for the hover tooltip),
        # ordinary printable ASCII included -- so gating the popup on "has a tag" would
        # hijack word/line selection over plain text there (a double-click popped the
        # char inspector instead of selecting the word). Open the popup only for a
        # genuinely inspection-worthy character (control, non-ASCII, or a neutralized
        # box); plain printable ASCII falls through to word-select. Hover still names
        # every code point in State mode, so nothing is lost.
        if cp is not None and not (0x20 <= cp <= 0x7e):
            self._show_char_popup(cp, event.globalPosition().toPoint())
            return
        if event.button() != Qt.MouseButton.LeftButton:
            super().mouseDoubleClickEvent(event)
            return
        # Select the WHOLE word (path/URL/key=value), not Qt's punctuation-split default;
        # a 4th click (quad) selects the line, like triple. A point not on a word char
        # falls back to Qt's own double-click behaviour.
        if self._bump_click_count(point) >= 4:
            a, b = self._line_range_at(point)
            self._apply_unit_selection(a, b, 'line')
            return
        rng = self._word_range_at(point)
        if rng is None:
            self._select_mode = 'char'
            self._sel_anchor = None
            super().mouseDoubleClickEvent(event)
            return
        self._apply_unit_selection(rng[0], rng[1], 'word')

    def _show_char_popup(self, cp, global_point):
        """A small, dismissible, copyable popup describing a character. Copies the
        \\uXXXX ESCAPE, not the raw glyph -- putting a bidi override or homoglyph
        on the clipboard is the very hazard this terminal guards against."""
        dlg = QDialog(self)
        # Destroy on close instead of just hiding: without this the parented QDialog's
        # C++ object outlives the dropped Python ref, so one hidden dialog leaks per
        # character-inspect for the tab's lifetime.
        dlg.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        dlg.setWindowTitle('Character U+%04X' % cp)
        dlg.setMinimumWidth(340)        # roomy enough to read the description
        col = QVBoxLayout(dlg)
        # box-drawing / block elements are benign structure, not a risk class: name
        # them honestly rather than as generic "foreign text" (marking_class, kept in
        # step with the paste review, still reports them 'nonascii').
        risk = ('box-drawing / block element -- structural, not deceptive'
                if is_structural(cp)
                else _RISK_LABELS.get(marking_class(cp), marking_class(cp)))
        info = QLabel(describe_codepoint(cp) + '\nRisk: ' + risk, dlg)
        # PlainText, not the implicit AutoText default: the text is codepoint-derived
        # and uses '\n' as its line break (AutoText drops newlines once it decides a
        # string is rich). Declaring the format also means Qt's auto-detection never
        # decides -- the only safe stance for attacker-adjacent content.
        info.setTextFormat(Qt.TextFormat.PlainText)
        info.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
            | Qt.TextInteractionFlag.TextSelectableByKeyboard)
        col.addWidget(info)
        esc = '\\u%04x' % cp if cp <= 0xFFFF else '\\U%08x' % cp
        note = QLabel(
            'Copy places the safe <code>%s</code> escape on the clipboard, not the '
            'raw character: copying an invisible, bidi or homoglyph character as-is '
            'is the exact hazard this terminal guards against.' % esc, dlg)
        note.setTextFormat(Qt.TextFormat.RichText)
        note.setWordWrap(True)
        # readable (palette(text), not the too-faint palette(mid)) and selectable,
        # so the explanation can be marked and copied like the rest.
        note.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
            | Qt.TextInteractionFlag.TextSelectableByKeyboard)
        note.setStyleSheet('color: palette(text); font-size: 12px;')
        col.addWidget(note)
        row = QHBoxLayout()
        copy = QPushButton('Copy ' + esc, dlg)
        copy.setToolTip('Copies the %s escape (a safe ASCII representation), '
                        'never the raw character.' % esc)

        def _copy_escape(_checked=False, button=copy, text=esc):
            _clipboard().setText(text)
            button.setText('Copied ' + text)        # confirm it happened
        copy.clicked.connect(_copy_escape)
        close = QPushButton('Close', dlg)
        close.setDefault(True)
        close.clicked.connect(dlg.close)
        row.addWidget(copy)
        row.addStretch(1)
        row.addWidget(close)
        col.addLayout(row)
        dlg.move(global_point)
        self._char_popup = dlg          # keep a reference so it is not GC'd
        dlg.show()

    # -- our own blinking cursor (native caret hidden; see __init__) -----------
    def _cursor_anchor(self):
        """The QTextCursor the visible cursor is drawn at: the OUTPUT cursor (where
        typed input goes), NOT self.textCursor() -- during a selection the text
        cursor is the selection's moving end, but the terminal cursor stays put at
        the prompt (this is what keeps it blinking there while you select)."""
        return self._out_cursor if self._out_cursor is not None else self.textCursor()

    def _cursor_color(self):
        # OSC 12 sets the cursor colour (_osc_color stores it under 'cursor'); prefer
        # it. Fall back to OSC 10's default fg, then the theme fg -- so an OSC 12 update
        # actually re-tints the cursor, and OSC 10 no longer hijacks it.
        _bg, theme_fg = THEMES.get(self._theme, THEMES['dark'])
        return QColor(self._osc_palette.get(
            'cursor', self._osc_palette.get('fg', theme_fg)))

    def showEvent(self, event):
        # The base (super().showEvent) resumes blinking; here also fire a deferred spawn
        # for a tab shown without a preceding resizeEvent.
        super().showEvent(event)
        if getattr(self, '_spawn_pending', False):
            # Fallback trigger: a tab shown without a preceding resizeEvent (its size did
            # not change from the layout default) still spawns here, at the shown grid. If
            # resizeEvent already fired, _spawn_pending is clear and this is a no-op.
            self._spawn_child(grid=(self._tui_grid_size() if self._tui else self._grid_size()))

    def _ws_dot_runs(self, block):
        """(start, end) document positions of each whitespace-anomaly run in `block`: from the
        block's _GridRow runs in TUI grid mode (formats live in the layout, not the char
        format), else from the document fragments in CLI line mode (the _WS_DOT_PROP flag on
        the char format). Mirrors _doc_runs -- the seam both render paths share. TUI flags
        INTERIOR runs only (see _grid_row_runs), so the grid padding is never dotted."""
        data = block.userData()
        base = block.position()
        if isinstance(data, _GridRow):
            for start, length, fmt, _cp in data.runs:
                if fmt.property(_WS_DOT_PROP):
                    yield base + start, base + start + length
        else:
            yield from self._fragment_prop_runs(block, _WS_DOT_PROP)

    def reset_caret(self, keep_view=False):
        """Snap the visible caret back to the output cursor (where typed input
        goes), clearing any selection. Used after a search moves the caret to a
        match, so closing the find bar returns the caret to where you can type.

        keep_view preserves the current scroll offset across the caret move: a
        mouse click in the scrollback must not yank a scrolled-up view down to the
        live bottom (only typed input snaps to the tail). setTextCursor implicitly
        ensureCursorVisible()s, so without this a click would scroll to _out_cursor
        at the document end. The move runs under _programmatic_scroll so restoring
        the offset does not rewrite the follow-tail intent."""
        bar = self.verticalScrollBar()
        prev = bar.value()
        self._programmatic_scroll = keep_view
        try:
            if self._out_cursor is not None:
                self.setTextCursor(self._out_cursor)
            else:
                tc = self.textCursor()
                tc.movePosition(QTextCursor.MoveOperation.End)
                self.setTextCursor(tc)
            if keep_view:
                bar.setValue(prev)
        finally:
            self._programmatic_scroll = False

    def _shift(self, event):
        return bool(event.modifiers() & Qt.KeyboardModifier.ShiftModifier)

    def _clear_grid_selection(self):
        """Clear a held selection and re-arm the grid render it froze (_render_tui bails
        while a selection is active, so the view stays frozen until the selection goes).
        No-op when nothing is selected."""
        if not self.textCursor().hasSelection():
            return
        cur = self.textCursor()
        cur.clearSelection()
        self.setTextCursor(cur)
        self._select_mode = 'char'
        self._sel_anchor = None
        self._render_timer.start(16)

    @staticmethod
    def _is_word_char(ch):
        return ch.isalnum() or ch in _WORD_PUNCT

    def _word_range_at(self, point):
        """(start, end) doc positions of the word-char run touching the point, or None
        when the point is not on/adjacent to a word char (caller falls back to Qt's own
        behaviour there). Stays within one document block -- a word does not cross a soft
        wrap; line selection joins wrapped rows instead. Works in DOCUMENT positions
        (UTF-16 units) with characterAt, never a Python str index -- the two desync on a
        non-BMP glyph, so a mixed index picks the wrong cell / splits a surrogate. An
        astral glyph reads as a boundary (a lone surrogate is not alnum)."""
        doc = self.document()
        cur = self.cursorForPosition(point)
        block = cur.block()
        lo = block.position()
        hi = lo + block.length() - 1        # last content position (drop the separator)
        i = min(max(cur.position(), lo), hi)
        left = right = i
        while right < hi and self._is_word_char(doc.characterAt(right)):
            right += 1
        while left > lo and self._is_word_char(doc.characterAt(left - 1)):
            left -= 1
        if left == right:
            return None
        return left, right

    def _line_range_at(self, point):
        """(start, end) doc positions of the LOGICAL line under the point -- the block
        plus any following soft-wrap continuation rows (the _BLK_WRAP_CONT bit) -- with
        trailing blank cells trimmed to the last glyph (as VTE/kitty do, so a hidden
        trailing tail cannot ride onto the clipboard)."""
        block = self.cursorForPosition(point).block()
        start = block
        while (_blk_flags(start) & _BLK_WRAP_CONT) and start.previous().isValid():
            start = start.previous()
        end = block
        while end.next().isValid() and (_blk_flags(end.next()) & _BLK_WRAP_CONT):
            end = end.next()
        doc = self.document()
        a = start.position()
        # block.length()-1 is the block's content length in UTF-16 units (positions),
        # matching doc offsets; len(text) counts code points and drops a UTF-16 unit per
        # non-BMP glyph, which would leave the last cell out of the line.
        b = end.position() + end.length() - 1
        while b > a and doc.characterAt(b - 1) in _LINE_TRIM_CHARS:
            b -= 1
        return a, b

    def _apply_unit_selection(self, a, b, mode):
        """Select [a, b), record it as the drag anchor, and set the selection mode so a
        following drag extends by whole words/lines."""
        cur = self.textCursor()
        cur.setPosition(a)
        cur.setPosition(b, QTextCursor.MoveMode.KeepAnchor)
        self.setTextCursor(cur)
        # Store the anchor RANGE as a pair of LIVE QTextCursors, not raw ints: a fast
        # producer evicting head blocks past maximumBlockCount shifts every doc position,
        # so raw ints would go stale and a later extend-drag would copy the wrong span. Qt
        # keeps a QTextCursor's position valid across such trims (as _shift_click_anchor does).
        ca = self.textCursor()
        ca.setPosition(a)
        cb = self.textCursor()
        cb.setPosition(b)
        self._sel_anchor = (ca, cb)
        self._select_mode = mode
        # setTextCursor -> ensureCursorVisible jumps the hbar to the word's end; pin the
        # left margin back (as the triple-click and drag paths do).
        self._home_hscroll()

    def _publish_primary(self):
        """Publish the selection to the X11 PRIMARY buffer (sanitized, via
        createMimeDataFromSelection), which a bare setTextCursor does NOT do -- so a
        middle-click paste of a word/line select works, as it does after Qt's own
        double-click. No-op where there is no PRIMARY selection (Wayland/macOS)."""
        clip = _clipboard()
        if clip.supportsSelection():
            clip.setMimeData(self.createMimeDataFromSelection(),
                             QClipboard.Mode.Selection)

    def _paste_primary(self):
        """Middle-click PRIMARY paste, routed through the SAME sanitized pipeline as
        Ctrl+V (insertFromMimeData -> review/sanitize). Owned here rather than left to
        the base control: QWidgetTextControl gates its own middle-paste behind
        `else if (!mousePressed)`, and our word/line left-release is deliberately
        swallowed before super() (keeping the custom unit selection), which LATCHES
        that mousePressed flag -- so the base paste was silently dead after any
        double/triple-click select. Owning it makes the paste deterministic across
        platforms and independent of that internal state. No-op where there is no
        PRIMARY buffer (Wayland/macOS fall back to Shift+Insert / Ctrl+V)."""
        clip = _clipboard()
        if not clip.supportsSelection():
            return
        md = clip.mimeData(QClipboard.Mode.Selection)
        if md is None:
            return
        # A held selection freezes _render_tui, so the pasted input's output would not
        # surface until a later action cleared it (Qt's own middle-paste moved the caret,
        # which cleared it). md is already captured and the PRIMARY buffer is independent
        # of the widget's text selection, so clearing here does not lose the paste.
        self._clear_grid_selection()
        self.insertFromMimeData(md)

    def _extend_unit_selection(self, point):
        """Grow a word/line selection to cover every whole unit between the drag anchor
        and the point (union of the anchor range and the unit under the pointer). The
        ACTIVE end is put on the side the pointer moved toward, so ensureCursorVisible
        scrolls to follow the drag upward as well as downward."""
        if self._sel_anchor is None:
            return
        ca, cb = self._sel_anchor
        a, b = ca.position(), cb.position()   # re-read live: valid across scrollback eviction
        if self._select_mode == 'line':
            unit = self._line_range_at(point)
        else:
            unit = self._word_range_at(point)
        if unit is None:
            pos = self.cursorForPosition(point).position()
            unit = (pos, pos)
        lo, hi = min(a, unit[0]), max(b, unit[1])
        cur = self.textCursor()
        if unit[0] < a:                 # extending above the anchor -> active end is lo
            cur.setPosition(hi)
            cur.setPosition(lo, QTextCursor.MoveMode.KeepAnchor)
        else:
            cur.setPosition(lo)
            cur.setPosition(hi, QTextCursor.MoveMode.KeepAnchor)
        self.setTextCursor(cur)
        self._publish_primary()

    def _bump_click_count(self, point):
        """Our own consecutive-click counter (1=single, 2=double, 3+=triple): Qt signals
        only single vs double, so a triple-click needs this. A click counts as consecutive
        when it lands within the double-click interval AND near the previous click."""
        now = time.monotonic()
        interval = _style_hints().mouseDoubleClickInterval() / 1000.0
        near = (self._last_click_pos is not None
                and abs(point.x() - self._last_click_pos.x()) <= 4
                and abs(point.y() - self._last_click_pos.y()) <= 4)
        if now - self._last_click_ts <= interval and near:
            self._click_count += 1
        else:
            self._click_count = 1
        self._last_click_ts = now
        self._last_click_pos = point
        return self._click_count

    def _home_hscroll(self):
        """Pin the horizontal scrollbar to the left so the left document margin stays
        visible. The base QPlainTextEdit scrolls the caret into view on a press/drag,
        pushing that margin off-screen (all lines jump left) until a render or the
        release snaps it back. The render paths already home the hbar every frame, so a
        click/drag must too, or the view jitters left for as long as the button is held."""
        hbar = self.horizontalScrollBar()
        hbar.setValue(hbar.minimum())

    def mousePressEvent(self, event):
        # When the child grabs the mouse (tracking + SGR), a plain press is REPORTED
        # to it rather than starting a local selection; Shift is the local override.
        if self._mouse_reporting() and not self._shift(event):
            # A plain click is forwarded to the child, so it never reaches Qt's editor to
            # clear a held selection -- which freezes the grid rebuild until a keypress.
            # Dismiss it here (as keyPressEvent does for a typed key), then still report
            # the click: the child sees it either way, and the view unfreezes.
            self._clear_grid_selection()
            base = self._SGR_BUTTON.get(event.button())
            if base is not None:
                self._report_mouse(base, event, pressed=True)
                self._mouse_report_btns.add(event.button())
                event.accept()
                return
        # Mark a drag-selection in progress so _render_tui freezes the grid rebuild while
        # the user selects (a left-button press begins a possible drag).
        if event.button() == Qt.MouseButton.LeftButton:
            self._mouse_selecting = True
            if self._shift(event):
                # Qt reads a Shift+press as "EXTEND the selection from the text cursor",
                # which the render pins to the output cursor at the document bottom
                # (_place_grid_cursor / reset_caret) -- so a Shift+click selected everything
                # from the click DOWN TO THE BOTTOM, in every non-report mode (the reported
                # bug), and under a mouse-grabbing child a single line was unselectable.
                # Anchor the extend explicitly instead: from the last plain-click position
                # (konsole parity -- click, then Shift+click to extend to there). With no
                # recorded click -- or under a mouse-reporting child, where plain clicks are
                # reported to the child and never recorded here -- start a FRESH selection at
                # the click. Never the bottom. super() (below) extends this anchor to the click.
                tc = self.textCursor()
                if self._shift_click_anchor is not None and not self._mouse_reporting():
                    # A live QTextCursor -- the document has kept its position valid across
                    # any scrollback trim/insert since the click, so no clamp is needed.
                    tc.setPosition(self._shift_click_anchor.position())
                else:
                    tc.setPosition(self.cursorForPosition(event.position().toPoint()).position())
                self.setTextCursor(tc)
            else:
                # Remember where a plain click landed so a later Shift+click can extend from
                # it. Stored as a QTextCursor so the document auto-tracks it as output scrolls;
                # the caret still snaps back to the output cursor on release -- this is a
                # separate selection anchor, not a movable caret.
                self._shift_click_anchor = self.cursorForPosition(event.position().toPoint())
            point = event.position().toPoint()
            # A triple-click (3rd rapid press; Qt sends the 2nd as a dblclick) selects the
            # whole logical line.
            if self._bump_click_count(point) >= 3:
                a, b = self._line_range_at(point)
                self._apply_unit_selection(a, b, 'line')
                self._home_hscroll()
                event.accept()
                return
            self._select_mode = 'char'
            self._sel_anchor = None
        super().mousePressEvent(event)
        self._home_hscroll()          # keep the left margin pinned during the press

    def mouseReleaseEvent(self, event):
        # Balance EACH reported press with the release of THAT button (report it even if
        # Shift toggled mid-drag, so the child never sees an unmatched press). A set,
        # not one button: a left+right chord reports two presses, so each release must
        # match its own button -- tracking a single button left the first one logically
        # stuck in the child (no protocol release).
        btn = event.button()
        if btn in self._mouse_report_btns:
            base = self._SGR_BUTTON.get(btn, 0)
            self._report_mouse(base, event, pressed=False)
            self._mouse_report_btns.discard(btn)
            if not self._mouse_report_btns:
                self._mouse_report_cell = None
            event.accept()
            return
        # A middle release that was NOT reported to the child (default CLI mode, or a
        # Shift bypass of a mouse-grabbing TUI) pastes the PRIMARY selection. Own it
        # instead of falling to super, whose middle-paste is dead whenever the base
        # control's mousePressed is latched -- which our word/line left-release below
        # leaves it after any double/triple-click select (see _paste_primary).
        if btn == Qt.MouseButton.MiddleButton:
            self._paste_primary()
            event.accept()
            return
        # The LEFT release that ends a word/line select is ours; do not let the base class
        # re-finalize it from its own (stale) anchor. (A non-reported middle release was
        # already handled above; the mode stays 'word'/'line' until the next left press.)
        if btn == Qt.MouseButton.LeftButton and self._select_mode in ('word', 'line'):
            self._mouse_selecting = False
            if self._grid_mode():
                self._render_timer.start(16)
            # Qt publishes PRIMARY from its own double/press handlers, which we bypassed;
            # publish it here so middle-click paste of the word/line works. A blank-line
            # triple-click trims to an empty selection -> snap the caret back like the
            # normal path, rather than leaving it stranded on the blank line.
            if self.textCursor().hasSelection():
                self._publish_primary()
            else:
                self.reset_caret(keep_view=True)
            event.accept()
            return
        super().mouseReleaseEvent(event)
        self._mouse_selecting = False
        # The drag is over: re-arm a grid render so the view catches up once the selection
        # is gone (if a selection is still held, _render_tui stays frozen and does not
        # clobber it; clearing it later re-arms another render).
        if self._grid_mode():
            self._render_timer.start(16)
        # A terminal caret is not click-positionable: typed input always goes to
        # the shell at the output cursor, never where you click. A plain click
        # that moved the blinking caret elsewhere -- e.g. into zsh's trailing
        # prompt fill -- would only mislead (a caret blinking where you cannot
        # type). Keep a drag-selection for copy; otherwise snap the caret back.
        if self.textCursor().hasSelection():
            return
        self.reset_caret(keep_view=True)

    def mouseMoveEvent(self, event):
        # Report motion to a child that asked: a drag (button held) under 1002/1003,
        # or button-less motion under 1003. Coalesce to one report per CELL so any-
        # motion (1003) does not flood. Shift keeps motion local (text selection).
        if self._mouse_reporting() and not self._shift(event):
            buttons = event.buttons()
            held = buttons != Qt.MouseButton.NoButton
            report = ((held and (_MOUSE_DRAG_MODE in self._mouse_modes
                                 or _MOUSE_MOTION_MODE in self._mouse_modes))
                      or (not held and _MOUSE_MOTION_MODE in self._mouse_modes))
            if report:
                cell = self._event_cell(event)
                if cell != self._mouse_report_cell:
                    self._mouse_report_cell = cell
                    if buttons & Qt.MouseButton.LeftButton:
                        base = 0
                    elif buttons & Qt.MouseButton.MiddleButton:
                        base = 1
                    elif buttons & Qt.MouseButton.RightButton:
                        base = 2
                    else:
                        base = 3            # motion with no button
                    self._report_mouse(base, event, pressed=True, motion=True)
                event.accept()
                return
        # After a double/triple click, a drag extends by whole words/lines (konsole/VTE
        # idiom), so we manage the selection ourselves rather than letting Qt extend by
        # character.
        if (self._select_mode in ('word', 'line')
                and event.buttons() & Qt.MouseButton.LeftButton):
            self._extend_unit_selection(event.position().toPoint())
            self._home_hscroll()
            event.accept()
            return
        super().mouseMoveEvent(event)
        if self._mouse_selecting:     # keep the margin pinned through a local drag-select
            self._home_hscroll()

    def focusInEvent(self, event):
        # DEC 1004 focus reporting is the same output-armed input channel as button
        # tracking: gated on _mouse_input_allowed() so untrusted CLI-mode output cannot
        # turn a focus change into pty bytes. Also not while a paste/copy review is up:
        # input to the child is suspended (as in _report_mouse / keyPressEvent).
        if (_MOUSE_FOCUS_MODE in self._mouse_modes and self._mouse_input_allowed()
                and not self._review_active):
            self._write(b'\x1b[I')          # DEC 1004 focus-in report
        super().focusInEvent(event)         # base: QPlainTextEdit focus-in, then restart blink

    def focusOutEvent(self, event):
        if (_MOUSE_FOCUS_MODE in self._mouse_modes and self._mouse_input_allowed()
                and not self._review_active):
            self._write(b'\x1b[O')          # DEC 1004 focus-out report
        super().focusOutEvent(event)        # base: stop blink, draw the cursor statically

    # -- paste: warn on, then sanitize, anything unusual ----------------------
    def _bracketed_paste_active(self):
        """True when a LIVE foreground program has enabled bracketed paste (DEC mode
        2004): it then BUFFERS a pasted payload as inert data rather than interpreting the
        bytes as keystrokes, so an embedded newline cannot auto-run a command. This is the
        ONLY condition under which a multiline paste is safe to deliver without a forced
        review, and the ONLY one that gets the 200~/201~ framing.

        Requiring a foreground program to OWN the bit is what makes it trustworthy: a
        sticky 2004 bit left by a crashed/killed program -- or armed by a shell at a prior
        prompt -- must NOT gate a paste to the CURRENT reader, or a multiline paste would
        be framed and its embedded \\r auto-run past the review. The read-path
        transition-clear drops most stale bits when the owning program exits; this fg
        check closes the single-read crash window it cannot observe (the program's ?2004h
        and its death coalesced into one read, so no edge was ever seen). A bare shell
        prompt is therefore force-reviewed, never trusted -- consistent with the
        review-every-multiline-paste model.

        Requiring the LIVE foreground owner to be the SAME program that armed 2004 closes
        the in-place-exec bypass: an `exec` keeps the pgid (so has_foreground_program stays
        True and no fg transition clears 2004), but the pgid leader's /proc exe flips to a
        successor that never asked for bracketed paste. _bracket_owner snapshots (pgrp, exe)
        at the arming edge; a mismatch now -- or an unknown owner -- force-reviews the paste.
        A successor that CLEARS then re-arms 2004 (its own ?2004l/?2004h) re-owns the bit and
        is trusted again; one that keeps A's sticky bit is not."""
        if not (self.tui_active() and self.has_foreground_program()
                and self._screen is not None
                and _BRACKETED_PASTE_MODE in getattr(self._screen, 'mode', ())):
            return False
        owner = self._bracket_owner
        if owner is None:
            return False
        pgrp = self._foreground_pgrp()
        # The fg pgrp can vanish between has_foreground_program()'s tcgetpgrp and this one
        # (the program exits as the paste lands): pgrp is then None, and _read_exe(None)
        # would raise TypeError ('/proc/%d/exe' % None), propagating uncaught out of the
        # paste dispatch. A None owner cannot be confirmed -- force-review (the safe
        # default), matching the None-guard the arming edge already applies.
        return pgrp is not None and owner == (pgrp, self._read_exe(pgrp))

    def insertFromMimeData(self, source):
        if self._review_active:
            # A copy or paste is already held for review: ignore a second paste
            # rather than clobber the pending one (input is otherwise suspended
            # during a review; copy() guards the same way). Re-paste after choosing.
            return
        if self._staged_paste:
            # A reviewed multi-line paste is mid-delivery: this paste gesture inserts
            # its next HELD line (fg-gated) rather than starting a new clipboard paste.
            # Clear the held remainder first (Ctrl+C) to paste something else.
            self._insert_next_staged()
            return
        raw = source.text()
        if len(raw) > self._PASTE_MAX:
            # Cap before the per-character scans below run on the GUI thread (see
            # _PASTE_MAX). Truncate + advise so the cut is honest; the truncated text
            # still goes through the normal review/sanitize gates, so no hidden byte
            # crosses and a multi-line remainder is still held for review.
            raw = raw[:self._PASTE_MAX]
            self._advise('The paste exceeded %d MB and was truncated.'
                         % (self._PASTE_MAX // 1_000_000))
        # When to review the paste, per the paste_warn setting:
        #   'always'  -- every paste (even plain ASCII);
        #   'unicode' -- only when the clipboard carries unicode or control
        #                characters, the case worth a second look (the default);
        #   'never'   -- never prompt; the paste is still sanitized silently.
        # A review is ASYNCHRONOUS: rather than block on a modal, HOLD the paste,
        # ask the window to show the in-window review bar, and suspend terminal
        # input until a choice dispatches or rejects it (dispatch_pending_paste).
        # The hard gate is preserved -- no byte reaches the shell until you choose.
        has_unicode, has_control = paste_findings(raw)
        # A paste with an EMBEDDED newline carries MORE than one command: its first
        # newline would auto-run a command the instant the paste lands, before it
        # can be read (a pure-ASCII pastejacking payload). HOLD such a paste for
        # review WHATEVER the warn setting -- a security terminal must never auto-run
        # a hidden second command, so this gate is not bypassable by paste_warn=
        # 'never'. A SINGLE-line paste (with or without a trailing newline) is
        # instead made safe in _dispatch_paste, which strips the trailing submit so
        # the command waits at the prompt for the user's Enter; it needs no forced
        # hold. The ONE exemption is a TUI child with bracketed paste (DEC 2004)
        # active: it BUFFERS the payload as inert data, so an embedded newline cannot
        # execute -- there the ordinary warn-based gate applies. A TUI WITHOUT
        # bracketed paste is no safer than line mode (its embedded \r would run), so
        # it is NOT exempt: tui_active() alone is the wrong test.
        multiline = paste_is_multiline(raw)
        risky = has_unicode or has_control or multiline
        force_review = multiline and not self._bracketed_paste_active()
        warn = self._paste_warn
        if force_review or warn == 'always' or (warn == 'unicode' and risky):
            self._pending_paste = raw
            self._review_active = True
            self.paste_review_requested.emit(raw, int(self._paste_delay))
            return
        # Not held. With review OFF ('never'), do NOT strip to ASCII -- that would
        # make deliberately pasting real unicode (CJK, emoji, an accented path)
        # impossible; keep printable unicode instead (control/bidi/invisible are
        # still neutralized, since those are injection, not content, and a hidden
        # newline could auto-run). If the content was risky, it crosses UNREVIEWED,
        # so light the risk lamp -- visible, not silent.
        if warn == 'never' and risky:
            self.unreviewed_risk.emit()
        if self._dispatch_paste(raw, 'unicode' if warn == 'never' else 'stripped') is False:
            # A partial / timed-out write to a wedged or slow child: surface it rather
            # than silently drop the paste (ctl_send_text reports the same failure).
            self._advise('The paste was only partially delivered -- the program is not '
                         'reading its input.')

    def dispatch_pending_paste(self, action, text=None):
        """Resolve a held paste review: 'stripped' or 'unicode' sends it (sanitized
        accordingly), 'reject' drops it. Re-enables input and tells the window to
        hide the review bar either way. A no-op if no review is pending. `text`, when
        given, is the review bar's EDITED buffer, delivered in place of the originally
        held paste -- still sanitized on the way out, so an edit cannot bypass the
        neutralization."""
        if not self._review_active:
            return
        raw = self._pending_paste if text is None else text
        self._pending_paste = None
        self._review_active = False
        self.paste_review_resolved.emit()
        if raw is None or action == 'reject':
            return
        if self._dispatch_paste(raw, action) is False:
            # Partial / timed-out write: surface it rather than silently drop the paste.
            self._advise('The paste was only partially delivered -- the program is not '
                         'reading its input.')

    def review_pending(self):
        """True while a pasted text is held awaiting the user's review choice."""
        return self._review_active

    def ctl_send_text(self, text, submit=False):
        """Deliver text from the ctl socket as if typed, preserving the terminal's
        never-auto-run guarantee. A MULTILINE payload (an embedded newline before the
        final byte) would auto-execute every line but the last the instant it lands --
        the GUI holds such a paste for a forced review, which the headless ctl path
        has no user to prompt, so REFUSE it rather than auto-run a hidden command.
        The lone exemption mirrors the paste gate: a TUI child with bracketed paste
        active buffers the payload as inert data, so an embedded newline cannot run.
        A single-line payload is made safe by _dispatch_paste (its trailing submit is
        stripped, so it waits at the prompt for the user's own Enter).

        submit=True runs the delivered single line: remote_control is an admin-gated,
        owner-only surface whose whole purpose is to DRIVE a terminal (drive-and-assert
        E2E, automation), so an EXPLICIT submit is the controller's own intent, not
        untrusted content auto-running -- the never-auto-run guarantee protects the GUI
        paste/clipboard paths (which never reach here) and the DEFAULT ctl path. The
        multiline refusal above still holds under submit, so a hidden second command
        can never ride an explicit Enter, and a payload that sanitizes to nothing
        delivers nothing and does NOT submit (a bare Enter would else run whatever
        already sits at the prompt). Returns None on success, or an error string
        to relay to the caller."""
        if self._review_active:
            # A paste/copy review is up: input to the child is SUSPENDED (the security
            # promise the review bar makes -- no byte reaches the shell until the user
            # chooses). _dispatch_paste writes to the pty immediately, which would land
            # this text on the shell's input line to concatenate with the held paste and
            # submit together on the next Enter -- defeating the suspension. Headless ctl
            # has no user to release a held payload, so REFUSE; the caller can retry once
            # the review resolves.
            return ('a paste/copy review is in progress; input to the child is '
                    'suspended -- retry after it resolves')
        if self._staged_paste:
            # A reviewed multi-line paste is mid-delivery (approved, held lines awaiting the
            # user's next paste gesture). _dispatch_paste would clear _staged_paste and write
            # this payload onto the same unsent prompt line, silently destroying reviewed-and-
            # approved content -- the GUI path (insertFromMimeData) guards this by routing a
            # second gesture into _insert_next_staged instead. Headless ctl has no such gesture,
            # so REFUSE rather than clobber; the caller retries once the held paste is delivered.
            return ('a reviewed multi-line paste is still being delivered; '
                    'finish it in the GUI (or wait) before sending more text')
        # submit forces the multiline refusal even when bracketed paste is active: that
        # exemption exists only so a TUI child can BUFFER a multiline paste inert, but an
        # explicit submit appends a real CR after the 200~/201~ framing, which submits the
        # whole buffer -- so a hidden second command would ride the Enter. Refuse it.
        if paste_is_multiline(text) and (submit or not self._bracketed_paste_active()):
            return ('multiline text would auto-execute; send one line at a time '
                    '(an embedded newline is held for GUI review, which ctl cannot '
                    'prompt)')
        delivered = self._dispatch_paste(text, 'stripped')
        if delivered is False:
            # A PARTIAL / timed-out write to a wedged or slow child: report it rather than a
            # false ok, and never submit a half-delivered line. (None means the payload
            # sanitized to empty -- nothing to send, a benign no-op, not a failure.)
            return ('the child did not accept the full line (a partial or timed-out '
                    'write); nothing was submitted')
        if submit and delivered:
            # Deliver the Enter the strip withheld, mirroring the Key_Return keypress
            # (settle the line mirror, then send CR) so the single staged command runs.
            # ONLY when _dispatch_paste actually wrote: a payload that sanitizes to empty
            # delivers nothing, so a bare CR would submit whatever ALREADY sits at the
            # prompt (a prior staged line, or the user's own input) -- never do that.
            self._line_buffer = ''
            self._line_dirty = False
            if self._write(b'\r') < 1:              # _write returns bytes written; 0 == the CR was dropped
                return ('the line was delivered but its submit newline was not (a '
                        'partial or timed-out write)')
        return None

    def _dispatch_paste(self, raw, action):
        # A new delivery supersedes any half-delivered held paste: drop the remainder
        # so a stale line can never trail a later paste.
        self._staged_paste = []
        # Collapse a Windows CRLF PAIR to one newline BEFORE sanitizing: sanitize maps
        # EACH of \r and \n to '\r', so a raw '\r\n' would become '\r\r' -- an empty
        # staged element the user must Enter past. A GENUINE Unix blank line ('\n\n') is
        # left intact so it survives as a real empty command below. Done here, not in
        # per-character sanitize (whose homomorphism forbids a cross-char rewrite);
        # mirrors paste_is_multiline's collapse.
        raw = raw.replace('\r\n', '\n')
        # 'unicode' keeps printable non-ASCII (still no control/bidi/zero-width);
        # 'stripped' is ASCII only. Both are safe to send as UTF-8.
        safe = (sanitize_paste_unicode(raw) if action == 'unicode'
                else sanitize_paste(raw))
        if not safe:
            return None     # nothing to send (sanitized to empty) -- not a write failure
        # Bracketed paste when a TUI program asked for it (DEC mode 2004): the child
        # BUFFERS the payload as data rather than interpreting it as keystrokes, so
        # it cannot auto-execute -- deliver it verbatim between the markers.
        bracketed = self._bracketed_paste_active()
        if not bracketed:
            # No bracketed framing to make the child buffer it, so a trailing submit
            # byte ('\r', which sanitize_paste maps every newline to) would auto-run
            # the pasted command with no explicit Enter -- exactly what a security
            # terminal must never do. Strip the trailing submit so the command waits
            # at the prompt for the user's own Enter. An embedded newline in a
            # reviewed multi-command paste is preserved (only the final auto-run is
            # dropped); a single-line paste then reaches the shell with no submit.
            safe = paste_no_autosubmit(safe)
            if not safe:
                return None     # sanitized to empty after dropping the trailing submit
            # A non-bracketed MULTI-line paste still carries embedded submit CRs
            # (paste_no_autosubmit only drops the TRAILING one), and with no bracketed
            # framing to make the child buffer them inert, each would AUTO-RUN a line
            # the instant the paste lands -- the reviewed unseen second command a
            # security terminal must never run. So deliver only the FIRST line now (it
            # waits at the prompt for the user's own Enter) and HOLD the rest; the user
            # inserts each held line with an explicit paste gesture (_insert_next_staged),
            # only while no foreground program owns the tty -- so nothing auto-runs and a
            # held line can reach ONLY the reviewed shell. Single-line holds nothing.
            lines = safe.split('\r')
            if len(lines) > 1:
                safe = lines[0]
                # Deliver line 1; HOLD the rest. Empty lines are PRESERVED: each staged
                # line waits for the user's OWN Enter, so a blank line is a legitimate
                # empty command (writes nothing, the user's Enter submits it). CRLF was
                # already collapsed above, so a Windows paste stages no spurious empty.
                self._staged_paste = lines[1:]
                if self._staged_paste:
                    self._advise(
                        '%d more pasted line%s held -- press Paste to insert the next '
                        'at the prompt.' % (len(self._staged_paste),
                                            '' if len(self._staged_paste) == 1 else 's'))
        # Keep our view of the line honest across a paste. A paste that lands at a
        # bare SHELL prompt (CLI, or TUI with no foreground program) sits there as a
        # command the next Enter submits -- _line_buffer never saw it, so mark the
        # line unmirrorable. _line_pending() reads _line_dirty: it is the guard that
        # stops _send_reexport from typing "export TERM=...\r" onto a line that
        # already holds text. Only a paste delivered to a FOREGROUND PROGRAM (a TUI
        # app that asked for it) is its data, not a shell line, so it is the sole
        # case left unmarked.
        if not self.tui_active() or not self.has_foreground_program():
            self._line_dirty = True
        data = safe.encode('utf-8')
        if bracketed:
            data = b'\x1b[200~' + data + b'\x1b[201~'
        # Report delivery as a tri-state: True = every byte reached the pty, False =
        # a partial / timed-out write to a wedged or slow child (e.g. SIGSTOP-ed). The early
        # returns above yield None: the payload sanitized to empty (nothing to send).
        # ctl_send_text and the GUI paste sites distinguish all three -- submit the withheld
        # CR / stay silent only on True, report False as a partial-write error, treat None as
        # a benign no-op. (_write returns a byte count; collapse it to this bool contract.)
        n = self._write(data)
        if bracketed and n < len(data):
            # A short write on a wedged / slow child can deliver the 200~ opener plus a
            # partial body but not the 201~ closer, leaving the child stuck in bracketed-
            # paste mode -- it then swallows Ctrl+C and every subsequent key into the open
            # paste (a stuck terminal). Mirror the OSC-52 short-write close-frame: best-
            # effort emit the closer so the child's buffered prefix is at least a terminated
            # (if truncated) paste. A fully wedged child receives neither, which is correct
            # -- it is not reading. Delivery still reports False (a partial write).
            self._write(b'\x1b[201~')
        return n == len(data)

    def _insert_next_staged(self):
        """Insert the next HELD line of a reviewed multi-line paste at the prompt, on
        an explicit paste gesture (insertFromMimeData). No submit CR, so it still waits
        for the user's Enter.

        GUARANTEE: it is written ONLY when no foreground program owns the tty
        (not tui_active() and not has_foreground_program()). This is reliable BECAUSE
        the gesture is a deliberate keypress at an IDLE prompt -- no command is
        mid-launch, so no fork is racing the tty, and the check sees a settled state.
        Under an interactive shell's normal JOB CONTROL a launched program / subshell /
        sudo -i root shell runs in its own pgrp, so has_foreground_program() reads True
        and we refuse; tui_active() additionally catches any full-screen program (vim,
        a pager, ssh's session) regardless of job control. RESIDUAL (accepted): a shell
        BUILTIN that reads stdin -- `read`, or a here-doc the shell itself consumes --
        runs IN the shell process (no fork), so it shares the shell's pgrp and neither
        check sees it; a held line inserted while it blocks is swallowed as that read's
        INPUT, not landed at a fresh prompt. NOT limited to `set +m`: a builtin never
        forks, so job control cannot separate it. No reliable signal distinguishes an
        idle prompt from a blocked `read` -- pgrp is identical (both are the shell); the
        tty line-discipline (ICANON) fails too, measured across shells: dash's PROMPT is
        already canonical (== its read), and bash/zsh `read -n`/`read -e` read RAW like
        the prompt, so ICANON both false-positives (dash) and is evadable (`read -n`).
        Bounded impact: the WHOLE paste is reviewed (nothing hidden), a held line into a
        bare `read` is DATA not a command, and only a line 1 crafted to read-and-exec
        (`read x; eval $x`, itself visible in the review) turns it into execution; what
        is lost is the per-line abort at a prompt. If a program owns the tty the
        reviewed context is gone, so DROP the remainder rather than deliver a reviewed
        line into it. An empty held line (a blank line in the paste) writes nothing but
        is still consumed."""
        if self.tui_active() or self.has_foreground_program():
            self._staged_paste = []
            return
        line = self._staged_paste[0]              # peek: consume only once actually delivered
        if line:
            # the inserted line sits at the shell prompt unmirrored, like any paste.
            # A partially-delivered head was re-staged as its UNDELIVERED bytes (below), so
            # accept either a fresh str line or that bytes remainder.
            self._line_dirty = True
            data = line if isinstance(line, (bytes, bytearray)) else line.encode('utf-8')
            written = self._write(data)
            if written < len(data):
                # a partial / timed-out pty write (a wedged or slow child): re-stage only the
                # UNDELIVERED bytes so the next paste gesture RESUMES from the offset. Re-sending
                # the whole line would duplicate the delivered prefix into the child; dropping it
                # would silently lose the reviewed line. Byte-level (not char-level) because a
                # partial write can cut a multi-byte char -- the child reassembles across writes.
                self._staged_paste[0] = bytes(data[written:])
                self._advise('The held line was only partially delivered -- press Paste '
                             'to resume it.')
                return
        self._staged_paste.pop(0)                 # delivered (or an empty held line) -> consume
