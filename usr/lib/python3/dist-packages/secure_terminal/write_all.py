## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Write every byte to an output stream, or raise.

Under `python3 -u` (every entry point here) `sys.stdout.buffer` is a raw FileIO. Its
write() may store only PART of the data -- a disk that fills up mid-write -- and reports
that in the return value, not as an exception. `sys.stdout.write(text)` drops that value
too. The caller would then exit 0 with truncated output.
"""

import errno
import os
import sys


def write_all(stream, data):
    """Write the bytes `data` to the binary `stream` completely and flush it.
    Raises OSError when the stream stops accepting data."""
    view = memoryview(data)
    while view:
        written = stream.write(view)
        if not written:
            # None: a non-blocking fd that is full. 0: no progress. Neither may loop.
            raise OSError(errno.EAGAIN, os.strerror(errno.EAGAIN))
        view = view[written:]
    stream.flush()


def write_stdout(data):
    """write_all() to stdout. Also raises OSError when stdout was closed at startup
    (`cmd >&-`): Python then sets sys.stdout to None."""
    if sys.stdout is None:
        raise OSError(errno.EBADF, os.strerror(errno.EBADF))
    write_all(sys.stdout.buffer, data)
