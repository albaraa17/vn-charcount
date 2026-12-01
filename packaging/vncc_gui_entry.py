"""PyInstaller frozen executable entrypoint for vn-charcount GUI."""

from __future__ import annotations

import multiprocessing

if __name__ == "__main__":
    multiprocessing.freeze_support()
    from vncc.gui import main

    raise SystemExit(main())
