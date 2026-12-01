"""支持 `python -m icsaudit`。

没有这个文件时，`python -m icsaudit` 会报
"No module named icsaudit.__main__"，CI 的冒烟步骤因此一直失败。
"""

from __future__ import annotations

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
