"""The sample log: a made-up access log anybody can open as a report, without a log of their own or an account.

The log (assets/sample-log.txt) is the example log of the guides (tools/guides/example_log.py): ordinary visitors and
eight attackers, every address reserved for documentation. The report is what the real models say about it, not a
prepared answer. It is made once, on the first request, and kept in memory, so a visitor without an account can never
make the server analyse anything again. A visitor without an account sees what the Free plan shows; an account sees
its own plan. Nothing is saved and it does not count as one of the account's analyses.
"""

import asyncio
import json
from pathlib import Path

from backend.app import plans

LOG = Path(__file__).with_name("assets") / "sample-log.txt"
NAME = "sample-access.log"


class Sample:
    def __init__(self):
        self._lock = asyncio.Lock()
        self._result = None
        self._pages = {}  # plan -> the JSON answer, ready to send

    async def answer(self, plan, work):
        """The report for `plan` as JSON bytes. `work` (awaitable function) makes the full result, the first time only."""
        async with self._lock:  # visitors that arrive together wait for one analysis
            if self._result is None:
                self._result = {**(await work()), "saved": False, "sample": True}
            if plan not in self._pages:
                self._pages[plan] = json.dumps(plans.gate(self._result, plan), ensure_ascii=False).encode("utf-8")
            return self._pages[plan]
