"""Build-time safety marker. Docker replaces this module before building its wheel (ADR 0055)."""

from typing import Final

# Source checkouts permit loopback-only development access. The image defaults to the release setting.
RELEASE_IMAGE: Final = False
