"""Capture masked bytes before publishing any screenshot file."""
from __future__ import annotations

from pathlib import Path

POLICY = 'form-controls-known-text-and-frames/2'


async def capture_masked(page, destination: Path, secrets: set[str]):
    # Mask values regardless of input type or last-moment value changes. Frame
    # contents are opaque to main-page locators, so mask their whole viewport.
    controls = 'input,textarea,select,[contenteditable],[role=textbox],[role=combobox],[data-sensitive],iframe,frame'
    masks = [page.locator(controls)]
    masks.extend(page.get_by_text(secret, exact=False) for secret in secrets if secret)
    data = await page.screenshot(mask=masks, mask_color='#FF00FF', timeout=3000)
    # No unmasked capture or partial .png ever enters the downloadable namespace.
    temporary = destination.with_suffix(destination.suffix + '.tmp')
    try:
        temporary.write_bytes(data)
        temporary.replace(destination)
    finally:
        temporary.unlink(missing_ok=True)
