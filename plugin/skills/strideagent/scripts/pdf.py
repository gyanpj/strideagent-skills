"""Turn one of our own HTML reports into PDF with a browser that is installed already.

Python cannot do this itself. The page holds no script, and the browser gets no network, no profile
of the user, and only a new temporary folder. Without a browser there is no PDF, which is no fault.
"""
import contextlib
import os
import pathlib
import re
import shutil
import subprocess
import tempfile

TIMEOUT, MAX_BYTES = 60, 64 * 1024 * 1024
NAMES = ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge",
         "microsoft-edge-stable")
PLACES = ("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
          "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
          "/Applications/Chromium.app/Contents/MacOS/Chromium",
          r"C:\Program Files\Google\Chrome\Application\chrome.exe",
          r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
          r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
          r"C:\Program Files\Microsoft\Edge\Application\msedge.exe")
OPTIONS = ("--headless", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
           "--disable-extensions", "--disable-sync", "--disable-background-networking",
           "--disable-component-update", "--disable-default-apps", "--metrics-recording-only",
           "--host-resolver-rules=MAP * ~NOTFOUND", "--proxy-server=127.0.0.1:9",
           "--no-pdf-header-footer")
PAGE = re.compile(rb"/Type\s*/Page(?![a-zA-Z])")


@contextlib.contextmanager
def temporary():
    """Give a new folder that only this user can read, and remove it with all the browser left."""
    folder = tempfile.mkdtemp(prefix="strideagent-")
    try:
        yield folder
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def browser():
    """Return the path of an installed browser, or None."""
    for place in PLACES:
        if os.path.isfile(place):
            return place
    return next(filter(None, map(shutil.which, NAMES)), None)


def pages(content):
    """Return how many pages a PDF of the browser has."""
    return len(PAGE.findall(content))


def make(page):
    """Return the PDF of an HTML page, or None if it cannot be made here."""
    program = browser()
    if not program:
        return None
    with temporary() as folder:
        source, target = (os.path.join(folder, name) for name in ("page.html", "page.pdf"))
        with open(source, "wb") as stream:
            stream.write(page)
        command = [program, *OPTIONS, f"--user-data-dir={os.path.join(folder, 'profile')}",
                   f"--print-to-pdf={target}", pathlib.Path(source).as_uri()]
        # Some versions write the file but do not end. What counts is whether the file is whole.
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=TIMEOUT, check=False)
        with contextlib.suppress(OSError), open(target, "rb") as stream:
            content = stream.read(MAX_BYTES + 1)
            if content.startswith(b"%PDF-") and b"%%EOF" in content[-1024:] and len(
                    content) <= MAX_BYTES and pages(content):
                return content
    return None
