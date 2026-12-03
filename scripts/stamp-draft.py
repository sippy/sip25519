"""Stamp the submission XML; SOURCE_DATE_EPOCH reproduces a dated snapshot."""

from datetime import datetime, timezone
import os
from pathlib import Path
import sys

source, output, name = sys.argv[1:]
epoch = os.environ.get("SOURCE_DATE_EPOCH")
date = (datetime.now(timezone.utc) if epoch is None else
        datetime.fromtimestamp(int(epoch), timezone.utc)).date()
text = Path(source).read_text(encoding="ascii")
for key, value in (("DRAFT_NAME", name), ("YEAR", date.year),
                   ("MONTH", date.month), ("DAY", date.day)):
    text = text.replace(f"@{key}@", str(value))
payload = text.encode("ascii")
path = Path(output)
if not path.exists() or path.read_bytes() != payload:
    path.write_bytes(payload)
