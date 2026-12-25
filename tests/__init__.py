import sys
import unittest
from pathlib import Path

# Allow running the test suite without installing the package first.
SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))
