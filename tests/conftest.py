import os
import sys
import tempfile
from pathlib import Path

_tmp = tempfile.mkdtemp(prefix="osintwb-test-")
os.environ["OSINTWB_DATA_DIR"] = _tmp
# make secrets deterministic: never touch a real keyring during tests
os.environ["PYTHON_KEYRING_BACKEND"] = "keyring.backends.fail.Keyring"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
