from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _distribution_version

try:
    __version__ = _distribution_version("pharos")
except PackageNotFoundError:  # running from a source tree that is not installed
    __version__ = "0+unknown"
