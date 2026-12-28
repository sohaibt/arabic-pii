"""arabic-pii: find and mask Arabic and GCC personal data."""
from .detect import Finding, scan
from .mask import RULES_VERSION, load_vault, mask, open_vault, receipt, save_vault, unmask

__version__ = "0.2.0"
__all__ = ["Finding", "scan", "mask", "unmask", "receipt", "load_vault", "save_vault", "open_vault", "RULES_VERSION"]
