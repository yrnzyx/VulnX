import logging
from rich.logging import RichHandler


def get_logger(name: str = "vulnx", level: int = logging.INFO) -> logging.Logger:
    """Return a configured Rich logger without duplicate handlers."""
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = RichHandler(rich_tracebacks=True, show_path=False)
        formatter = logging.Formatter("%(message)s", datefmt="[%X]")
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    logger.setLevel(level)
    return logger
