import logging

from agent.config.settings import LOG_FILE, DEBUG_MODE


def setup_logger():
    """Create and configure the AEGIS-X logger."""

    logger = logging.getLogger("AEGIS-X")

    # Prevent duplicate handlers if the logger is initialized again
    if logger.handlers:
        return logger

    logger.setLevel(logging.DEBUG if DEBUG_MODE else logging.INFO)

    # File handler
    file_handler = logging.FileHandler(
        LOG_FILE,
        encoding="utf-8"
    )

    file_handler.setLevel(logging.DEBUG)

    # Console handler
    console_handler = logging.StreamHandler()
    console_handler.setLevel(
        logging.DEBUG if DEBUG_MODE else logging.INFO
    )

    # Log format
    formatter = logging.Formatter(
        "%(asctime)s | %(levelname)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S"
    )

    file_handler.setFormatter(formatter)
    console_handler.setFormatter(formatter)

    logger.addHandler(file_handler)
    logger.addHandler(console_handler)

    return logger