from pathlib import Path


# ==============================
# AEGIS-X Configuration
# ==============================

PROJECT_ROOT = Path(__file__).resolve().parents[2]

AGENT_NAME = "AEGIS-X"
AGENT_VERSION = "0.1.0"

# Directories
DATA_DIR = PROJECT_ROOT / "data"
LOG_DIR = PROJECT_ROOT / "logs"

# Database
DATABASE_PATH = DATA_DIR / "aegis.db"

# Logging
LOG_FILE = LOG_DIR / "aegis.log"

# Monitoring
PROCESS_SCAN_INTERVAL = 2

# Development
DEBUG_MODE = True


# ==============================
# Create required directories
# ==============================

DATA_DIR.mkdir(parents=True, exist_ok=True)
LOG_DIR.mkdir(parents=True, exist_ok=True)

# ==============================
# File Monitoring
# ==============================
FILE_MONITOR_PATHS = [
    Path.home() / "OneDrive" / "Desktop",
    Path.home() / "Downloads",
    Path.home() / "Documents",
]

# ==============================
# Device Monitoring
# ==============================

DEVICE_SCAN_INTERVAL = 5

# ==============================
# Wi-Fi Monitoring
# ==============================

WIFI_SCAN_INTERVAL = 10

# ==============================
# Security DNA
# ==============================

SECURITY_DNA_PATH = DATA_DIR / "security_dna.json"

# ==============================
# Trust Graph
# ==============================

TRUST_GRAPH_PATH = DATA_DIR / "trust_graph.json"

# ==============================
# Attack Chain Correlation
# ==============================

ATTACK_CHAIN_PATH = DATA_DIR / "attack_chains.json"

ATTACK_CHAIN_WINDOW_SECONDS = 300

# ==============================
# Threat Trajectory
# ==============================

THREAT_TRAJECTORY_PATH = (
    DATA_DIR / "threat_trajectory.json"
)

THREAT_TRAJECTORY_WINDOW_SECONDS = 300

# ==============================
# Risk Engine
# ==============================

RISK_HISTORY_PATH = DATA_DIR / "risk_history.json"

# ==============================
# Response Engine
# ==============================

RESPONSE_HISTORY_PATH = (
    DATA_DIR / "response_history.json"
)

RESPONSE_DRY_RUN = True

# ==============================
# Verification Engine
# ==============================

VERIFICATION_HISTORY_PATH = (
    DATA_DIR / "verification_history.json"
)

# ==============================
# Threat Memory
# ==============================

THREAT_MEMORY_PATH = (
    DATA_DIR / "threat_memory.json"
)

THREAT_MEMORY_MAX_RECORDS = 1000

# ==============================
# Adaptive Trust
# ==============================

ADAPTIVE_TRUST_PATH = (
    DATA_DIR / "adaptive_trust.json"
)