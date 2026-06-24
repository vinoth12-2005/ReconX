#!/usr/bin/env bash
# ReconX — Install Script
# Usage: bash install.sh

set -e

CYAN='\033[0;36m'
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
RESET='\033[0m'

echo -e "${CYAN}"
cat << 'EOF'
 ██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗██╗  ██╗
 ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║╚██╗██╔╝
 ██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║ ╚███╔╝ 
 ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║ ██╔██╗ 
 ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║██╔╝ ██╗
 ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝╚═╝  ╚═╝
EOF
echo -e "${RESET}"
echo -e "${CYAN}ReconX — Advanced Cybersecurity Reconnaissance Platform${RESET}"
echo -e "${CYAN}Terminal Edition — Install Script${RESET}"
echo ""

# ── System checks ─────────────────────────────────────────────
echo -e "${CYAN}[*] Checking system requirements...${RESET}"

# Python 3.9+
if ! command -v python3 &>/dev/null; then
    echo -e "${RED}[✗] Python 3.9+ is required. Install it and re-run.${RESET}"
    exit 1
fi

PY_VERSION=$(python3 -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
echo -e "${GREEN}[✓] Python ${PY_VERSION} found${RESET}"

# pip
if ! command -v pip3 &>/dev/null; then
    echo -e "${YELLOW}[!] pip3 not found. Installing...${RESET}"
    python3 -m ensurepip --upgrade
fi
echo -e "${GREEN}[✓] pip found${RESET}"

# nmap (optional but recommended)
if command -v nmap &>/dev/null; then
    NMAP_VER=$(nmap --version | head -1)
    echo -e "${GREEN}[✓] ${NMAP_VER}${RESET}"
else
    echo -e "${YELLOW}[!] nmap not found. Port scanning will use socket fallback.${RESET}"
    echo -e "${YELLOW}    Install: sudo apt install nmap  (Debian/Ubuntu)${RESET}"
    echo -e "${YELLOW}    Install: sudo dnf install nmap  (Fedora/RHEL)${RESET}"
fi

# ── Virtual environment ───────────────────────────────────────
echo ""
echo -e "${CYAN}[*] Setting up virtual environment...${RESET}"

if [ ! -d ".venv" ]; then
    python3 -m venv .venv
    echo -e "${GREEN}[✓] Virtual environment created (.venv)${RESET}"
else
    echo -e "${GREEN}[✓] Virtual environment already exists${RESET}"
fi

source .venv/bin/activate
"$PWD/.venv/bin/python3" -m pip install --upgrade pip --quiet

# ── Install dependencies ──────────────────────────────────────
echo ""
echo -e "${CYAN}[*] Installing Python dependencies...${RESET}"
# Note: setuptools<70.0.0 is required for python-Wappalyzer
"$PWD/.venv/bin/python3" -m pip install "setuptools<70.0.0" --quiet
"$PWD/.venv/bin/python3" -m pip install -r requirements.txt --quiet
echo -e "${GREEN}[✓] Dependencies installed${RESET}"

# ── Create symlink ────────────────────────────────────────────
INSTALL_DIR="$HOME/.local/bin"
mkdir -p "$INSTALL_DIR"

RECONX_PATH="$(pwd)/reconx.py"
SYMLINK="$INSTALL_DIR/reconx"

cat > "$SYMLINK" << SCRIPT
#!/usr/bin/env bash
source "$(pwd)/.venv/bin/activate"
python3 "$RECONX_PATH" "\$@"
SCRIPT
chmod +x "$SYMLINK"

echo -e "${GREEN}[✓] Created launcher: ${SYMLINK}${RESET}"

# Check PATH
if [[ ":$PATH:" != *":$INSTALL_DIR:"* ]]; then
    echo ""
    echo -e "${YELLOW}[!] Add ~/.local/bin to your PATH:${RESET}"
    echo -e "${YELLOW}    echo 'export PATH=\"\$HOME/.local/bin:\$PATH\"' >> ~/.bashrc${RESET}"
    echo -e "${YELLOW}    source ~/.bashrc${RESET}"
fi

# ── Done ──────────────────────────────────────────────────────
echo ""
echo -e "${GREEN}╔══════════════════════════════════════════════╗${RESET}"
echo -e "${GREEN}║   ✓ ReconX installed successfully!          ║${RESET}"
echo -e "${GREEN}╚══════════════════════════════════════════════╝${RESET}"
echo ""
echo -e "  Run: ${CYAN}reconx${RESET}"
echo ""
echo -e "${YELLOW}  ⚠  Only scan domains you own or have written authorization to test.${RESET}"
echo ""
