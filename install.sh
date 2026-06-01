#!/bin/bash
# PenTerra — Setup Script for Kali Linux
# Run: chmod +x install.sh && ./install.sh

echo "================================================="
echo "  PenTerra — Installation Script (Kali Linux)"
echo "================================================="

# System packages
echo "[1/3] Installing system dependencies..."
sudo apt update -qq
sudo apt install -y python3-tk tshark tesseract-ocr python3-pip 2>/dev/null

# Python packages
echo "[2/3] Installing Python packages..."
pip3 install -r requirements.txt --break-system-packages 2>/dev/null || \
pip3 install -r requirements.txt

# Directories
echo "[3/3] Creating output directories..."
mkdir -p logs output

echo ""
echo "✅ Installation complete!"
echo ""
echo "Run the app:"
echo "  python3 main.py          # normal mode"
echo "  sudo python3 main.py     # with network/traffic features"
echo ""
echo "⚠  Remember to set your VirusTotal API key in modules/screenshot.py"
