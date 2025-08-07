#!/bin/bash

# rkdeveloptool macOS Installation Script
# This script installs rkdeveloptool on macOS (Intel & Apple Silicon)

set -e

echo "🚀 Installing rkdeveloptool for macOS..."

# Check if we're on macOS
if [[ "$OSTYPE" != "darwin"* ]]; then
    echo "❌ This script is for macOS only"
    exit 1
fi

# Check if Homebrew is installed
if ! command -v brew &> /dev/null; then
    echo "❌ Homebrew is required but not installed"
    echo "📥 Install Homebrew from: https://brew.sh"
    exit 1
fi

echo "📦 Installing dependencies..."
brew install libusb meson

echo "🔨 Building rkdeveloptool..."
if [ -d "build" ]; then
    rm -rf build
fi

meson setup build
meson compile -C build

echo "📋 Installation options:"
echo "1) Install system-wide (requires sudo)"
echo "2) Install to ~/bin (user only)"
echo "3) Just build (no installation)"

read -p "Choose option (1-3): " choice

case $choice in
    1)
        echo "🔐 Installing system-wide..."
        sudo meson install -C build
        echo "✅ Installed to system PATH"
        ;;
    2)
        echo "📁 Installing to ~/bin..."
        mkdir -p ~/bin
        cp build/rkdeveloptool ~/bin/
        echo "✅ Installed to ~/bin/rkdeveloptool"
        echo "💡 Add ~/bin to your PATH if not already done:"
        echo "   echo 'export PATH=\"\$HOME/bin:\$PATH\"' >> ~/.zshrc"
        ;;
    3)
        echo "✅ Build complete. Binary is at: build/rkdeveloptool"
        ;;
    *)
        echo "❌ Invalid option"
        exit 1
        ;;
esac

echo ""
echo "🎉 Installation complete!"
echo ""
echo "📖 Usage examples:"
echo "   rkdeveloptool list                    # List devices"
echo "   rkdeveloptool list-partitions         # Show partitions"
echo "   rkdeveloptool read-flash-info         # Device info"
echo ""
echo "📚 For more commands: rkdeveloptool --help"
