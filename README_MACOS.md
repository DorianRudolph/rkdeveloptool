# rkdeveloptool for macOS

This is a macOS-compatible fork of [DorianRudolph/rkdeveloptool](https://github.com/DorianRudolph/rkdeveloptool) with modifications to compile and run on macOS (Intel & Apple Silicon).

## Changes for macOS Compatibility

### Build System Fixes
- Added C++11 standard requirement in `meson.build`
- Made udev dependency Linux-only (not available on macOS)
- Fixed C++11 syntax compatibility in `main.cpp`

### Installation on macOS

#### Prerequisites
```bash
# Install dependencies via Homebrew
brew install libusb meson
```

#### Build and Install
```bash
# Clone this repository
git clone https://github.com/YOUR_USERNAME/rkdeveloptool.git
cd rkdeveloptool

# Build with Meson
meson setup build
meson compile -C build

# Install (optional)
sudo meson install -C build
# Or copy to local bin
cp build/rkdeveloptool ~/bin/
```

## Usage

This version includes both short and long command names:

```bash
# List devices
rkdeveloptool list
rkdeveloptool ld

# List partitions  
rkdeveloptool list-partitions
rkdeveloptool lp

# Device information
rkdeveloptool read-flash-info
rkdeveloptool read-chip-info
rkdeveloptool read-capability

# Read/Write operations
rkdeveloptool read <sector> <count> <file>
rkdeveloptool read-partition <partition> <file>
rkdeveloptool write <sector> <file>
rkdeveloptool write-partition <partition> <file>

# Device management
rkdeveloptool boot <loader>
rkdeveloptool reset
rkdeveloptool reboot
rkdeveloptool erase-flash
```

## Tested On
- macOS Sonoma (Apple Silicon M1/M2/M3/M4)
- macOS Ventura (Intel & Apple Silicon)

## Original Project
This fork is based on [DorianRudolph/rkdeveloptool](https://github.com/DorianRudolph/rkdeveloptool), which is actively maintained to support PineNote, Quartz64, and other Pine64 RK devices.

## License
GPL-2.0 (same as original project)
