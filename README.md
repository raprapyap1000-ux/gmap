# gMap 🗺

**gMap** is a high-performance, multithreaded network scanner written in Go. It is designed to be fast, reliable, and memory-safe by utilizing a fixed worker pool architecture and adaptive retransmission timeouts.

## Features ✨

* **Blazing Fast Scanning:** Uses a synchronized worker pool to bound concurrent goroutines and prevent memory spikes.
* **Aggressive Retransmission Engine:** Automatically queues initial timeouts for re-dialing with an escalating timeout threshold, catching filtered and slow ports reliably.
* **Confidence Meter Algorithm:** Accurately grades port states based on connection behavior (`1.0` for immediate connections vs. `0.0` for RST bounds).
* **Nmap-Style Timing Templates:** Use `-T` (1-5) flags to easily control scan aggressiveness.
* **CIDR Support:** Input flexible targets (e.g., `192.168.1.0/24`).

## Installation 🚀

To build the tool from source, make sure you have Go 1.21+ installed.

```bash
git clone https://github.com/raprapyap1000-ux/gmap.git
cd gmap
make build
```

The compiled binary `gmap` will be created in your directory.

## Usage 🛠

```bash
./gmap -target [IP or CIDR] -ports [RANGE] [OPTIONS...]
```

### Examples

**Quick scan a single target (Top ports default is 1-1024):**
```bash
./gmap -target 192.168.1.5
```

**Aggressively scan a subnet across all ports:**
```bash
./gmap -target 192.168.1.0/24 -ports 1-65535 -T 4 -workers 2000
```

### Available Options

| Flag | Default | Description |
| ---- | ------- | ----------- |
| `-target` | (Required) | Target IP or CIDR range (e.g., `10.0.0.1` or `192.168.1.0/24`). |
| `-ports` | `1-1024` | Ports to scan. Accepts ranges (`1-65535`) or comma-separated values (`80,443,8080`). |
| `-workers` | `1000` | Number of concurrent workers. Increase for faster scanning on high-bandwidth links. |
| `-T` | `3` | Timing template (1-5). Higher is faster but more aggressive on the network. |
| `-timeout` | `60` | Global timeout in seconds for the entire contextual scan. |

## Why not `go run main.go`?

Because `gmap` is modularized across `main.go`, `scanner.go`, and `utils.go`, running `go run main.go` will throw `undefined` errors. 

If you wish to execute the source directly during development, use:
```bash
go run . -target 127.0.0.1
```

## Disclaimer ⚠️

This tool is intended for educational, defensive research, and authorized network auditing purposes only. Ensure you have explicit permission before scanning any network or device you do not own or manage.
