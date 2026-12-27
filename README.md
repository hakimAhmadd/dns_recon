# DNS Recon

A fast, lightweight Windows desktop app built with Rust to scan domains, find subdomains, and check their server details.

## What It Does
- **DNS Records:** Fetches NS, MX, and TXT records.
- **Subdomain Finder:** Discovers subdomains and resolves their IP addresses.
- **Server Info:** Shows the ASN and hosting country for each IP.
- **Status Checker:** Checks if subdomains are live (HTTPS/HTTP) with color-coded results.
- **Filter & Sort:** Easily search and organize your scan results.

## Quick Start

### Option 1: Run the App (Easiest)
👉 **[Click here to download DNS Recon (.exe)]([PAUTAN_EXE_ANDA_DI_SINI](https://github.com/hakimAhmadd/dns_recon/releases/download/v1.0.0/dns_recon_gui.exe))** *(Windows 10/11 only)*.

### Option 2: Build from Source
Make sure you have [Rust](https://rustup.rs) installed, then run:

```powershell
git clone https://github.com
cd dns_recon
cargo run --release
```

## How to Use
1. Open the app and type a domain (e.g., `example.com`).
2. Click **Start Scan** to get DNS records and subdomains.
3. Click **Check Status** to see which subdomains are online.

## Built With
- **Language:** Rust
- **GUI:** `egui` / `eframe`
- **APIs Used:** Google DNS, HackerTarget, RIPE Stat, and ipinfo.io

## Disclaimer
Only scan domains you own or have permission to test.
