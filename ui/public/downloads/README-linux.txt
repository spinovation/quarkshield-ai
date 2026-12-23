======================================================================
 QuarkShield.AI Post-Quantum Guard — Linux Deployment & Usage Guide
======================================================================

QuarkShield is a zero-dependency, statically-linked Post-Quantum
Cryptographic Auditor and Software Bill of Materials (SBOM) engine.

1. ARCHITECTURES SUPPORTED:
   • x86_64 / amd64 (Intel & AMD Linux)
   • aarch64 / arm64 (AWS Graviton, Ampere, Raspberry Pi 4/5)

2. INSTALLATION (3 OPTIONS):

   Option A — Instant 1-Click Online Installer:
     curl -fsSL https://quarkshield.ai/api/scan/agent/install.sh | sudo bash -s -- --token YOUR_FLEET_TOKEN

   Option B — Local Package Installer (from the extracted package folder):
     sudo ./install.sh --token YOUR_FLEET_TOKEN
     (Without a token the program is installed, but the background service
     is not started.)

   Option C — Manual Binary Execution:
     chmod +x quarkshield-scanner-linux-amd64
     ./quarkshield-scanner-linux-amd64 --quick

3. MODES OF OPERATION:

   • Interactive Web GUI:
     quarkshield-scanner --gui
     (Launches embedded web dashboard on http://127.0.0.1:48291)

   • Quick Workstation / Host Audit:
     quarkshield-scanner --quick

   • Custom Path Cryptographic Audit:
     quarkshield-scanner --path /etc/nginx/ssl

   • Active Outbound TLS Socket Probe:
     quarkshield-scanner --probe api.github.com:443

   • Standardized CycloneDX 1.6 CBOM Export:
     quarkshield-scanner --cbom -o cbom-report.json

   • Fleet Registration & Continuous Sync:
     quarkshield-scanner --server https://quarkshield.ai --token <YOUR_TOKEN> --register --quick

4. BACKGROUND SYSTEMD SERVICE:
   install.sh sets up the "quarkshield" systemd service for you. Run it with
   your token to enroll the host and start the service:
     sudo ./install.sh --token YOUR_FLEET_TOKEN
     sudo systemctl status quarkshield
     sudo journalctl -u quarkshield -f

5. UNINSTALLATION:
     sudo ./uninstall.sh
   Per-user scan records (~/.quarkshield) are kept. To delete them as well:
     sudo ./uninstall.sh --purge

======================================================================
Copyright (c) 2026 FedMitigate LLC. All rights reserved.
Official Website: https://quarkshield.ai
Documentation: https://quarkshield.ai/docs/LINUX_USER_GUIDE.md
======================================================================
