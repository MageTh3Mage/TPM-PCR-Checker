# TPM PCR Attestation Checker

A lightweight Windows WPF diagnostic tool that compares live **TPM 2.0 hardware PCR registers** against a **replayed Windows TCG Measured Boot event log** to detect PCR mismatches and verify UEFI / Secure Boot attestation readiness.

Built for quickly diagnosing TPM attestation failures (such as Easy Anti-Cheat / Fortnite TPM attestation errors) without digging through raw event logs or running manual PowerShell scripts.

## Features

- **Hardware TPM 2.0 Inspection via TBS (`tbs.dll`)**
  - Reads TPM device status, manufacturer ID, and firmware version directly through Windows TPM Base Services.
  - Queries allocated PCR banks (`TPM_CAP_PCRS`) and reads live hardware PCR digests (`TPM_CC_PCR_Read`) for active banks.
- **TCG Measured Boot Log Parser & Replayer**
  - Retrieves the live SRTM boot log via `Tbsi_Get_TCG_Log_Ex` (with `Tbsi_Get_TCG_Log` fallback).
  - Supports both Crypto-Agile (`Spec ID Event03` / `TCG_PCR_EVENT2`) and legacy SHA-1 (`TCG_PCR_EVENT`) log formats.
  - Replays `SHA-1`, `SHA-256`, `SHA-384`, and `SHA-512` extensions, including `StartupLocality` handling for `PCR[0]` and `0xFF` initialization for DRTM PCRs (`17–22`).
- **System & Attestation Readiness Checks**
  - Verifies **UEFI** vs. Legacy BIOS boot mode (`GetFirmwareType`).
  - Reads **Secure Boot** status from the Windows registry (`UEFISecureBootEnabled`).
  - Surfaces clear verdicts (`Pass`, `Warning`, `Mismatch`, `Error`) and targeted remediation steps—for example, identifying discrete TPM modules that failed to reset PCRs across reboots due to standby `+3.3VSB` power.
- **Clean Dark UI & One-Click Diagnostics**
  - Displays all active PCRs (`PCR[00]`–`PCR[23]`) with match status, event count, PCR purpose, replayed digest, and hardware digest.
  - Switch between active hash banks (e.g., `SHA-256`, `SHA-1`) when multiple banks are enabled.
  - Click any PCR row to copy its replayed and hardware digests to the clipboard, or click **Copy report** to copy a full plain-text diagnostic summary.
  - Refresh anytime with **Re-check** (`F5` or `Ctrl+R`), or elevate with the **Admin** button if standard user permissions restrict TPM/log access.

## Requirements

- **OS:** Windows 10 / Windows 11 (x64) with a TPM 2.0 device (fTPM, Intel PTT, or discrete TPM) and the **TPM Base Services (TBS)** service running.
- **Build from source:** [.NET 8.0 SDK](https://dotnet.microsoft.com/download/dotnet/8.0) on Windows.

## Building from Source

```powershell
# Restore and build in Release mode
dotnet build src/TpmPcrChecker.Gui/TpmPcrChecker.Gui.csproj -c Release

# Run the application
dotnet run --project src/TpmPcrChecker.Gui/TpmPcrChecker.Gui.csproj -c Release
```

To publish a standalone Windows executable:

```powershell
dotnet publish src/TpmPcrChecker.Gui/TpmPcrChecker.Gui.csproj -c Release -r win-x64
```

## Project Structure

```text
├── TpmPcrChecker.sln
├── publish/
│   └── TPM PCR.exe
└── src/
    ├── TpmPcrChecker.Core/
    │   ├── TbsNative.cs              # P/Invoke bindings & TPM 2.0 command/response handling
    │   ├── TcgLogParser.cs           # TCG Measured Boot event log parser & PCR bank replayer
    │   ├── TpmAlgorithms.cs          # Hash algorithm IDs, digest sizes, and PCR descriptions
    │   └── TpmAttestationChecker.cs  # System checks, PCR comparison, and verdict logic
    └── TpmPcrChecker.Gui/
        ├── App.xaml(.cs)             # WPF theme resources & styles
        ├── MainWindow.xaml(.cs)      # Frameless dark UI, bank switcher, and clipboard export
        └── Resources/tpm.ico
```

## Notes on Permissions

Basic TPM inspection works under a standard user account on most systems, though certain environments or kernel boot event queries (`Microsoft-Windows-Kernel-Boot/Operational`) may require elevation. Use the built-in **Admin** button in the title bar to relaunch with Administrator privileges if needed.
