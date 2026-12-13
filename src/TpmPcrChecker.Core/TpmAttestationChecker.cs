using System.Diagnostics.Eventing.Reader;
using Microsoft.Win32;

namespace TpmPcrChecker.Core;

public enum CheckVerdict
{
    Pass,
    Warning,
    Mismatch,
    Error
}

public sealed record PcrComparisonRow(
    int Index,
    string Purpose,
    int EventCount,
    string ReplayedHex,
    string HardwareHex,
    bool Matches);

public sealed record PcrBankReport(
    ushort HashAlgId,
    string AlgorithmName,
    bool PresentInTcgLog,
    int MismatchCount,
    bool? MissingStartupLocalityExplainsPcr0,
    IReadOnlyList<PcrComparisonRow> Rows);

public sealed record SystemEnvironmentStatus(
    string FirmwareBootMode,
    bool? SecureBootEnabled,
    bool TpmPresent,
    uint TpmVersion,
    string ManufacturerId,
    string FirmwareVersion,
    string TcgLogSource,
    int TcgLogBytes,
    int TcgEventCount,
    bool HasStartupLocalityEvent,
    byte? StartupLocality,
    IReadOnlyList<string> RecentBootErrors);

public sealed record AttestationCheckReport(
    DateTimeOffset CheckedAt,
    CheckVerdict Verdict,
    string Headline,
    string Explanation,
    SystemEnvironmentStatus Environment,
    IReadOnlyList<PcrBankReport> Banks,
    IReadOnlyList<string> Recommendations,
    string? ErrorMessage = null)
{
    public int TotalMismatches => Banks.Sum(b => b.MismatchCount);
}

public static class TpmAttestationChecker
{
    public static AttestationCheckReport RunCheck()
    {
        var checkedAt = DateTimeOffset.Now;
        string bootMode = TbsNative.GetFirmwareBootMode();
        bool? secureBoot = ReadSecureBootEnabled();
        var basicInfo = TbsNative.GetBasicDeviceInfo();
        var bootErrors = ReadRecentKernelBootErrors();

        if (!basicInfo.TpmPresent || basicInfo.TpmVersion != 2)
        {
            string msg = !basicInfo.TpmPresent
                ? (basicInfo.ErrorMessage ?? "No TPM 2.0 device detected by Windows TBS.")
                : $"TPM version {basicInfo.TpmVersion}.x detected, but TPM 2.0 is required.";

            var envErr = new SystemEnvironmentStatus(
                bootMode, secureBoot, basicInfo.TpmPresent, basicInfo.TpmVersion,
                basicInfo.ManufacturerId, basicInfo.FirmwareVersion,
                "Unavailable", 0, 0, false, null, bootErrors);

            return new AttestationCheckReport(
                checkedAt,
                CheckVerdict.Error,
                "TPM 2.0 unavailable",
                msg,
                envErr,
                Array.Empty<PcrBankReport>(),
                new[]
                {
                    "Verify TPM 2.0 (fTPM / PTT / discrete TPM) is enabled in BIOS.",
                    "Make sure the Windows 'TPM Base Services' (TBS) service is running."
                },
                msg);
        }

        IntPtr ctx = IntPtr.Zero;
        try
        {
            ctx = TbsNative.OpenTpm2Context();
            var (mfg, fw) = TbsNative.ReadTpmProperties(ctx);
            byte[] logBytes = TbsNative.ReadLiveTcgLog(ctx, out string logSource);
            var parsedLog = TcgLogParser.Parse(logBytes);
            var activeBanks = TbsNative.GetAllocatedPcrBanks(ctx)
                .Where(b => b.ActivePcrIndices.Count > 0)
                .ToList();

            var bankReports = new List<PcrBankReport>();
            foreach (var bank in activeBanks)
            {
                var hwPcrs = TbsNative.ReadHardwarePcrs(ctx, bank.HashAlgId, bank.SelectionMask);
                bool inLog = parsedLog.AlgorithmDigestSizes.ContainsKey(bank.HashAlgId);

                Dictionary<int, byte[]> replayed;
                Dictionary<int, int> eventCounts;
                if (inLog)
                {
                    replayed = TcgLogParser.ReplayBank(parsedLog, bank.HashAlgId, out eventCounts);
                }
                else
                {
                    int dSize = TpmAlgorithmHelper.GetDigestSize(bank.HashAlgId);
                    replayed = Enumerable.Range(0, 24).ToDictionary(i => i, i =>
                    {
                        var b = new byte[dSize];
                        if (i >= 17 && i <= 22) Array.Fill(b, (byte)0xFF);
                        return b;
                    });
                    eventCounts = Enumerable.Range(0, 24).ToDictionary(i => i, _ => 0);
                }

                var rows = new List<PcrComparisonRow>();
                int mismatches = 0;

                foreach (int idx in bank.ActivePcrIndices.OrderBy(x => x))
                {
                    byte[] expected = replayed.TryGetValue(idx, out var r) ? r : Array.Empty<byte>();
                    byte[] actual = hwPcrs.TryGetValue(idx, out var h) ? h : Array.Empty<byte>();
                    bool match = expected.Length > 0 && expected.AsSpan().SequenceEqual(actual);
                    if (!match)
                        mismatches++;

                    rows.Add(new PcrComparisonRow(
                        idx,
                        TpmAlgorithmHelper.GetPcrPurpose(idx),
                        eventCounts.GetValueOrDefault(idx, 0),
                        Convert.ToHexString(expected).ToLowerInvariant(),
                        Convert.ToHexString(actual).ToLowerInvariant(),
                        match));
                }

                bool? missingLocExplains = null;
                if (inLog && !parsedLog.HasStartupLocality && rows.Any(r => r.Index == 0 && !r.Matches))
                {
                    var altReplay = TcgLogParser.ReplayBank(parsedLog, bank.HashAlgId, out _, overrideStartupLocality: 3);
                    if (hwPcrs.TryGetValue(0, out var hw0) && altReplay.TryGetValue(0, out var alt0))
                        missingLocExplains = hw0.AsSpan().SequenceEqual(alt0);
                }

                bankReports.Add(new PcrBankReport(
                    bank.HashAlgId,
                    TpmAlgorithmHelper.GetName(bank.HashAlgId),
                    inLog,
                    mismatches,
                    missingLocExplains,
                    rows));
            }

            var env = new SystemEnvironmentStatus(
                bootMode,
                secureBoot,
                true,
                basicInfo.TpmVersion,
                string.IsNullOrEmpty(mfg) ? "Unknown" : mfg,
                string.IsNullOrEmpty(fw) ? "Unknown" : fw,
                logSource,
                logBytes.Length,
                parsedLog.Events.Count,
                parsedLog.HasStartupLocality,
                parsedLog.StartupLocality,
                bootErrors);

            return BuildVerdict(env, bankReports);
        }
        catch (Exception ex)
        {
            var envErr = new SystemEnvironmentStatus(
                bootMode, secureBoot, basicInfo.TpmPresent, basicInfo.TpmVersion,
                basicInfo.ManufacturerId, basicInfo.FirmwareVersion,
                "Unavailable", 0, 0, false, null, bootErrors);

            return new AttestationCheckReport(
                checkedAt,
                CheckVerdict.Error,
                "TPM check failed",
                ex.Message,
                envErr,
                Array.Empty<PcrBankReport>(),
                new[]
                {
                    "Try running the program as Administrator.",
                    "Check 'tpm.msc' in Windows to verify the TPM is ready for use."
                },
                ex.Message);
        }
        finally
        {
            TbsNative.CloseContext(ctx);
        }
    }

    private static AttestationCheckReport BuildVerdict(
        SystemEnvironmentStatus env,
        IReadOnlyList<PcrBankReport> banks)
    {
        int totalMismatches = banks.Sum(b => b.MismatchCount);
        bool hasSha256 = banks.Any(b => b.HashAlgId == (ushort)TpmHashAlgorithm.Sha256);
        var recommendations = new List<string>();

        if (totalMismatches > 0)
        {
            var mismatchedIndices = banks
                .SelectMany(b => b.Rows.Where(r => !r.Matches).Select(r => r.Index))
                .Distinct()
                .OrderBy(x => x)
                .ToList();

            string pcrList = string.Join(", ", mismatchedIndices.Select(i => $"PCR[{i}]"));
            bool widespreadMismatch = mismatchedIndices.Count >= 6 &&
                                      mismatchedIndices.Any(i => i <= 7) &&
                                      mismatchedIndices.Any(i => i >= 11);

            string explanation = widespreadMismatch
                ? $"Detected {totalMismatches} PCR mismatch(es) across {pcrList}. Both firmware PCRs (0-7) and Windows boot PCRs (11-14) differ from the live TCG Measured Boot log. This indicates the TPM did not reset its PCR registers on boot, which is common with discrete TPM modules that retain standby power."
                : $"Detected {totalMismatches} PCR mismatch(es) on {pcrList}. Hardware TPM registers do not match the replayed TCG Measured Boot log, which causes Easy Anti-Cheat / Fortnite TPM attestation to fail.";

            if (widespreadMismatch)
            {
                recommendations.Add("Shut down the PC and switch off the PSU (or unplug AC power for 15-30 seconds) instead of reseating the TPM module; draining standby +3.3VSB power usually resets the discrete TPM.");
                recommendations.Add("Disable Fast Startup in Windows Power Options if enabled, and check BIOS power settings (ErP Ready / S5 power) so standby rails drop on shutdown.");
            }
            recommendations.Add("Check for a motherboard BIOS update, as firmware bugs can cause PCRs and TCG event logs to go out of sync.");
            recommendations.Add("In BIOS Trusted Computing settings, verify the SHA-256 PCR bank is enabled (and disable legacy SHA-1 if optional).");

            if (env.FirmwareBootMode != "UEFI")
                recommendations.Add("Switch BIOS Boot Mode from Legacy/CSM to pure UEFI.");
            if (env.SecureBootEnabled != true)
                recommendations.Add("Enable Secure Boot (Standard mode) in BIOS.");

            return new AttestationCheckReport(
                DateTimeOffset.Now,
                CheckVerdict.Mismatch,
                "PCR mismatch detected",
                explanation,
                env,
                banks,
                recommendations);
        }

        if (!hasSha256 || env.FirmwareBootMode != "UEFI" || env.SecureBootEnabled != true)
        {
            if (!hasSha256)
                recommendations.Add("No active SHA-256 PCR bank was found. Enable the SHA-256 PCR bank in BIOS.");
            if (env.FirmwareBootMode != "UEFI")
                recommendations.Add("Boot mode is not UEFI. Fortnite / Easy Anti-Cheat requires UEFI mode (CSM disabled).");
            if (env.SecureBootEnabled != true)
                recommendations.Add("Secure Boot is currently OFF or unknown. Fortnite / Easy Anti-Cheat requires Secure Boot enabled.");

            return new AttestationCheckReport(
                DateTimeOffset.Now,
                CheckVerdict.Warning,
                "PCRs match, but system configuration needs attention",
                "All active hardware TPM PCRs match the TCG Measured Boot log, but another requirement (UEFI, Secure Boot, or SHA-256 bank) is not satisfied.",
                env,
                banks,
                recommendations);
        }

        recommendations.Add("All TPM 2.0 PCR registers match the Measured Boot log, UEFI is active, and Secure Boot is on.");
        recommendations.Add("System meets TPM 2.0, UEFI, and Secure Boot attestation requirements.");

        return new AttestationCheckReport(
            DateTimeOffset.Now,
            CheckVerdict.Pass,
            "All PCRs match",
            "Every hardware TPM PCR (0-23) matches the replayed Windows TCG Measured Boot log, and UEFI + Secure Boot are active.",
            env,
            banks,
            recommendations);
    }

    private static bool? ReadSecureBootEnabled()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\SecureBoot\State");
            object? val = key?.GetValue("UEFISecureBootEnabled");
            return val is int i ? i == 1 : null;
        }
        catch
        {
            return null;
        }
    }

    private static IReadOnlyList<string> ReadRecentKernelBootErrors()
    {
        var errors = new List<string>();
        try
        {
            var query = new EventLogQuery(
                "Microsoft-Windows-Kernel-Boot/Operational",
                PathType.LogName,
                "*[System[(EventID=208 or EventID=235)]]")
            {
                ReverseDirection = true
            };

            using var reader = new EventLogReader(query);
            int count = 0;
            while (count < 3 && reader.ReadEvent() is { } ev)
            {
                using (ev)
                {
                    string time = ev.TimeCreated?.ToString("yyyy-MM-dd HH:mm:ss") ?? "Unknown time";
                    string msg = ev.FormatDescription() ?? $"Event ID {ev.Id}";
                    msg = msg.Replace("\r\n", " ").Replace("\n", " ").Trim();
                    errors.Add($"[{time}] Event {ev.Id}: {msg}");
                    count++;
                }
            }
        }
        catch
        {
            // Reading Kernel-Boot/Operational may be unavailable on non-elevated accounts; ignore gracefully.
        }
        return errors;
    }
}
