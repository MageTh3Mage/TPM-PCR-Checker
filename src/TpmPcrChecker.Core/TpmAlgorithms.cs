namespace TpmPcrChecker.Core;

public enum TpmHashAlgorithm : ushort
{
    Sha1 = 0x0004,
    Sha256 = 0x000B,
    Sha384 = 0x000C,
    Sha512 = 0x000D,
    Sm3_256 = 0x0012
}

public static class TpmAlgorithmHelper
{
    public static string GetName(ushort algId) => (TpmHashAlgorithm)algId switch
    {
        TpmHashAlgorithm.Sha1 => "SHA-1",
        TpmHashAlgorithm.Sha256 => "SHA-256",
        TpmHashAlgorithm.Sha384 => "SHA-384",
        TpmHashAlgorithm.Sha512 => "SHA-512",
        TpmHashAlgorithm.Sm3_256 => "SM3-256",
        _ => $"0x{algId:X4}"
    };

    public static int GetDigestSize(ushort algId) => (TpmHashAlgorithm)algId switch
    {
        TpmHashAlgorithm.Sha1 => 20,
        TpmHashAlgorithm.Sha256 => 32,
        TpmHashAlgorithm.Sha384 => 48,
        TpmHashAlgorithm.Sha512 => 64,
        TpmHashAlgorithm.Sm3_256 => 32,
        _ => throw new NotSupportedException($"Unsupported TPM hash algorithm 0x{algId:X4}")
    };

    public static string GetPcrPurpose(int index) => index switch
    {
        0 => "SRTM, BIOS / CRTM",
        1 => "Host Platform Config",
        2 => "UEFI Drivers / Option ROMs",
        3 => "UEFI Driver Config & Data",
        4 => "UEFI Boot Manager / OS Loader",
        5 => "Boot Manager Config / GPT",
        6 => "Host Platform Resume / OEM",
        7 => "Secure Boot Policy & Keys",
        8 => "OS / Boot Loader Reserved",
        9 => "OS / Boot Loader Reserved",
        10 => "OS / Boot Loader Reserved",
        11 => "BitLocker / Windows Measured Boot",
        12 => "Data Events / Kernel Boot Config",
        13 => "Boot Module Details",
        14 => "Boot Authorities / ELAM / VSM",
        15 => "Windows TPM / Debug / Reserved",
        16 => "Debug (Resettable)",
        >= 17 and <= 22 => "DRTM / Dynamic OS (Resettable)",
        23 => "Application Support",
        _ => "Unknown"
    };
}
