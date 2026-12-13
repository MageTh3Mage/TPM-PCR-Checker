using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace TpmPcrChecker.Core;

public sealed record TpmDeviceInfo(
    bool TpmPresent,
    uint TpmVersion,
    uint InterfaceType,
    uint ImplementationRevision,
    string ManufacturerId,
    string FirmwareVersion,
    string? ErrorMessage = null);

public sealed record PcrBankSelection(ushort HashAlgId, byte[] SelectionMask)
{
    public IReadOnlyList<int> ActivePcrIndices
    {
        get
        {
            var list = new List<int>();
            for (int byteIdx = 0; byteIdx < SelectionMask.Length; byteIdx++)
            {
                byte b = SelectionMask[byteIdx];
                for (int bit = 0; bit < 8; bit++)
                {
                    if ((b & (1 << bit)) != 0)
                        list.Add(byteIdx * 8 + bit);
                }
            }
            return list;
        }
    }
}

public static class TbsNative
{
    private const uint TBS_COMMAND_LOCALITY_ZERO = 0;
    private const uint TBS_COMMAND_PRIORITY_NORMAL = 100;
    private const uint TBS_CONTEXT_VERSION_TWO = 2;
    private const uint TBS_CONTEXT_INCLUDE_TPM20 = 1 << 2;

    private const uint TBS_TCGLOG_SRTM_CURRENT = 0;
    private const uint TBS_TCGLOG_DRTM_CURRENT = 1;
    private const uint TBS_TCGLOG_SRTM_BOOT = 2;
    private const uint TBS_TCGLOG_SRTM_RESUME = 3;

    private const ushort TPM_ST_NO_SESSIONS = 0x8001;
    private const uint TPM_CC_GetCapability = 0x0000017A;
    private const uint TPM_CC_PCR_Read = 0x0000017E;
    private const uint TPM_CAP_PCRS = 0x00000005;
    private const uint TPM_CAP_TPM_PROPERTIES = 0x00000006;
    private const uint TPM_PT_MANUFACTURER = 0x00000105;
    private const uint TPM_PT_FIRMWARE_VERSION_1 = 0x0000010B;
    private const uint TPM_PT_FIRMWARE_VERSION_2 = 0x0000010C;

    [StructLayout(LayoutKind.Sequential)]
    private struct TBS_CONTEXT_PARAMS2
    {
        public uint Version;
        public uint Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TBS_DEVICE_INFO
    {
        public uint StructVersion;
        public uint TpmVersion;
        public uint TpmInterfaceType;
        public uint TpmImpRevision;
    }

    [DllImport("tbs.dll")]
    private static extern uint Tbsi_Context_Create(ref TBS_CONTEXT_PARAMS2 pContextParams, out IntPtr phContext);

    [DllImport("tbs.dll")]
    private static extern uint Tbsip_Context_Close(IntPtr hContext);

    [DllImport("tbs.dll")]
    private static extern uint Tbsip_Submit_Command(
        IntPtr hContext,
        uint Locality,
        uint Priority,
        byte[] pabCommand,
        uint cbCommand,
        byte[] pabResult,
        ref uint pcbResult);

    [DllImport("tbs.dll")]
    private static extern uint Tbsi_GetDeviceInfo(uint Size, out TBS_DEVICE_INFO Info);

    [DllImport("tbs.dll")]
    private static extern uint Tbsi_Get_TCG_Log(IntPtr hContext, byte[]? pOutputBuf, ref uint pOutputBufLen);

    [DllImport("tbs.dll")]
    private static extern uint Tbsi_Get_TCG_Log_Ex(uint logType, byte[]? pbOutput, ref uint pcbOutput);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFirmwareType(out int firmwareType);

    public static string GetFirmwareBootMode()
    {
        if (!GetFirmwareType(out int fwType))
            return "Unknown";
        return fwType switch
        {
            1 => "Legacy BIOS",
            2 => "UEFI",
            _ => $"Unknown ({fwType})"
        };
    }

    public static TpmDeviceInfo GetBasicDeviceInfo()
    {
        uint rc = Tbsi_GetDeviceInfo((uint)Marshal.SizeOf<TBS_DEVICE_INFO>(), out var info);
        if (rc != 0)
        {
            return new TpmDeviceInfo(false, 0, 0, 0, string.Empty, string.Empty,
                $"Tbsi_GetDeviceInfo failed: {FormatTbsError(rc)}");
        }

        return new TpmDeviceInfo(
            TpmPresent: true,
            TpmVersion: info.TpmVersion,
            InterfaceType: info.TpmInterfaceType,
            ImplementationRevision: info.TpmImpRevision,
            ManufacturerId: string.Empty,
            FirmwareVersion: string.Empty);
    }

    public static IntPtr OpenTpm2Context()
    {
        var p = new TBS_CONTEXT_PARAMS2
        {
            Version = TBS_CONTEXT_VERSION_TWO,
            Flags = TBS_CONTEXT_INCLUDE_TPM20
        };
        uint rc = Tbsi_Context_Create(ref p, out IntPtr ctx);
        if (rc != 0)
            throw new TpmAccessException(rc, $"Tbsi_Context_Create failed: {FormatTbsError(rc)}");
        return ctx;
    }

    public static void CloseContext(IntPtr ctx)
    {
        if (ctx != IntPtr.Zero)
            _ = Tbsip_Context_Close(ctx);
    }

    public static byte[] ReadLiveTcgLog(IntPtr ctx, out string logSource)
    {
        uint size = 0;
        uint rc = Tbsi_Get_TCG_Log_Ex(TBS_TCGLOG_SRTM_CURRENT, null, ref size);
        if (rc == 0 && size > 0)
        {
            var buf = new byte[size];
            rc = Tbsi_Get_TCG_Log_Ex(TBS_TCGLOG_SRTM_CURRENT, buf, ref size);
            if (rc == 0)
            {
                logSource = "TBS SRTM_CURRENT";
                return buf.AsSpan(0, (int)size).ToArray();
            }
        }

        size = 0;
        rc = Tbsi_Get_TCG_Log(ctx, null, ref size);
        if (rc == 0 && size > 0)
        {
            var buf = new byte[size];
            rc = Tbsi_Get_TCG_Log(ctx, buf, ref size);
            if (rc == 0)
            {
                logSource = "TBS TCG_Log";
                return buf.AsSpan(0, (int)size).ToArray();
            }
        }

        throw new TpmAccessException(rc, $"Failed to retrieve live TCG Measured Boot log: {FormatTbsError(rc)}");
    }

    public static (string ManufacturerId, string FirmwareVersion) ReadTpmProperties(IntPtr ctx)
    {
        try
        {
            var props = GetTpmFixedProperties(ctx, TPM_PT_MANUFACTURER, 10);
            string mfg = string.Empty;
            if (props.TryGetValue(TPM_PT_MANUFACTURER, out uint mfgVal))
            {
                Span<byte> b = stackalloc byte[4];
                BinaryPrimitives.WriteUInt32BigEndian(b, mfgVal);
                mfg = System.Text.Encoding.ASCII.GetString(b).TrimEnd('\0', ' ');
            }

            string fw = string.Empty;
            if (props.TryGetValue(TPM_PT_FIRMWARE_VERSION_1, out uint fw1))
            {
                uint major = (fw1 >> 16) & 0xFFFF;
                uint minor = fw1 & 0xFFFF;
                if (props.TryGetValue(TPM_PT_FIRMWARE_VERSION_2, out uint fw2))
                {
                    uint build = (fw2 >> 16) & 0xFFFF;
                    uint rev = fw2 & 0xFFFF;
                    fw = $"{major}.{minor}.{build}.{rev}";
                }
                else
                {
                    fw = $"{major}.{minor}";
                }
            }
            return (mfg, fw);
        }
        catch
        {
            return (string.Empty, string.Empty);
        }
    }

    private static Dictionary<uint, uint> GetTpmFixedProperties(IntPtr ctx, uint startProp, uint count)
    {
        var cmd = new byte[22];
        BinaryPrimitives.WriteUInt16BigEndian(cmd.AsSpan(0, 2), TPM_ST_NO_SESSIONS);
        BinaryPrimitives.WriteUInt32BigEndian(cmd.AsSpan(2, 4), (uint)cmd.Length);
        BinaryPrimitives.WriteUInt32BigEndian(cmd.AsSpan(6, 4), TPM_CC_GetCapability);
        BinaryPrimitives.WriteUInt32BigEndian(cmd.AsSpan(10, 4), TPM_CAP_TPM_PROPERTIES);
        BinaryPrimitives.WriteUInt32BigEndian(cmd.AsSpan(14, 4), startProp);
        BinaryPrimitives.WriteUInt32BigEndian(cmd.AsSpan(18, 4), count);

        var resp = SubmitCommand(ctx, cmd);
        int off = 10;
        _ = resp[off++]; // moreData
        _ = BinaryPrimitives.ReadUInt32BigEndian(resp.AsSpan(off, 4)); off += 4; // capability
        uint propCount = BinaryPrimitives.ReadUInt32BigEndian(resp.AsSpan(off, 4)); off += 4;

        var result = new Dictionary<uint, uint>();
        for (uint i = 0; i < propCount; i++)
        {
            uint prop = BinaryPrimitives.ReadUInt32BigEndian(resp.AsSpan(off, 4)); off += 4;
            uint val = BinaryPrimitives.ReadUInt32BigEndian(resp.AsSpan(off, 4)); off += 4;
            result[prop] = val;
        }
        return result;
    }

    public static IReadOnlyList<PcrBankSelection> GetAllocatedPcrBanks(IntPtr ctx)
    {
        var cmd = new byte[22];
        BinaryPrimitives.WriteUInt16BigEndian(cmd.AsSpan(0, 2), TPM_ST_NO_SESSIONS);
        BinaryPrimitives.WriteUInt32BigEndian(cmd.AsSpan(2, 4), (uint)cmd.Length);
        BinaryPrimitives.WriteUInt32BigEndian(cmd.AsSpan(6, 4), TPM_CC_GetCapability);
        BinaryPrimitives.WriteUInt32BigEndian(cmd.AsSpan(10, 4), TPM_CAP_PCRS);
        BinaryPrimitives.WriteUInt32BigEndian(cmd.AsSpan(14, 4), 0);
        BinaryPrimitives.WriteUInt32BigEndian(cmd.AsSpan(18, 4), 16);

        var resp = SubmitCommand(ctx, cmd);
        return ParseCapabilityPcrsResponse(resp);
    }

    public static IReadOnlyList<PcrBankSelection> ParseCapabilityPcrsResponse(ReadOnlySpan<byte> resp)
    {
        ValidateTpmResponseHeader(resp);
        int off = 10;
        _ = resp[off++]; // moreData
        uint cap = BinaryPrimitives.ReadUInt32BigEndian(resp.Slice(off, 4)); off += 4;
        if (cap != TPM_CAP_PCRS)
            throw new InvalidDataException($"Unexpected TPM capability 0x{cap:X8}");

        uint count = BinaryPrimitives.ReadUInt32BigEndian(resp.Slice(off, 4)); off += 4;
        var banks = new List<PcrBankSelection>((int)count);
        for (uint i = 0; i < count; i++)
        {
            ushort hashAlg = BinaryPrimitives.ReadUInt16BigEndian(resp.Slice(off, 2)); off += 2;
            byte sizeOfSelect = resp[off++];
            byte[] mask = resp.Slice(off, sizeOfSelect).ToArray();
            off += sizeOfSelect;
            banks.Add(new PcrBankSelection(hashAlg, mask));
        }
        return banks;
    }

    public static Dictionary<int, byte[]> ReadHardwarePcrs(IntPtr ctx, ushort hashAlgId, byte[] selectionMask)
    {
        var remaining = (byte[])selectionMask.Clone();
        var result = new Dictionary<int, byte[]>();

        while (remaining.Any(b => b != 0))
        {
            var cmd = BuildPcrReadCommand(hashAlgId, remaining);
            var resp = SubmitCommand(ctx, cmd);
            var chunk = ParsePcrReadResponse(resp, out ushort returnedAlg, out byte[] returnedMask);
            if (chunk.Count == 0)
                break;

            foreach (var kvp in chunk)
                result[kvp.Key] = kvp.Value;

            if (returnedAlg != hashAlgId)
                break;

            bool clearedAny = false;
            for (int i = 0; i < Math.Min(remaining.Length, returnedMask.Length); i++)
            {
                byte before = remaining[i];
                remaining[i] &= (byte)~returnedMask[i];
                if (remaining[i] != before)
                    clearedAny = true;
            }
            if (!clearedAny)
                break;
        }

        return result;
    }

    public static byte[] BuildPcrReadCommand(ushort hashAlgId, ReadOnlySpan<byte> selectionMask)
    {
        int totalLen = 10 + 4 + 2 + 1 + selectionMask.Length;
        var cmd = new byte[totalLen];
        BinaryPrimitives.WriteUInt16BigEndian(cmd.AsSpan(0, 2), TPM_ST_NO_SESSIONS);
        BinaryPrimitives.WriteUInt32BigEndian(cmd.AsSpan(2, 4), (uint)totalLen);
        BinaryPrimitives.WriteUInt32BigEndian(cmd.AsSpan(6, 4), TPM_CC_PCR_Read);
        BinaryPrimitives.WriteUInt32BigEndian(cmd.AsSpan(10, 4), 1); // TPML_PCR_SELECTION.count = 1
        BinaryPrimitives.WriteUInt16BigEndian(cmd.AsSpan(14, 2), hashAlgId);
        cmd[16] = (byte)selectionMask.Length;
        selectionMask.CopyTo(cmd.AsSpan(17));
        return cmd;
    }

    public static Dictionary<int, byte[]> ParsePcrReadResponse(
        ReadOnlySpan<byte> resp,
        out ushort hashAlgId,
        out byte[] returnedMask)
    {
        ValidateTpmResponseHeader(resp);
        int off = 10;
        _ = BinaryPrimitives.ReadUInt32BigEndian(resp.Slice(off, 4)); off += 4; // pcrUpdateCounter
        uint selCount = BinaryPrimitives.ReadUInt32BigEndian(resp.Slice(off, 4)); off += 4;

        hashAlgId = 0;
        returnedMask = Array.Empty<byte>();
        var selectedIndices = new List<int>();

        for (uint s = 0; s < selCount; s++)
        {
            ushort alg = BinaryPrimitives.ReadUInt16BigEndian(resp.Slice(off, 2)); off += 2;
            byte sz = resp[off++];
            var mask = resp.Slice(off, sz);
            off += sz;
            if (s == 0)
            {
                hashAlgId = alg;
                returnedMask = mask.ToArray();
            }

            for (int byteIdx = 0; byteIdx < mask.Length; byteIdx++)
            {
                for (int bit = 0; bit < 8; bit++)
                {
                    if ((mask[byteIdx] & (1 << bit)) != 0)
                        selectedIndices.Add(byteIdx * 8 + bit);
                }
            }
        }

        uint digestCount = BinaryPrimitives.ReadUInt32BigEndian(resp.Slice(off, 4)); off += 4;
        var dict = new Dictionary<int, byte[]>((int)digestCount);
        for (int i = 0; i < digestCount && i < selectedIndices.Count; i++)
        {
            ushort dlen = BinaryPrimitives.ReadUInt16BigEndian(resp.Slice(off, 2)); off += 2;
            dict[selectedIndices[i]] = resp.Slice(off, dlen).ToArray();
            off += dlen;
        }
        return dict;
    }

    private static byte[] SubmitCommand(IntPtr ctx, byte[] cmd)
    {
        var outBuf = new byte[4096];
        uint outLen = (uint)outBuf.Length;
        uint rc = Tbsip_Submit_Command(
            ctx,
            TBS_COMMAND_LOCALITY_ZERO,
            TBS_COMMAND_PRIORITY_NORMAL,
            cmd,
            (uint)cmd.Length,
            outBuf,
            ref outLen);

        if (rc != 0)
            throw new TpmAccessException(rc, $"Tbsip_Submit_Command failed: {FormatTbsError(rc)}");

        var resp = outBuf.AsSpan(0, (int)outLen).ToArray();
        ValidateTpmResponseHeader(resp);
        return resp;
    }

    private static void ValidateTpmResponseHeader(ReadOnlySpan<byte> resp)
    {
        if (resp.Length < 10)
            throw new InvalidDataException($"TPM response too short ({resp.Length} bytes).");
        uint rc = BinaryPrimitives.ReadUInt32BigEndian(resp.Slice(6, 4));
        if (rc != 0)
            throw new TpmAccessException(rc, $"TPM hardware returned error 0x{rc:X8}");
    }

    public static string FormatTbsError(uint rc) => rc switch
    {
        0x80284001 => "TBS_E_INTERNAL_ERROR (0x80284001)",
        0x80284002 => "TBS_E_BAD_PARAMETER (0x80284002)",
        0x80284003 => "TBS_E_INVALID_OUTPUT_POINTER (0x80284003)",
        0x80284006 => "TBS_E_INSUFFICIENT_BUFFER (0x80284006)",
        0x80284008 => "TBS_E_COMMAND_CANCELED (0x80284008)",
        0x8028400F => "TBS_E_TPM_NOT_FOUND (0x8028400F): No TPM detected or TPM disabled in BIOS.",
        0x80284010 => "TBS_E_SERVICE_NOT_RUNNING (0x80284010): TPM Base Services (TBS) is not running.",
        0x80284011 => "TBS_E_NO_EVENT_LOG (0x80284011): No TCG Measured Boot event log available.",
        0x80284013 => "TBS_E_ACCESS_DENIED (0x80284013): Try running as Administrator.",
        _ => $"0x{rc:X8}"
    };
}

public sealed class TpmAccessException : Exception
{
    public uint ErrorCode { get; }
    public TpmAccessException(uint errorCode, string message) : base(message)
    {
        ErrorCode = errorCode;
    }
}
