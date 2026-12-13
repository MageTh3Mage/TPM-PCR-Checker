using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace TpmPcrChecker.Core;

public sealed record TcgLogEvent(
    int Index,
    uint PcrIndex,
    uint EventType,
    IReadOnlyDictionary<ushort, byte[]> Digests,
    byte[] EventData);

public sealed record ParsedTcgLog(
    bool IsCryptoAgile,
    IReadOnlyDictionary<ushort, int> AlgorithmDigestSizes,
    IReadOnlyList<TcgLogEvent> Events,
    bool HasStartupLocality,
    byte? StartupLocality);

public static class TcgLogParser
{
    public const uint EV_NO_ACTION = 0x00000003;
    private static readonly byte[] SpecId03Signature = Encoding.ASCII.GetBytes("Spec ID Event03\0");
    private static readonly byte[] StartupLocalitySignature = Encoding.ASCII.GetBytes("StartupLocality\0");

    public static ParsedTcgLog Parse(ReadOnlySpan<byte> logBytes)
    {
        if (logBytes.Length < 32)
            throw new InvalidDataException($"TCG log is too short ({logBytes.Length} bytes).");

        int off = 0;
        uint firstPcr = BinaryPrimitives.ReadUInt32LittleEndian(logBytes.Slice(off, 4)); off += 4;
        uint firstType = BinaryPrimitives.ReadUInt32LittleEndian(logBytes.Slice(off, 4)); off += 4;
        byte[] firstDigest = logBytes.Slice(off, 20).ToArray(); off += 20;
        uint firstEventSize = BinaryPrimitives.ReadUInt32LittleEndian(logBytes.Slice(off, 4)); off += 4;

        if (off + firstEventSize > logBytes.Length)
            throw new InvalidDataException("First TCG log event overflows buffer.");

        ReadOnlySpan<byte> firstEventData = logBytes.Slice(off, (int)firstEventSize);
        off += (int)firstEventSize;

        var events = new List<TcgLogEvent>();
        bool isCryptoAgile = firstType == EV_NO_ACTION
            && firstEventData.Length >= 28
            && firstEventData.Slice(0, 16).SequenceEqual(SpecId03Signature);

        var algSizes = new Dictionary<ushort, int>();
        bool hasStartupLocality = false;
        byte? startupLocality = null;

        if (isCryptoAgile)
        {
            uint numAlgs = BinaryPrimitives.ReadUInt32LittleEndian(firstEventData.Slice(24, 4));
            int pos = 28;
            for (uint i = 0; i < numAlgs; i++)
            {
                if (pos + 4 > firstEventData.Length)
                    throw new InvalidDataException("Truncated Spec ID Event03 algorithm table.");
                ushort algId = BinaryPrimitives.ReadUInt16LittleEndian(firstEventData.Slice(pos, 2));
                ushort dSize = BinaryPrimitives.ReadUInt16LittleEndian(firstEventData.Slice(pos + 2, 2));
                pos += 4;
                algSizes[algId] = dSize;
            }

            int eventIdx = 0;
            while (off < logBytes.Length)
            {
                if (off + 12 > logBytes.Length)
                    throw new InvalidDataException($"Truncated TCG_PCR_EVENT2 header at offset 0x{off:X}.");

                uint pcrIndex = BinaryPrimitives.ReadUInt32LittleEndian(logBytes.Slice(off, 4)); off += 4;
                uint eventType = BinaryPrimitives.ReadUInt32LittleEndian(logBytes.Slice(off, 4)); off += 4;
                uint digestCount = BinaryPrimitives.ReadUInt32LittleEndian(logBytes.Slice(off, 4)); off += 4;

                var digests = new Dictionary<ushort, byte[]>((int)digestCount);
                for (uint d = 0; d < digestCount; d++)
                {
                    if (off + 2 > logBytes.Length)
                        throw new InvalidDataException($"Truncated digest algorithm ID at offset 0x{off:X}.");
                    ushort algId = BinaryPrimitives.ReadUInt16LittleEndian(logBytes.Slice(off, 2)); off += 2;
                    int dSize = algSizes.TryGetValue(algId, out int knownSize)
                        ? knownSize
                        : TpmAlgorithmHelper.GetDigestSize(algId);

                    if (off + dSize > logBytes.Length)
                        throw new InvalidDataException($"Truncated digest payload at offset 0x{off:X}.");

                    digests[algId] = logBytes.Slice(off, dSize).ToArray();
                    off += dSize;
                }

                if (off + 4 > logBytes.Length)
                    throw new InvalidDataException($"Truncated eventSize at offset 0x{off:X}.");
                uint evSize = BinaryPrimitives.ReadUInt32LittleEndian(logBytes.Slice(off, 4)); off += 4;
                if (off + evSize > logBytes.Length)
                    throw new InvalidDataException($"Truncated eventData at offset 0x{off:X}.");

                byte[] evData = logBytes.Slice(off, (int)evSize).ToArray();
                off += (int)evSize;
                eventIdx++;

                if (eventType == EV_NO_ACTION && pcrIndex == 0 && evData.Length >= 17 &&
                    evData.AsSpan(0, 16).SequenceEqual(StartupLocalitySignature))
                {
                    hasStartupLocality = true;
                    startupLocality = evData[16];
                }

                events.Add(new TcgLogEvent(eventIdx, pcrIndex, eventType, digests, evData));
            }
        }
        else
        {
            algSizes[(ushort)TpmHashAlgorithm.Sha1] = 20;
            events.Add(new TcgLogEvent(
                0,
                firstPcr,
                firstType,
                new Dictionary<ushort, byte[]> { [(ushort)TpmHashAlgorithm.Sha1] = firstDigest },
                firstEventData.ToArray()));

            int eventIdx = 0;
            while (off < logBytes.Length)
            {
                if (off + 32 > logBytes.Length)
                    throw new InvalidDataException($"Truncated legacy TCG_PCR_EVENT at offset 0x{off:X}.");

                uint pcrIndex = BinaryPrimitives.ReadUInt32LittleEndian(logBytes.Slice(off, 4)); off += 4;
                uint eventType = BinaryPrimitives.ReadUInt32LittleEndian(logBytes.Slice(off, 4)); off += 4;
                byte[] digest = logBytes.Slice(off, 20).ToArray(); off += 20;
                uint evSize = BinaryPrimitives.ReadUInt32LittleEndian(logBytes.Slice(off, 4)); off += 4;
                if (off + evSize > logBytes.Length)
                    throw new InvalidDataException($"Truncated legacy eventData at offset 0x{off:X}.");
                byte[] evData = logBytes.Slice(off, (int)evSize).ToArray();
                off += (int)evSize;
                eventIdx++;

                events.Add(new TcgLogEvent(
                    eventIdx,
                    pcrIndex,
                    eventType,
                    new Dictionary<ushort, byte[]> { [(ushort)TpmHashAlgorithm.Sha1] = digest },
                    evData));
            }
        }

        return new ParsedTcgLog(isCryptoAgile, algSizes, events, hasStartupLocality, startupLocality);
    }

    public static Dictionary<int, byte[]> ReplayBank(
        ParsedTcgLog log,
        ushort hashAlgId,
        out Dictionary<int, int> eventCountsPerPcr,
        byte? overrideStartupLocality = null)
    {
        int digestSize = log.AlgorithmDigestSizes.TryGetValue(hashAlgId, out int s)
            ? s
            : TpmAlgorithmHelper.GetDigestSize(hashAlgId);

        var pcrs = new Dictionary<int, byte[]>(24);
        eventCountsPerPcr = new Dictionary<int, int>(24);
        for (int i = 0; i < 24; i++)
        {
            pcrs[i] = new byte[digestSize];
            if (i >= 17 && i <= 22)
                Array.Fill(pcrs[i], (byte)0xFF);
            eventCountsPerPcr[i] = 0;
        }

        if (overrideStartupLocality.HasValue)
        {
            pcrs[0][digestSize - 1] = overrideStartupLocality.Value;
        }

        bool pcr0Extended = false;
        byte[] concat = new byte[digestSize * 2];

        foreach (var ev in log.Events)
        {
            if (ev.EventType == EV_NO_ACTION)
            {
                if (!overrideStartupLocality.HasValue
                    && !pcr0Extended
                    && ev.PcrIndex == 0
                    && ev.EventData.Length >= 17
                    && ev.EventData.AsSpan(0, 16).SequenceEqual(StartupLocalitySignature))
                {
                    pcrs[0][digestSize - 1] = ev.EventData[16];
                }
                continue;
            }

            if (ev.PcrIndex >= 24)
                continue;

            if (!ev.Digests.TryGetValue(hashAlgId, out byte[]? digest) || digest.Length != digestSize)
                continue;

            int pcrIdx = (int)ev.PcrIndex;
            Buffer.BlockCopy(pcrs[pcrIdx], 0, concat, 0, digestSize);
            Buffer.BlockCopy(digest, 0, concat, digestSize, digestSize);
            pcrs[pcrIdx] = ComputeHash(hashAlgId, concat);
            eventCountsPerPcr[pcrIdx]++;
            if (pcrIdx == 0)
                pcr0Extended = true;
        }

        return pcrs;
    }

    private static byte[] ComputeHash(ushort hashAlgId, byte[] data) => (TpmHashAlgorithm)hashAlgId switch
    {
        TpmHashAlgorithm.Sha1 => SHA1.HashData(data),
        TpmHashAlgorithm.Sha256 => SHA256.HashData(data),
        TpmHashAlgorithm.Sha384 => SHA384.HashData(data),
        TpmHashAlgorithm.Sha512 => SHA512.HashData(data),
        _ => throw new NotSupportedException($"Hash algorithm 0x{hashAlgId:X4} is not supported for replay.")
    };
}
