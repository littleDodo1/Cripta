using System.Security.Cryptography;
using PaddingMode = lab1.Enums.PaddingMode;

namespace Lab3.Files;

internal static class FinalBlock
{
    public static void Pad(byte[] block, int used, PaddingMode mode)
    {
        Span<byte> tail = block.AsSpan(used);
        byte count = (byte)tail.Length;
        tail.Clear();
        switch (mode)
        {
            case PaddingMode.Zeros:
                break;
            case PaddingMode.Pkcs7:
                tail.Fill(count);
                break;
            case PaddingMode.Iso10126:
                RandomNumberGenerator.Fill(tail[..^1]);
                tail[^1] = count;
                break;
            case PaddingMode.AnsiX923:
                tail[^1] = count;
                break;
        }
    }

    public static void Validate(byte[] block, int used, PaddingMode mode)
    {
        ReadOnlySpan<byte> tail = block.AsSpan(used);
        byte count = (byte)tail.Length;
        bool valid = mode switch
        {
            PaddingMode.Zeros => !tail.ContainsAnyExcept((byte)0),
            PaddingMode.Pkcs7 => !tail.ContainsAnyExcept(count),
            PaddingMode.AnsiX923 => tail[^1] == count && !tail[..^1].ContainsAnyExcept((byte)0),
            PaddingMode.Iso10126 => tail[^1] == count,
            _ => false
        };
        if (!valid) throw new InvalidDataException("Некорректная набивка последнего блока.");
    }
}
