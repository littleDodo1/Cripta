using System.Numerics;
using System.Security.Cryptography;
using lab1.Utils;
using lab2.MathService;

namespace Lab4;

internal sealed class DiffieHellman
{
    // ffdhe2048, RFC 7919, приложение A.1.
    private const string PrimeHex =
        "FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1" +
        "D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF9" +
        "7D2FE363630C75D8F681B202AEC4617AD3DF1ED5D5FD6561" +
        "2433F51F5F066ED0856365553DED1AF3B557135E7F57C935" +
        "984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE735" +
        "30ACCA4F483A797ABC0AB182B324FB61D108A94BB2C8E3FB" +
        "B96ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB19" +
        "0B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F61" +
        "9172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD73" +
        "3BB5FCBC2EC22005C58EF1837D1683B2C6F34A26C1B2EFFA" +
        "886B423861285C97FFFFFFFFFFFFFFFF";

    private const int PublicValueSize = 256;
    private static readonly BigInteger Prime = ReadUnsigned(Convert.FromHexString(PrimeHex));
    private static readonly BigInteger Order = (Prime - 1) / 2;
    private static readonly CryptoMathService MathService = new();
    private readonly BigInteger privateExponent;

    public DiffieHellman()
    {
        // Равномерно выбираем показатель из [2, q-1] отбрасыванием лишних значений.
        byte[] bytes = new byte[PublicValueSize];
        do
        {
            RandomNumberGenerator.Fill(bytes);
            bytes[0] &= 0x7F; // q занимает 2047 бит.
            privateExponent = ReadUnsigned(bytes);
        } while (privateExponent < 2 || privateExponent >= Order);
    }

    public string CreatePublicValue() =>
        Convert.ToHexString(ToFixedBytes(MathService.ModPow(2, privateExponent, Prime)));

    public (byte[] Des, byte[] Rijndael) DeriveKeys(string peerValueHex)
    {
        if (peerValueHex.Length != PublicValueSize * 2)
            throw new InvalidDataException("Публичное значение должно занимать 256 байт.");

        BigInteger peerValue = ReadUnsigned(Convert.FromHexString(peerValueHex));
        if (peerValue <= 1 || peerValue >= Prime - 1 || MathService.ModPow(peerValue, Order, Prime) != 1)
            throw new InvalidDataException("Публичное значение вне допустимой подгруппы.");

        BigInteger secret = MathService.ModPow(peerValue, privateExponent, Prime);
        byte[] material = ToFixedBytes(secret);

        // Для демонстрации берём непересекающиеся байты общего секрета.
        byte[] desKey = material[^24..^16];
        byte[] rijndaelKey = material[^16..];
        KeyGenerator.SetDesOddParity(desKey);
        return (desKey, rijndaelKey);
    }

    private static BigInteger ReadUnsigned(byte[] bytes) => new(bytes, isUnsigned: true, isBigEndian: true);

    private static byte[] ToFixedBytes(BigInteger value)
    {
        byte[] bytes = value.ToByteArray(isUnsigned: true, isBigEndian: true);
        byte[] fixedBytes = new byte[PublicValueSize];
        bytes.CopyTo(fixedBytes, fixedBytes.Length - bytes.Length);
        return fixedBytes;
    }
}
