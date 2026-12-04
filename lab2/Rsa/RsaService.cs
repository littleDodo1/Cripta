using System;
using System.IO;
using System.Numerics;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using lab2.MathService;
using lab2.PrimalityTests;
using lab2.Rsa.Models;

namespace lab2.Rsa;

public class RsaService : IRsaEncryptionService
{
    public enum PrimalityTestType
    {
        Fermat,
        SolovayStrassen,
        MillerRabin
    }

    public class KeyGenerator
    {
        private readonly IMathService _mathService;
        private readonly IPrimalityTest _primalityTest;
        private readonly double _minProbability;
        private readonly int _bitLength;

        public KeyGenerator(
            PrimalityTestType testType,
            double minProbability,
            int bitLength,
            IMathService? mathService = null)
        {
            if (minProbability < 0.5 || minProbability >= 1.0)
                throw new ArgumentOutOfRangeException(
                    nameof(minProbability),
                    "Минимальная вероятность простоты должна лежать в полуинтервале [0.5, 1).");

            if (bitLength < 32)
                throw new ArgumentOutOfRangeException(
                    nameof(bitLength),
                    "Битовая длина генерируемых простых чисел должна быть не менее 32 бит.");

            _mathService = mathService ?? new CryptoMathService();
            _minProbability = minProbability;
            _bitLength = bitLength;

            _primalityTest = testType switch
            {
                PrimalityTestType.Fermat => new FermatPrimalityTest(_mathService),
                PrimalityTestType.SolovayStrassen => new SolovayStrassenPrimalityTest(_mathService),
                PrimalityTestType.MillerRabin => new MillerRabinPrimalityTest(_mathService),
                _ => throw new ArgumentOutOfRangeException(nameof(testType), "Неподдерживаемый тип теста простоты.")
            };
        }

        public RsaKeyPair GenerateKeyPair()
        {
            while (true)
            {
                BigInteger p = GenerateRandomPrime(_bitLength);
                BigInteger q;
                do
                {
                    q = GenerateRandomPrime(_bitLength);
                } while (p == q || !IsSafeAgainstFermatAttack(p, q, _bitLength));

               
                BigInteger n = p * q;
                BigInteger phi = (p - 1) * (q - 1);

                BigInteger e = SelectPublicExponent(phi);

                var (gcd, x, _) = _mathService.ExtendedEuclidean(e, phi);
                if (gcd != 1)
                    continue;

                BigInteger d = ((x % phi) + phi) % phi;

                if (IsSafeAgainstWienerAttack(d, n))
                {
                    return new RsaKeyPair(
                        new RsaPublicKey(e, n),
                        new RsaPrivateKey(d, n, p, q)
                    );
                }
            }
        }

        private static bool IsSafeAgainstFermatAttack(BigInteger p, BigInteger q, int bitLength)
        {
            BigInteger diff = BigInteger.Abs(p - q);
            int minDiffBits = Math.Max(4, (bitLength / 2) - 2);
            BigInteger minSafeDistance = BigInteger.One << minDiffBits;
            return diff > minSafeDistance;
        }

        private static bool IsSafeAgainstWienerAttack(BigInteger d, BigInteger n)
        {
            if (d <= 1) return false;
            return BigInteger.Pow(d, 4) > n;
        }

        private BigInteger SelectPublicExponent(BigInteger phi)
        {
            BigInteger standardE = 65537;
            if (standardE < phi && _mathService.GcdEuclidean(standardE, phi) == 1)
                return standardE;

            BigInteger minE = standardE < phi ? standardE + 2 : 17;
            while (true)
            {
                BigInteger candidateE = GenerateRandomOddInRange(minE, phi - 1);
                if (_mathService.GcdEuclidean(candidateE, phi) == 1)
                    return candidateE;
            }
        }

        private BigInteger GenerateRandomPrime(int bitLength)
        {
            int byteCount = (bitLength + 7) / 8;
            byte[] bytes = new byte[byteCount];

            while (true)
            {
                RandomNumberGenerator.Fill(bytes);

                int extraBits = byteCount * 8 - bitLength;
                bytes[^1] &= (byte)(0xFF >> extraBits);

                int msbOffset = (bitLength - 1) % 8;
                bytes[^1] |= (byte)(1 << msbOffset);

                bytes[0] |= 1;

                BigInteger candidate = new BigInteger(bytes, isUnsigned: true, isBigEndian: false);

                if (_primalityTest.IsPrime(candidate, _minProbability))
                    return candidate;
            }
        }

        private static BigInteger GenerateRandomOddInRange(BigInteger min, BigInteger max)
        {
            BigInteger range = max - min + 1;
            byte[] bytes = range.ToByteArray(isUnsigned: true, isBigEndian: false);
            BigInteger offset;

            do
            {
                RandomNumberGenerator.Fill(bytes);
                offset = new BigInteger(bytes, isUnsigned: true, isBigEndian: false);
            } while (offset >= range);

            BigInteger result = min + offset;
            if (result.IsEven) result++;
            if (result >= max) result = min | 1;
            return result;
        }
    }

    private readonly IMathService _mathService;
    private readonly KeyGenerator _keyGenerator;

    public RsaKeyPair CurrentKeyPair { get; private set; }

    public RsaService(
        PrimalityTestType testType,
        double minProbability,
        int primeBitLength,
        IMathService? mathService = null)
    {
        _mathService = mathService ?? new CryptoMathService();
        _keyGenerator = new KeyGenerator(testType, minProbability, primeBitLength, _mathService);
        CurrentKeyPair = _keyGenerator.GenerateKeyPair();
    }

    public RsaKeyPair GenerateNewKeyPair()
    {
        CurrentKeyPair = _keyGenerator.GenerateKeyPair();
        return CurrentKeyPair;
    }

    public BigInteger Encrypt(BigInteger message, RsaPublicKey? customPublicKey = null)
    {
        var pubKey = customPublicKey ?? CurrentKeyPair.PublicKey;

        if (message < 0 || message >= pubKey.N)
            throw new ArgumentOutOfRangeException(
                nameof(message),
                "Шифруемое сообщение m должно находиться в пределах кольца вычетов: 0 <= m < N.");

        return _mathService.ModPow(message, pubKey.E, pubKey.N);
    }

    public BigInteger Decrypt(BigInteger ciphertext, RsaPrivateKey? customPrivateKey = null)
    {
        var privKey = customPrivateKey ?? CurrentKeyPair.PrivateKey;

        if (ciphertext < 0 || ciphertext >= privKey.N)
            throw new ArgumentOutOfRangeException(
                nameof(ciphertext),
                "Шифротекст c должен находиться в пределах кольца вычетов: 0 <= c < N.");

        if (privKey.P is { } p && privKey.Q is { } q && p > 1 && q > 1)
        {
            BigInteger dp = privKey.D % (p - 1);
            BigInteger dq = privKey.D % (q - 1);

            BigInteger mp = _mathService.ModPow(ciphertext % p, dp, p);
            BigInteger mq = _mathService.ModPow(ciphertext % q, dq, q);

            var (_, qInv, _) = _mathService.ExtendedEuclidean(q, p);
            qInv = ((qInv % p) + p) % p;

            BigInteger diff = ((mp - mq) % p + p) % p;
            BigInteger h = (diff * qInv) % p;

            return mq + h * q;
        }

        return _mathService.ModPow(ciphertext, privKey.D, privKey.N);
    }


    public byte[] EncryptBytes(byte[] data, RsaPublicKey? customPublicKey = null)
    {
        ArgumentNullException.ThrowIfNull(data);

        using var inputStream = new MemoryStream(data, writable: false);
        using var outputStream = new MemoryStream();

        EncryptStreamChunkedAsync(inputStream, outputStream, customPublicKey, CancellationToken.None)
            .GetAwaiter()
            .GetResult();

        return outputStream.ToArray();
    }

    public byte[] DecryptBytes(byte[] encryptedData, RsaPrivateKey? customPrivateKey = null)
    {
        ArgumentNullException.ThrowIfNull(encryptedData);

        using var inputStream = new MemoryStream(encryptedData, writable: false);
        using var outputStream = new MemoryStream();

        DecryptStreamChunkedAsync(inputStream, outputStream, customPrivateKey, CancellationToken.None)
            .GetAwaiter()
            .GetResult();

        return outputStream.ToArray();
    }

    public async Task EncryptFileAsync(
        string inputFilePath,
        string outputFilePath,
        RsaPublicKey? customPublicKey = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(inputFilePath))
            throw new ArgumentException("Путь к входному файлу не задан.", nameof(inputFilePath));
        if (string.IsNullOrWhiteSpace(outputFilePath))
            throw new ArgumentException("Путь к выходному файлу не задан.", nameof(outputFilePath));

        await using var inputStream = new FileStream(
            inputFilePath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            bufferSize: 65536,
            useAsync: true);

        await using var outputStream = new FileStream(
            outputFilePath,
            FileMode.Create,
            FileAccess.Write,
            FileShare.None,
            bufferSize: 65536,
            useAsync: true);

        await EncryptStreamChunkedAsync(inputStream, outputStream, customPublicKey, cancellationToken);
    }

    public async Task DecryptFileAsync(
        string encryptedFilePath,
        string outputFilePath,
        RsaPrivateKey? customPrivateKey = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(encryptedFilePath))
            throw new ArgumentException("Путь к зашифрованному файлу не задан.", nameof(encryptedFilePath));
        if (string.IsNullOrWhiteSpace(outputFilePath))
            throw new ArgumentException("Путь к выходному файлу не задан.", nameof(outputFilePath));

        await using var inputStream = new FileStream(
            encryptedFilePath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            bufferSize: 65536,
            useAsync: true);

        await using var outputStream = new FileStream(
            outputFilePath,
            FileMode.Create,
            FileAccess.Write,
            FileShare.None,
            bufferSize: 65536,
            useAsync: true);

        await DecryptStreamChunkedAsync(inputStream, outputStream, customPrivateKey, cancellationToken);
    }

    private async Task EncryptStreamChunkedAsync(
        Stream inputStream,
        Stream outputStream,
        RsaPublicKey? customPublicKey,
        CancellationToken cancellationToken)
    {
        var pubKey = customPublicKey ?? CurrentKeyPair.PublicKey;

        int modulusByteSize = pubKey.N.GetByteCount(isUnsigned: true);
        int plainBlockSize = modulusByteSize - 1;
        int cipherBlockSize = modulusByteSize;

        if (plainBlockSize <= 0)
            throw new InvalidOperationException("Модуль N слишком мал для поблочного шифрования.");

        long originalLength = inputStream.Length;
        byte[] lengthHeader = BitConverter.GetBytes(originalLength);
        await outputStream.WriteAsync(lengthHeader, cancellationToken);

        byte[] readBuffer = new byte[plainBlockSize];
        byte[] writeBuffer = new byte[cipherBlockSize];

        while (true)
        {
            int bytesRead = await ReadFullBlockAsync(inputStream, readBuffer, plainBlockSize, cancellationToken);
            if (bytesRead == 0)
                break;

            ReadOnlySpan<byte> chunkSpan = readBuffer.AsSpan(0, bytesRead);
            BigInteger m = new BigInteger(chunkSpan, isUnsigned: true, isBigEndian: true);

            BigInteger c = Encrypt(m, pubKey);

            Array.Clear(writeBuffer, 0, cipherBlockSize);
            byte[] cBytes = c.ToByteArray(isUnsigned: true, isBigEndian: true);
            Buffer.BlockCopy(cBytes, 0, writeBuffer, cipherBlockSize - cBytes.Length, cBytes.Length);

            await outputStream.WriteAsync(writeBuffer, cancellationToken);
        }
    }

    private async Task DecryptStreamChunkedAsync(
        Stream inputStream,
        Stream outputStream,
        RsaPrivateKey? customPrivateKey,
        CancellationToken cancellationToken)
    {
        var privKey = customPrivateKey ?? CurrentKeyPair.PrivateKey;

        int modulusByteSize = privKey.N.GetByteCount(isUnsigned: true);
        int plainBlockSize = modulusByteSize - 1;
        int cipherBlockSize = modulusByteSize;

        byte[] lengthHeader = new byte[sizeof(long)];
        await inputStream.ReadExactlyAsync(lengthHeader, cancellationToken);
        long remainingBytes = BitConverter.ToInt64(lengthHeader);

        if (remainingBytes < 0)
            throw new InvalidDataException("Некорректный заголовок размера в зашифрованном файле.");

        byte[] readBuffer = new byte[cipherBlockSize];
        byte[] writeBuffer = new byte[plainBlockSize];

        while (remainingBytes > 0)
        {
            await inputStream.ReadExactlyAsync(readBuffer, cancellationToken);

            BigInteger c = new BigInteger(readBuffer, isUnsigned: true, isBigEndian: true);
            BigInteger m = Decrypt(c, privKey);

            int currentBlockPlainSize = (int)Math.Min(plainBlockSize, remainingBytes);

            Array.Clear(writeBuffer, 0, currentBlockPlainSize);
            byte[] mBytes = m.ToByteArray(isUnsigned: true, isBigEndian: true);

            int offset = currentBlockPlainSize - mBytes.Length;
            if (offset >= 0)
            {
                Buffer.BlockCopy(mBytes, 0, writeBuffer, offset, mBytes.Length);
            }
            else
            {
                Buffer.BlockCopy(mBytes, -offset, writeBuffer, 0, currentBlockPlainSize);
            }

            await outputStream.WriteAsync(writeBuffer.AsMemory(0, currentBlockPlainSize), cancellationToken);
            remainingBytes -= currentBlockPlainSize;
        }
    }

    private static async Task<int> ReadFullBlockAsync(
        Stream stream,
        byte[] buffer,
        int count,
        CancellationToken cancellationToken)
    {
        int totalRead = 0;
        while (totalRead < count)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(totalRead, count - totalRead), cancellationToken);
            if (read == 0)
                break;
            totalRead += read;
        }
        return totalRead;
    }
}
