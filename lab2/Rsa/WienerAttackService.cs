using System;
using System.Collections.Generic;
using System.Numerics;
using System.Security.Cryptography;
using lab2.MathService;
using lab2.PrimalityTests;
using lab2.Rsa.Models;

namespace lab2.Rsa;


public class WienerAttackService
{
    private readonly IMathService _mathService;

    public WienerAttackService(IMathService? mathService = null)
    {
        _mathService = mathService ?? new CryptoMathService();
    }

    public WienerAttackResult Attack(RsaPublicKey publicKey)
    {
        ArgumentNullException.ThrowIfNull(publicKey);

        BigInteger e = publicKey.E;
        BigInteger n = publicKey.N;

        var convergents = new List<ConvergentFraction>();

        BigInteger pPrev2 = 0, pPrev1 = 1;
        BigInteger qPrev2 = 1, qPrev1 = 0;

        BigInteger a = e;
        BigInteger b = n;

        while (b != 0)
        {
            BigInteger a_i = a / b;
            BigInteger remainder = a % b;
            a = b;
            b = remainder;

            BigInteger kCandidate = a_i * pPrev1 + pPrev2;
            BigInteger dCandidate = a_i * qPrev1 + qPrev2;

            pPrev2 = pPrev1;
            pPrev1 = kCandidate;

            qPrev2 = qPrev1;
            qPrev1 = dCandidate;

            convergents.Add(new ConvergentFraction(kCandidate, dCandidate));

            if (kCandidate <= 0 || dCandidate <= 0)
                continue;

            BigInteger edMinusOne = e * dCandidate - 1;
            if (edMinusOne % kCandidate != 0)
                continue;

            BigInteger phiCandidate = edMinusOne / kCandidate;
            if (phiCandidate <= 0 || phiCandidate >= n)
                continue;

            BigInteger s = n - phiCandidate + 1;

            BigInteger discriminant = s * s - 4 * n;
            if (discriminant <= 0)
                continue;

            if (TryExactSqrt(discriminant, out BigInteger sqrtDelta))
            {
                if ((s + sqrtDelta).IsEven)
                {
                    BigInteger p = (s + sqrtDelta) / 2;
                    BigInteger q = (s - sqrtDelta) / 2;

                    if (p > 1 && q > 1 && p * q == n)
                    {
                        return new WienerAttackResult(
                            IsSuccessful: true,
                            FoundD: dCandidate,
                            FoundPhi: phiCandidate,
                            Convergents: convergents
                        );
                    }
                }
            }
        }

        return new WienerAttackResult(
            IsSuccessful: false,
            FoundD: null,
            FoundPhi: null,
            Convergents: convergents
        );
    }

    public RsaKeyPair GenerateVulnerableKeyPair(
        RsaService.PrimalityTestType testType = RsaService.PrimalityTestType.MillerRabin,
        double minProbability = 0.9999,
        int primeBitLength = 256)
    {
        if (minProbability < 0.5 || minProbability >= 1.0)
            throw new ArgumentOutOfRangeException(nameof(minProbability), "Вероятность должна лежать в полуинтервале [0.5, 1)[cite: 1].");
        if (primeBitLength < 32)
            throw new ArgumentOutOfRangeException(nameof(primeBitLength), "Битовая длина простых чисел должна быть не менее 32 бит.");

        IPrimalityTest primalityTest = testType switch
        {
            RsaService.PrimalityTestType.Fermat => new FermatPrimalityTest(_mathService),
            RsaService.PrimalityTestType.SolovayStrassen => new SolovayStrassenPrimalityTest(_mathService),
            RsaService.PrimalityTestType.MillerRabin => new MillerRabinPrimalityTest(_mathService),
            _ => throw new ArgumentOutOfRangeException(nameof(testType))
        };

        while (true)
        {
            BigInteger p = GeneratePrime(primeBitLength, minProbability, primalityTest);
            BigInteger q;
            do
            {
                q = GeneratePrime(primeBitLength, minProbability, primalityTest);
            } while (p == q);

            BigInteger n = p * q;
            BigInteger phi = (p - 1) * (q - 1);

            BigInteger fourthRootN = IntegerSqrt(IntegerSqrt(n));
            BigInteger maxD = fourthRootN / 3;
            if (maxD <= 5)
                continue;

            BigInteger d = PickSmallExponent(maxD, phi);

            var (gcd, x, _) = _mathService.ExtendedEuclidean(d, phi);
            if (gcd != 1)
                continue;

            BigInteger e = ((x % phi) + phi) % phi;
            if (e > 1)
            {
                return new RsaKeyPair(
                    new RsaPublicKey(e, n),
                    new RsaPrivateKey(d, n, p, q)
                );
            }
        }
    }

    private static bool TryExactSqrt(BigInteger value, out BigInteger root)
    {
        root = IntegerSqrt(value);
        return root * root == value;
    }

    private static BigInteger IntegerSqrt(BigInteger value)
    {
        if (value < 0)
            throw new ArgumentOutOfRangeException(nameof(value));
        if (value == 0)
            return 0;

        int bitLength = (int)value.GetBitLength();
        BigInteger x = BigInteger.One << ((bitLength + 1) / 2);

        while (true)
        {
            BigInteger next = (x + value / x) >> 1;
            if (next >= x)
                return x;
            x = next;
        }
    }

    private BigInteger PickSmallExponent(BigInteger maxD, BigInteger phi)
    {
        int targetBits = Math.Max(8, (int)maxD.GetBitLength() - 4);
        byte[] bytes = new byte[(targetBits + 7) / 8];

        while (true)
        {
            RandomNumberGenerator.Fill(bytes);
            BigInteger candidate = new BigInteger(bytes, isUnsigned: true, isBigEndian: false);
            candidate = (candidate % (maxD - 5)) + 5;
            if (candidate.IsEven)
                candidate++;

            if (candidate > 3 && candidate < maxD && _mathService.GcdEuclidean(candidate, phi) == 1)
                return candidate;
        }
    }

    private static BigInteger GeneratePrime(int bitLength, double probability, IPrimalityTest primalityTest)
    {
        int byteCount = (bitLength + 7) / 8;
        byte[] bytes = new byte[byteCount];

        while (true)
        {
            RandomNumberGenerator.Fill(bytes);
            int extraBits = byteCount * 8 - bitLength;
            bytes[^1] &= (byte)(0xFF >> extraBits);
            bytes[^1] |= (byte)(1 << ((bitLength - 1) % 8));
            bytes[0] |= 1;

            BigInteger candidate = new BigInteger(bytes, isUnsigned: true, isBigEndian: false);
            if (primalityTest.IsPrime(candidate, probability))
                return candidate;
        }
    }
}