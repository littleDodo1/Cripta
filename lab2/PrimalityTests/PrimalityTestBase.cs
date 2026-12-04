using System;
using System.Numerics;
using System.Security.Cryptography;
using lab2.MathService;

namespace lab2.PrimalityTests;

public abstract class PrimalityTestBase : IPrimalityTest
{
    protected readonly IMathService MathService;

    protected PrimalityTestBase(IMathService mathService)
    {
        MathService = mathService ?? throw new ArgumentNullException(nameof(mathService));
    }

    protected virtual double ErrorFactorPerIteration => 0.5;

    protected abstract bool RunSingleIteration(BigInteger n, BigInteger a);

    public bool IsPrime(BigInteger n, double minProbability)
    {
        if (minProbability < 0.5 || minProbability >= 1.0)
            throw new ArgumentOutOfRangeException(nameof(minProbability), "Вероятность должна лежать в полуинтервале [0.5, 1).");

        if (n < 2) return false;
        if (n == 2 || n == 3) return true;
        if (n % 2 == 0) return false;

        int iterations = CalculateIterationsCount(minProbability);

        for (int i = 0; i < iterations; i++)
        {
            BigInteger a = GenerateRandomBase(2, n - 2);

            if (!RunSingleIteration(n, a))
                return false; 
        }

        return true;
    }

    protected int CalculateIterationsCount(double minProbability)
    {
        double maxError = 1.0 - minProbability;
        int k = (int)Math.Ceiling(Math.Log(maxError) / Math.Log(ErrorFactorPerIteration));
        return Math.Max(1, k);
    }

    protected static BigInteger GenerateRandomBase(BigInteger min, BigInteger max)
    {
        if (min == max) return min;

        BigInteger range = max - min + 1;
        byte[] bytes = range.ToByteArray(isUnsigned: true, isBigEndian: false);
        BigInteger result;

        do
        {
            RandomNumberGenerator.Fill(bytes);
            result = new BigInteger(bytes, isUnsigned: true, isBigEndian: false);
        } while (result >= range);

        return min + result;
    }
}