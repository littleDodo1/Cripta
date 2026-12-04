using System;
using System.Collections.Generic;
using System.Numerics;

namespace lab2.MathService;

public class CryptoMathService : IMathService
{
    
    public int LegendreSymbol(BigInteger a, BigInteger p)
    {
        if (p <= 2 || p % 2 == 0)
            throw new ArgumentException("Модуль p должен быть нечётным простым числом");

        a = ((a % p) + p) % p;
        if (a == 0) return 0;

        BigInteger res = ModPow(a, (p - 1) / 2, p);
        if (res == 1) return 1;
        if (res == p - 1) return -1;

        throw new InvalidOperationException($"Число p = {p} не является простым");
    }

    public int JacobiSymbol(BigInteger a, BigInteger n)
    {
        if (n <= 0 || n % 2 == 0)
            throw new ArgumentException("Модуль n должен быть положительным нечётным числом");

        a = ((a % n) + n) % n;
        int result = 1;

        while (a != 0)
        {
            while (a % 2 == 0)
            {
                a /= 2;
                BigInteger nMod8 = n % 8;
                if (nMod8 == 3 || nMod8 == 5)
                    result = -result;
            }

            (a, n) = (n, a);
            if (a % 4 == 3 && n % 4 == 3)
                result = -result;

            a %= n;
        }

        return n == 1 ? result : 0;
    }

    public BigInteger GcdEuclidean(BigInteger a, BigInteger b)
    {
        a = BigInteger.Abs(a);
        b = BigInteger.Abs(b);

        while (b != 0)
        {
            BigInteger r = a % b;
            a = b;
            b = r;
        }

        return a;
    }

    public (BigInteger Gcd, BigInteger X, BigInteger Y) ExtendedEuclidean(BigInteger a, BigInteger b)
    {
        BigInteger oldR = a, r = b;
        BigInteger oldS = 1, s = 0;
        BigInteger oldT = 0, t = 1;

        while (r != 0)
        {
            BigInteger quotient = oldR / r;

            (oldR, r) = (r, oldR - quotient * r);
            (oldS, s) = (s, oldS - quotient * s);
            (oldT, t) = (t, oldT - quotient * t);
        }

        if (oldR < 0)
        {
            oldR = -oldR;
            oldS = -oldS;
            oldT = -oldT;
        }

        return (oldR, oldS, oldT);
    }

    public BigInteger GcdBinary(BigInteger a, BigInteger b)
    {
        a = BigInteger.Abs(a);
        b = BigInteger.Abs(b);

        if (a == 0) return b;
        if (b == 0) return a;

        int shift = 0;
        while (((a | b) & 1) == 0)
        {
            a >>= 1;
            b >>= 1;
            shift++;
        }

        while ((a & 1) == 0)
            a >>= 1;

        do
        {
            while ((b & 1) == 0)
                b >>= 1;

            if (a > b)
                (a, b) = (b, a);

            b -= a;
        } while (b != 0);

        return a << shift;
    }

    public BigInteger ModPow(BigInteger baseVal, BigInteger exponent, BigInteger modulus)
    {
        if (modulus <= 0)
            throw new ArgumentException("Модуль должен быть положительным числом");
        if (exponent < 0)
            throw new ArgumentException("Показатель степени должен быть неотрицательным");
        if (modulus == 1)
            return 0;

        BigInteger result = 1;
        baseVal = ((baseVal % modulus) + modulus) % modulus;

        while (exponent > 0)
        {
            if ((exponent & 1) == 1)
                result = (result * baseVal) % modulus;

            baseVal = (baseVal * baseVal) % modulus;
            exponent >>= 1;
        }

        return result;
    }

    public BigInteger EulerTotientByDefinition(BigInteger n)
    {
        if (n <= 0) throw new ArgumentException("n должно быть натуральным числом");

        BigInteger count = 0;
        for (BigInteger k = 1; k <= n; k++)
        {
            if (GcdEuclidean(k, n) == 1)
                count++;
        }
        return count;
    }

    public BigInteger EulerTotientByFactorization(BigInteger n)
    {
        if (n <= 0) throw new ArgumentException("n должно быть натуральным числом");
        if (n == 1) return 1;

        var factors = Factorize(n);
        BigInteger result = n;

        foreach (var p in factors.Keys)
        {
            result = (result / p) * (p - 1);
        }

        return result;
    }

    public BigInteger EulerTotientByDft(BigInteger n)
    {
        if (n <= 0) throw new ArgumentException("n должно быть натуральным числом");

        double sum = 0.0;
        double nDouble = (double)n;

        for (BigInteger k = 1; k <= n; k++)
        {
            BigInteger g = GcdEuclidean(k, n);
            double angle = 2.0 * Math.PI * (double)k / nDouble;
            sum += (double)g * Math.Cos(angle);
        }

        return new BigInteger(Math.Round(sum));
    }

    public BigInteger CarmichaelFunction(BigInteger n)
    {
        if (n <= 0) throw new ArgumentException("n должно быть натуральным числом");
        if (n == 1) return 1;

        var factors = Factorize(n);
        BigInteger lcm = 1;

        foreach (var (p, alpha) in factors)
        {
            BigInteger lambdaPrimePower;
            if (p == 2 && alpha >= 3)
            {
                lambdaPrimePower = BigInteger.One << (alpha - 2);
            }
            else
            {
                lambdaPrimePower = BigInteger.Pow(p, alpha - 1) * (p - 1);
            }

            lcm = Lcm(lcm, lambdaPrimePower);
        }

        return lcm;
    }

    private BigInteger Lcm(BigInteger a, BigInteger b)
    {
        if (a == 0 || b == 0) return 0;
        return BigInteger.Abs(a / GcdEuclidean(a, b) * b);
    }

    private Dictionary<BigInteger, int> Factorize(BigInteger n)
    {
        var factors = new Dictionary<BigInteger, int>();
        BigInteger temp = n;

        int count2 = 0;
        while (temp % 2 == 0)
        {
            temp /= 2;
            count2++;
        }
        if (count2 > 0) factors[2] = count2;

        for (BigInteger d = 3; d * d <= temp; d += 2)
        {
            int count = 0;
            while (temp % d == 0)
            {
                temp /= d;
                count++;
            }
            if (count > 0) factors[d] = count;
        }

        if (temp > 1)
            factors[temp] = 1;

        return factors;
    }
}