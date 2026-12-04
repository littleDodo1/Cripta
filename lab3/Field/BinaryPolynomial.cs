using System.Numerics;

namespace Lab3.Field;

// Бит i — коэффициент при x^i. Например, 0b1011 = x³ + x + 1.
internal static class BinaryPolynomial
{
    public static BigInteger Remainder(BigInteger value, BigInteger divisor) =>
        Divide(value, divisor).Remainder;

    private static int Degree(BigInteger value) => checked((int)value.GetBitLength() - 1);

    private static (BigInteger Quotient, BigInteger Remainder) Divide(BigInteger value, BigInteger divisor)
    {
        if (divisor.IsZero) throw new DivideByZeroException();
        BigInteger quotient = 0;
        int divisorDegree = Degree(divisor);
        while (Degree(value) >= divisorDegree)
        {
            int shift = Degree(value) - divisorDegree;
            quotient |= BigInteger.One << shift;
            value ^= divisor << shift;
        }
        return (quotient, value);
    }

    private static BigInteger Gcd(BigInteger a, BigInteger b)
    {
        while (!b.IsZero)
            (a, b) = (b, Remainder(a, b));
        return a;
    }

    public static IReadOnlyList<BigInteger> Factor(BigInteger value)
    {
        if (value < 1) throw new ArgumentOutOfRangeException(nameof(value), "Нужен ненулевой двоичный полином.");
        var result = new List<BigInteger>();
        Split(value, result);
        result.Sort();
        return result;
    }

    private static void Split(BigInteger value, List<BigInteger> result)
    {
        if (value.IsOne) return;

        // В характеристике 2 в производной остаются только нечётные степени.
        BigInteger derivative = 0;
        int degree = Degree(value);
        for (int i = 1; i <= degree; i += 2)
            if (!(value >> i).IsEven)
                derivative |= BigInteger.One << (i - 1);

        if (derivative.IsZero)
        {
            // Все степени чётные: p(x) = q(x)². Каждый множитель q встречается дважды.
            BigInteger root = 0;
            for (int i = 0; i <= degree; i += 2)
                if (!(value >> i).IsEven)
                    root |= BigInteger.One << (i / 2);
            var rootFactors = Factor(root);
            result.AddRange(rootFactors);
            result.AddRange(rootFactors);
            return;
        }

        BigInteger divisor = Gcd(value, derivative);
        if (divisor.IsOne)
            divisor = FindBerlekampDivisor(value);

        if (divisor.IsOne)
            result.Add(value);
        else
        {
            Split(divisor, result);
            Split(Divide(value, divisor).Quotient, result);
        }
    }

    private static BigInteger FindBerlekampDivisor(BigInteger polynomial)
    {
        // Ищем v² = v (mod p) методом Гаусса над GF(2).
        // Для p без кратных множителей любое такое v, кроме 0 и 1,
        // разбивает p на две части: gcd(v,p) и gcd(v+1,p).
        int degree = Degree(polynomial);
        var pivots = new BigInteger[degree];
        var combinations = new BigInteger[degree];
        for (int i = 0; i < degree; i++)
        {
            BigInteger combination = BigInteger.One << i;
            BigInteger column = Remainder(BigInteger.One << (2 * i), polynomial) ^ combination;
            while (!column.IsZero)
            {
                int leading = Degree(column);
                if (pivots[leading].IsZero)
                {
                    pivots[leading] = column;
                    combinations[leading] = combination;
                    break;
                }
                column ^= pivots[leading];
                combination ^= combinations[leading];
            }
            if (column.IsZero && combination > 1)
                return Gcd(combination, polynomial);
        }
        return BigInteger.One;
    }
}
