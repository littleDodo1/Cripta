using lab2.MathService;

namespace Lab4;

public static class PrimitiveRoots
{
    private static readonly CryptoMathService MathService = new();

    // Корни выдаются в порядке показателей, взаимно простых с φ(n).
    public static IEnumerable<int> FindAll(int modulus)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(modulus, 2);
        if (modulus == 2) return [1];
        if (modulus == 4) return [3];

        // По теореме Гаусса остаются только p^k и 2p^k с нечётным p.
        if (modulus % 4 == 0) return [];
        int oddPart = modulus % 2 == 0 ? modulus / 2 : modulus;
        int[] modulusPrimes = PrimeDivisors(oddPart);
        if (modulusPrimes.Length != 1) return [];

        int prime = modulusPrimes[0];
        int order = oddPart - oddPart / prime; // φ(2p^k) = φ(p^k)
        int[] orderPrimes = PrimeDivisors(order);
        int generator = FindGenerator(modulus, order, orderPrimes);
        return EnumeratePowers(modulus, order, generator, orderPrimes);
    }

    private static int FindGenerator(int modulus, int order, int[] orderPrimes)
    {
        for (int candidate = 2; candidate < modulus; candidate++)
        {
            if (MathService.ModPow(candidate, order, modulus) != 1) continue;

            bool hasFullOrder = true;
            foreach (int prime in orderPrimes)
            {
                if (MathService.ModPow(candidate, order / prime, modulus) != 1) continue;
                hasFullOrder = false;
                break;
            }
            if (hasFullOrder) return candidate;
        }
        throw new InvalidOperationException($"Для модуля {modulus} не найден генератор.");
    }

    private static IEnumerable<int> EnumeratePowers(int modulus, int order, int generator, int[] orderPrimes)
    {
        // Отмечаем показатели, имеющие общий простой делитель с порядком.
        var excluded = new bool[order];
        foreach (int prime in orderPrimes)
            for (long exponent = prime; exponent < order; exponent += prime)
                excluded[(int)exponent] = true;

        int power = generator;
        for (int exponent = 1; exponent < order; exponent++)
        {
            if (!excluded[exponent]) yield return power;
            // Следующая степень считается одним умножением вместо нового ModPow.
            power = (int)((long)power * generator % modulus);
        }
    }

    private static int[] PrimeDivisors(int value)
    {
        var primes = new List<int>();
        for (int divisor = 2; divisor <= value / divisor; divisor++)
        {
            if (value % divisor != 0) continue;
            primes.Add(divisor);
            while (value % divisor == 0) value /= divisor;
        }
        if (value > 1) primes.Add(value);
        return primes.ToArray();
    }
}
