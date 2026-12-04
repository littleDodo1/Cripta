using System.Numerics;
using lab2.MathService;

namespace lab2.PrimalityTests;

public class MillerRabinPrimalityTest : PrimalityTestBase
{
    public MillerRabinPrimalityTest(IMathService mathService) : base(mathService) { }

    protected override double ErrorFactorPerIteration => 0.25;

    protected override bool RunSingleIteration(BigInteger n, BigInteger a)
    {
        if (MathService.GcdEuclidean(a, n) != 1)
            return false;

        BigInteger s = n - 1;
        int d = 0;
        while (s % 2 == 0)
        {
            s /= 2;
            d++;
        }

        BigInteger x = MathService.ModPow(a, s, n);
        if (x == 1 || x == n - 1)
            return true;

        for (int r = 1; r < d; r++)
        {
            x = MathService.ModPow(x, 2, n);
            if (x == n - 1)
                return true;
            if (x == 1)
                return false;
        }

        return false;
    }
}