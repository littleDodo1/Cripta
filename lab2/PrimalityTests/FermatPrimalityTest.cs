using System.Numerics;
using lab2.MathService;

namespace lab2.PrimalityTests;

public class FermatPrimalityTest : PrimalityTestBase
{
    public FermatPrimalityTest(IMathService mathService) : base(mathService) { }

    protected override bool RunSingleIteration(BigInteger n, BigInteger a)
    {
        if (MathService.GcdEuclidean(a, n) != 1)
            return false;

        return MathService.ModPow(a, n - 1, n) == 1;
    }
}