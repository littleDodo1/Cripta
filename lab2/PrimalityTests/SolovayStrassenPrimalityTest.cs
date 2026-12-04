using System.Numerics;
using lab2.MathService;

namespace lab2.PrimalityTests;

public class SolovayStrassenPrimalityTest : PrimalityTestBase
{
    public SolovayStrassenPrimalityTest(IMathService mathService) : base(mathService) { }

    protected override bool RunSingleIteration(BigInteger n, BigInteger a)
    {
        if (MathService.GcdEuclidean(a, n) != 1)
            return false;

        BigInteger eulerPart = MathService.ModPow(a, (n - 1) / 2, n);
        int jacobi = MathService.JacobiSymbol(a, n);

        if (jacobi == 0)
            return false;

        BigInteger jacobiModN = jacobi == -1 ? n - 1 : 1;

        return eulerPart == jacobiModN;
    }
}