using System.Numerics;

namespace lab2.PrimalityTests;

public interface IPrimalityTest
{
    bool IsPrime(BigInteger n, double minProbability);
}