using System.Collections.Generic;
using System.Numerics;

namespace lab2.Rsa.Models;

public record ConvergentFraction(BigInteger Numerator, BigInteger Denominator)
{
    public override string ToString() => $"{Numerator} / {Denominator}";
}

public record WienerAttackResult(
    bool IsSuccessful,
    BigInteger? FoundD,
    BigInteger? FoundPhi,
    IReadOnlyList<ConvergentFraction> Convergents
);