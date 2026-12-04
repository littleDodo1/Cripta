using System.Numerics;

namespace lab2.MathService;

public interface IMathService
{
    // 1. Символ Лежандра (a/p)
    int LegendreSymbol(BigInteger a, BigInteger p);

    // 2. Символ Якоби (a/n)
    int JacobiSymbol(BigInteger a, BigInteger n);

    // 3. НОД: Классический алгоритм Евклида
    BigInteger GcdEuclidean(BigInteger a, BigInteger b);

    // 4. НОД и соотношение Безу: Расширенный алгоритм Евклида (a*x + b*y = gcd)
    (BigInteger Gcd, BigInteger X, BigInteger Y) ExtendedEuclidean(BigInteger a, BigInteger b);

    // 5. НОД: Бинарный алгоритм Евклида
    BigInteger GcdBinary(BigInteger a, BigInteger b);

    // 6. Быстрое возведение в степень по модулю (a^e mod m)
    BigInteger ModPow(BigInteger baseVal, BigInteger exponent, BigInteger modulus);

    // 7. Функция Эйлера φ(n) тремя способами:
    BigInteger EulerTotientByDefinition(BigInteger n);      // Способ 1: через сумму единиц
    BigInteger EulerTotientByFactorization(BigInteger n);   // Способ 2: через каноническое разложение
    BigInteger EulerTotientByDft(BigInteger n);             // Способ 3: через ДПФ (тригонометрическая сумма)

    // 8. Функция Кармайкла λ(n) через каноническое разложение
    BigInteger CarmichaelFunction(BigInteger n);
}