using System.Numerics;

namespace Lab3.Field;

public sealed class GaloisField
{
    // Модуль всегда имеет степень 8. В byte хранятся младшие коэффициенты,
    // старший x^8 подразумевается: 0x1B задаёт x^8 + x^4 + x^3 + x + 1.
    private static readonly bool[] Irreducible = BuildModulusTable();

    public byte Add(byte a, byte b) => (byte)(a ^ b);

    public bool IsIrreducible(byte modulus) => Irreducible[modulus];

    public byte[] GetIrreducibleModuli() =>
        Enumerable.Range(0, 256).Select(i => (byte)i).Where(IsIrreducible).ToArray();

    public IReadOnlyList<BigInteger> Factor(BigInteger polynomial) =>
        BinaryPolynomial.Factor(polynomial);

    public byte Multiply(byte a, byte b, byte modulus)
    {
        ValidateModulus(modulus);
        byte product = 0;
        while (b != 0)
        {
            if ((b & 1) != 0) product ^= a;
            bool overflow = (a & 0x80) != 0;
            a = (byte)(a << 1);
            if (overflow) a ^= modulus;
            b >>= 1;
        }
        return product;
    }

    public byte Inverse(byte value, byte modulus)
    {
        ValidateModulus(modulus);
        if (value == 0) throw new DivideByZeroException("У нуля нет обратного элемента.");
        // Ненулевые элементы образуют группу порядка 255: a^(-1) = a^254.
        byte result = 1;
        for (int exponent = 254; exponent > 0; exponent >>= 1)
        {
            if ((exponent & 1) != 0) result = Multiply(result, value, modulus);
            value = Multiply(value, value, modulus);
        }
        return result;
    }

    public void ValidateModulus(byte modulus)
    {
        if (!IsIrreducible(modulus))
            throw new ArgumentException($"Полином 0x{0x100 | modulus:X3} приводим.", nameof(modulus));
    }

    private static bool[] BuildModulusTable()
    {
        var table = new bool[256];
        for (int low = 0; low < table.Length; low++)
        {
            table[low] = true;
            // У приводимого полинома степени 8 есть делитель степени от 1 до 4.
            for (int divisor = 2; divisor < 32; divisor++)
            {
                if (BinaryPolynomial.Remainder(0x100 | low, divisor).IsZero)
                {
                    table[low] = false;
                    break;
                }
            }
        }
        return table;
    }
}
