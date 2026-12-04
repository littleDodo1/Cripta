using Lab3.Field;

namespace Lab3.Cipher;

internal sealed class RijndaelTables
{
    public GaloisField Field { get; } = new();
    public byte Modulus { get; }
    public Lazy<byte[]> SBox { get; }
    public Lazy<byte[]> InverseSBox { get; }
    private readonly Dictionary<byte, byte[]> products = new();

    public RijndaelTables(byte modulus)
    {
        Field.ValidateModulus(modulus);
        Modulus = modulus;
        SBox = new Lazy<byte[]>(() => BuildSBox(inverse: false));
        InverseSBox = new Lazy<byte[]>(() => BuildSBox(inverse: true));

        foreach (byte coefficient in new byte[] { 1, 2, 3, 9, 11, 13, 14 })
        {
            var row = new byte[256];
            for (int i = 0; i < row.Length; i++)
                row[i] = Field.Multiply((byte)i, coefficient, modulus);
            products.Add(coefficient, row);
        }
    }

    public byte[] ProductsBy(byte coefficient) => products[coefficient];

    private byte[] BuildSBox(bool inverse)
    {
        var box = new byte[256];
        for (int i = 0; i < box.Length; i++)
        {
            byte x = (byte)i;
            if (inverse)
            {
                // Сначала обратная аффинная подстановка, затем обращение в поле.
                byte y = (byte)(Rotate(x, 1) ^ Rotate(x, 3) ^ Rotate(x, 6) ^ 0x05);
                box[i] = InvertOrZero(y);
            }
            else
            {
                byte y = InvertOrZero(x);
                box[i] = (byte)(y ^ Rotate(y, 1) ^ Rotate(y, 2) ^ Rotate(y, 3) ^ Rotate(y, 4) ^ 0x63);
            }
        }
        return box;
    }

    private byte InvertOrZero(byte value) => value == 0 ? (byte)0 : Field.Inverse(value, Modulus);
    private static byte Rotate(byte value, int bits) => (byte)((value << bits) | (value >> (8 - bits)));
}
