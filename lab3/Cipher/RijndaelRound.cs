using lab1.Interfaces;

namespace Lab3.Cipher;

internal sealed class RijndaelRound : IBlockCipherTransform
{
    private readonly bool inverse;
    private readonly bool final;
    private readonly Lazy<byte[]> substitution;
    private readonly byte[][] mix;
    private readonly int[] shiftSource;

    public RijndaelRound(int size, RijndaelTables tables, bool inverse, bool final)
    {
        this.inverse = inverse;
        this.final = final;
        substitution = inverse ? tables.InverseSBox : tables.SBox;
        byte[] coefficients = inverse ? [14, 11, 13, 9] : [2, 3, 1, 1];
        mix = coefficients.Select(tables.ProductsBy).ToArray();

        // Состояние записано по столбцам: state[4 * столбец + строка].
        int columns = size / 4;
        int[] shifts = columns == 8 ? [0, 1, 3, 4] : [0, 1, 2, 3];
        shiftSource = new int[size];
        for (int i = 0; i < size; i++)
        {
            int row = i % 4;
            int shift = inverse ? -shifts[row] : shifts[row];
            int sourceColumn = (i / 4 + shift + columns) % columns;
            shiftSource[i] = 4 * sourceColumn + row;
        }
    }

    public byte[] TransformBlock(byte[] block, byte[] roundKey)
    {
        byte[] state = (byte[])block.Clone();
        if (inverse)
        {
            AddRoundKey(state, roundKey);
            if (!final) MixColumns(state);
            ShiftRows(state);
            SubBytes(state);
        }
        else
        {
            SubBytes(state);
            ShiftRows(state);
            if (!final) MixColumns(state);
            AddRoundKey(state, roundKey);
        }
        return state;
    }

    internal static void AddRoundKey(byte[] state, byte[] roundKey)
    {
        for (int i = 0; i < state.Length; i++)
            state[i] ^= roundKey[i];
    }

    private void SubBytes(byte[] state)
    {
        byte[] box = substitution.Value;
        for (int i = 0; i < state.Length; i++)
            state[i] = box[state[i]];
    }

    private void ShiftRows(byte[] state)
    {
        Span<byte> before = stackalloc byte[state.Length];
        state.CopyTo(before);
        for (int i = 0; i < state.Length; i++)
            state[i] = before[shiftSource[i]];
    }

    private void MixColumns(byte[] state)
    {
        // Каждая строка матрицы — циклический сдвиг предыдущей.
        for (int i = 0; i < state.Length; i += 4)
        {
            byte a = state[i], b = state[i + 1], c = state[i + 2], d = state[i + 3];
            state[i]     = MixRow(a, b, c, d);
            state[i + 1] = MixRow(b, c, d, a);
            state[i + 2] = MixRow(c, d, a, b);
            state[i + 3] = MixRow(d, a, b, c);
        }
    }

    private byte MixRow(byte a, byte b, byte c, byte d) =>
        (byte)(mix[0][a] ^ mix[1][b] ^ mix[2][c] ^ mix[3][d]);
}
