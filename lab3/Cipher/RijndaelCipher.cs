using lab1.Interfaces;

namespace Lab3.Cipher;

public sealed class RijndaelCipher : ISymmetricBlockCipher
{
    public int BlockSize { get; }
    private readonly IKeyExpansion expansion;
    private readonly IBlockCipherTransform forward, forwardFinal, backward, backwardFinal;
    private byte[][]? roundKeys;

    public RijndaelCipher(int blockSize, byte modulus = 0x1B)
    {
        CheckSize(blockSize);
        BlockSize = blockSize;
        var tables = new RijndaelTables(modulus);
        expansion = new RijndaelKeyExpansion(blockSize, tables);
        forward = new RijndaelRound(blockSize, tables, inverse: false, final: false);
        forwardFinal = new RijndaelRound(blockSize, tables, inverse: false, final: true);
        backward = new RijndaelRound(blockSize, tables, inverse: true, final: false);
        backwardFinal = new RijndaelRound(blockSize, tables, inverse: true, final: true);
    }

    internal static void CheckSize(int bytes)
    {
        if (bytes is not (16 or 24 or 32))
            throw new ArgumentOutOfRangeException(nameof(bytes), "Допустимые размеры: 16, 24 или 32 байта.");
    }

    public void SetKey(byte[] key) => roundKeys = expansion.ExpandKey(key);

    public byte[] EncryptBlock(byte[] block)
    {
        byte[][] keys = KeysFor(block);
        byte[] state = (byte[])block.Clone();
        RijndaelRound.AddRoundKey(state, keys[0]);
        for (int i = 1; i < keys.Length - 1; i++)
            state = forward.TransformBlock(state, keys[i]);
        return forwardFinal.TransformBlock(state, keys[^1]);
    }

    public byte[] DecryptBlock(byte[] block)
    {
        byte[][] keys = KeysFor(block);
        byte[] state = backwardFinal.TransformBlock(block, keys[^1]);
        for (int i = keys.Length - 2; i > 0; i--)
            state = backward.TransformBlock(state, keys[i]);
        RijndaelRound.AddRoundKey(state, keys[0]);
        return state;
    }

    private byte[][] KeysFor(byte[] block)
    {
        ArgumentNullException.ThrowIfNull(block);
        if (block.Length != BlockSize) throw new ArgumentException("Неверная длина блока.", nameof(block));
        return roundKeys ?? throw new InvalidOperationException("Сначала задайте ключ методом SetKey.");
    }
}
