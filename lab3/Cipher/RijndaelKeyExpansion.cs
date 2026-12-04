using lab1.Interfaces;

namespace Lab3.Cipher;

internal sealed class RijndaelKeyExpansion(int blockSize, RijndaelTables tables) : IKeyExpansion
{
    public byte[][] ExpandKey(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        RijndaelCipher.CheckSize(key.Length);
        int keyWords = key.Length / 4;
        int blockWords = blockSize / 4;
        int rounds = Math.Max(keyWords, blockWords) + 6;
        byte[] expanded = new byte[(rounds + 1) * blockSize];
        key.CopyTo(expanded, 0);
        byte[] word = new byte[4];
        byte roundConstant = 1;

        for (int i = keyWords; i < expanded.Length / 4; i++)
        {
            Array.Copy(expanded, 4 * (i - 1), word, 0, 4);
            if (i % keyWords == 0)
            {
                (word[0], word[1], word[2], word[3]) = (word[1], word[2], word[3], word[0]);
                SubstituteWord(word);
                word[0] ^= roundConstant;
                roundConstant = tables.Field.Multiply(roundConstant, 2, tables.Modulus);
            }
            else if (keyWords == 8 && i % keyWords == 4)
            {
                SubstituteWord(word);
            }

            for (int j = 0; j < 4; j++)
                expanded[4 * i + j] = tables.Field.Add(expanded[4 * (i - keyWords) + j], word[j]);
        }
        return expanded.Chunk(blockSize).ToArray();
    }

    private void SubstituteWord(byte[] word)
    {
        for (int j = 0; j < word.Length; j++)
            word[j] = tables.SBox.Value[word[j]];
    }
}
