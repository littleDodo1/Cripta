using lab1.Enums;
using lab1.Interfaces;

namespace Lab3.Files;

// Один экземпляр на поток данных. Между порциями сохраняется сцепление или счётчик.
internal sealed class BlockMode(ISymmetricBlockCipher cipher, CipherMode mode, byte[] iv, ulong delta)
{
    private byte[] feedback = (byte[])iv.Clone();

    public byte[] Transform(byte[] block, bool encrypt)
    {
        switch (mode)
        {
            case CipherMode.Ecb:
                return encrypt ? cipher.EncryptBlock(block) : cipher.DecryptBlock(block);

            case CipherMode.Cbc:
            case CipherMode.Pcbc:
                byte[] result = encrypt
                    ? cipher.EncryptBlock(Xor(block, feedback))
                    : Xor(cipher.DecryptBlock(block), feedback);
                // CBC запоминает шифроблок, PCBC — XOR открытого и шифроблока.
                feedback = mode == CipherMode.Pcbc ? Xor(block, result) : (encrypt ? result : block);
                return result;

            case CipherMode.Cfb:
                byte[] transformed = Xor(block, cipher.EncryptBlock(feedback));
                feedback = encrypt ? transformed : block;
                return transformed;

            case CipherMode.Ofb:
                feedback = cipher.EncryptBlock(feedback);
                return Xor(block, feedback);

            case CipherMode.Ctr:
            case CipherMode.RandomDelta:
                byte[] gamma = cipher.EncryptBlock(feedback);
                AdvanceCounter(mode == CipherMode.Ctr ? 1UL : delta);
                return Xor(block, gamma);

            default:
                throw new ArgumentOutOfRangeException(nameof(mode));
        }
    }

    private static byte[] Xor(byte[] first, byte[] second)
    {
        byte[] result = new byte[first.Length];
        for (int i = 0; i < result.Length; i++)
            result[i] = (byte)(first[i] ^ second[i]);
        return result;
    }

    private void AdvanceCounter(ulong step)
    {
        for (int i = feedback.Length - 1; i >= 0 && step != 0; i--)
        {
            int sum = feedback[i] + (int)(step & 255);
            feedback[i] = (byte)sum;
            step = (step >> 8) + (ulong)(sum >> 8);
        }
    }
}
