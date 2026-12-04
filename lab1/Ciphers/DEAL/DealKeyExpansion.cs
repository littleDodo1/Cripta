using System;
using lab1.Ciphers.DES;
using lab1.Interfaces;

namespace lab1.Ciphers.DEAL
{
    public class DealKeyExpansion : IKeyExpansion
    {
        private static readonly byte[] FixedDesKey = new byte[] 
        { 
            0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF 
        };

        private static readonly byte[][] RoundConstants = new byte[][]
        {
            new byte[] { 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 },
            new byte[] { 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 },
            new byte[] { 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 },
            new byte[] { 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 },
            new byte[] { 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 },
            new byte[] { 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 },
            new byte[] { 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 },
            new byte[] { 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 }
        };

        public byte[][] ExpandKey(byte[] key)
        {
            if (key == null)
                throw new ArgumentNullException(nameof(key));

            int numSubKeys = key.Length / 8; // Количество 64-битных субблоков мастер-ключа
            int numRounds;

            if (key.Length == 16 || key.Length == 24)
            {
                numRounds = 6;
            }
            else if (key.Length == 32)
            {
                numRounds = 8;
            }
            else
            {
                throw new ArgumentException(
                    $"Длина ключа DEAL должна быть 128, 192 или 256 бит (16, 24 или 32 байт). Получено: {key.Length} байт", 
                    nameof(key));
            }

            byte[][] masterSubKeys = new byte[numSubKeys][];

            for (int i = 0; i < numSubKeys; i++)
            {
                masterSubKeys[i] = new byte[8];
                Array.Copy(key, i * 8, masterSubKeys[i], 0, 8);
            }

            var fixedDes = new DesCipher();
            fixedDes.SetKey(FixedDesKey);

            byte[][] roundKeys = new byte[numRounds][];
            byte[] prevKey = new byte[8];

            for (int r = 0; r < numRounds; r++)
            {
                byte[] kSub = masterSubKeys[r % numSubKeys];
                byte[] valToEncrypt = (byte[])kSub.Clone();

                if (r >= numSubKeys)
                {
                    byte[] cConst = RoundConstants[(r - numSubKeys) % RoundConstants.Length];
                    XorInPlace(valToEncrypt, cConst);
                }

                XorInPlace(valToEncrypt, prevKey);

                roundKeys[r] = fixedDes.EncryptBlock(valToEncrypt);
                prevKey = roundKeys[r];
            }

            return roundKeys;
        }

        private static void XorInPlace(byte[] target, byte[] source)
        {
            for (int i = 0; i < target.Length; i++)
            {
                target[i] ^= source[i];
            }
        }
    }
}
