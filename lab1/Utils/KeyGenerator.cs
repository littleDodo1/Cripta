using System;

namespace lab1.Utils
{

    public static class KeyGenerator
    {
        private static readonly Random _rng = new Random();

        public static byte[] GenerateIV(int lengthBytes)
        {
            byte[] iv = new byte[lengthBytes];
            _rng.NextBytes(iv);
            return iv;
        }

        public static byte[] GenerateDesKey()
        {
            byte[] key = new byte[8];
            _rng.NextBytes(key);
            SetDesOddParity(key);
            return key;
        }

        public static byte[] GenerateDealKey(int keySizeBytes)
        {
            if (keySizeBytes != 16 && keySizeBytes != 24 && keySizeBytes != 32)
            {
                throw new ArgumentException("Размер ключа DEAL должен быть 16, 24 или 32 байта (128, 192 или 256 бит).");
            }

            byte[] key = new byte[keySizeBytes];
            _rng.NextBytes(key);
            SetDesOddParity(key);
            return key;
        }
        
        public static void SetDesOddParity(byte[] key)
        {
            for (int i = 0; i < key.Length; i++)
            {
                byte b = key[i];

                int onesCount = 0;
                for (int j = 1; j < 8; j++)
                {
                    if (((b >> j) & 1) == 1)
                    {
                        onesCount++;
                    }
                }

                if (onesCount % 2 == 0)
                {
                    key[i] = (byte)((b & 254) | 1); 
                }
                else
                {
                    key[i] = (byte)(b & 254);
                }
            }
        }
    }
}