using System;
using lab1.Interfaces;
using lab1.Utils;

namespace lab1.Ciphers.DES
{
    public class DesKeyExpansion : IKeyExpansion
    {
        public byte[][] ExpandKey(byte[] key)
        {
            if (key == null || key.Length != 8)
                throw new ArgumentException("Ключ DES должен иметь размер ровно 8 байт (64 бита).");

            byte[] cBytes = BitUtils.PermuteBits(key, DesConstants.PC1_C);
            byte[] dBytes = BitUtils.PermuteBits(key, DesConstants.PC1_D);

            uint c = Extract28Bits(cBytes);
            uint d = Extract28Bits(dBytes);

            byte[][] roundKeys = new byte[16][];

            for (int i = 0; i < 16; i++)
            {
                int shift = DesConstants.SHIFTS[i];
                c = CircularShiftLeft28(c, shift);
                d = CircularShiftLeft28(d, shift);

                byte[] cd56 = Pack56Bits(c, d);

                roundKeys[i] = BitUtils.PermuteBits(cd56, DesConstants.PC2);
            }

            return roundKeys;
        }

        private static uint Extract28Bits(byte[] bytes)
        {
            uint val = 0;
            for (int i = 0; i < 28; i++)
            {
                int byteIdx = i / 8;
                int bitOffset = i % 8;

                if (((bytes[byteIdx] >> (7 - bitOffset)) & 1) == 1)
                {
                    val |= (1U << (27 - i));
                }
            }
            return val;
        }

        private static uint CircularShiftLeft28(uint val, int shift)
        {
            return ((val << shift) & 0x0FFFFFFF) | (val >> (28 - shift));
        }

        private static byte[] Pack56Bits(uint c, uint d)
        {
            byte[] result = new byte[7];

            for (int i = 0; i < 28; i++)
            {
                if (((c >> (27 - i)) & 1) == 1)
                {
                    result[i / 8] |= (byte)(1 << (7 - (i % 8)));
                }
            }

            for (int i = 0; i < 28; i++)
            {
                int idx = 28 + i;
                if (((d >> (27 - i)) & 1) == 1)
                {
                    result[idx / 8] |= (byte)(1 << (7 - (idx % 8)));
                }
            }

            return result;
        }
    }
}
