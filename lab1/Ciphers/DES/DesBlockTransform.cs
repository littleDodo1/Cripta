using System;
using lab1.Interfaces;
using lab1.Utils;

namespace lab1.Ciphers.DES
{
    public class DesBlockTransform : IBlockCipherTransform
    {
        public byte[] TransformBlock(byte[] block, byte[] roundKey)
        {
            if (block == null || block.Length != 4)
                throw new ArgumentException("Входной полублок для функции F должен быть размером 4 байта");

            if (roundKey == null || roundKey.Length != 6)
                throw new ArgumentException("Раундовый ключ должен быть размером 6 байт");

            byte[] eExpanded = BitUtils.PermuteBits(block, DesConstants.E);

            byte[] xorResult = new byte[6];
            for (int i = 0; i < 6; i++)
            {
                xorResult[i] = (byte)(eExpanded[i] ^ roundKey[i]);
            }

            byte[] sResult = SubstituteSBoxes(xorResult);

            return BitUtils.PermuteBits(sResult, DesConstants.P);
        }

        private static byte[] SubstituteSBoxes(byte[] input48)
        {
            byte[] result32 = new byte[4];

            for (int i = 0; i < 8; i++)
            {
                int bitStart = i * 6;
                int bVal = 0;

                for (int j = 0; j < 6; j++)
                {
                    int bitIdx = bitStart + j;
                    int bit = (input48[bitIdx / 8] >> (7 - (bitIdx % 8))) & 1;
                    if (bit == 1)
                    {
                        bVal |= (1 << (5 - j));
                    }
                }

                int row = ((bVal >> 5) & 1) * 2 + (bVal & 1);
                int col = (bVal >> 1) & 0x0F;

                int val = DesConstants.S_BOXES[i][row][col];

                int outBitStart = i * 4;
                for (int j = 0; j < 4; j++)
                {
                    int valBit = (val >> (3 - j)) & 1;
                    if (valBit == 1)
                    {
                        int outIdx = outBitStart + j;
                        result32[outIdx / 8] |= (byte)(1 << (7 - (outIdx % 8)));
                    }
                }
            }

            return result32;
        }
    }
}
