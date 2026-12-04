using lab1.Enums;

namespace lab1.Utils
{
    public static class BitUtils
    {
        private static int GetBit(
            byte[] data,
            int bitIndex,
            BitDirection direction,
            BitIndexingBase indexingBase
        )
        {
            int ZBIndex = (indexingBase == BitIndexingBase.OneBased)
                ? bitIndex - 1 
                : bitIndex;
            
            int byteIndex = ZBIndex / 8;
            int bitInByte = ZBIndex % 8;

            int bitOffset = (direction == BitDirection.LsbFirst)
                ? bitInByte
                : 7 - bitInByte;
            
            return (data[byteIndex] >> bitOffset) & 1;
        }

        private static void SetBit(
            byte[] data,
            int bitIndex,
            int bitValue,
            BitDirection direction,
            BitIndexingBase indexingBase
        )
        {
            if (bitValue == 0) return;

            int ZBIndex = (indexingBase == BitIndexingBase.OneBased)
                ? bitIndex - 1
                : bitIndex;

            int byteIndex = ZBIndex / 8;
            int bitInByte = ZBIndex % 8;

            int bitOffset = (direction == BitDirection.LsbFirst)
                ? bitInByte
                : 7 - bitInByte;

            data[byteIndex] |= (byte)(1 << bitOffset);    
        }

        public static byte[] PermuteBits(
            byte[] input,
            int[] pBox,
            BitDirection direction = BitDirection.MsbFirst,
            BitIndexingBase indexingBase = BitIndexingBase.OneBased
        )
        {
            int outByteCount = (pBox.Length + 7) / 8;
            byte[] result = new byte[outByteCount];

            for (int i = 0; i < pBox.Length; i++)
            {
                int srcBitIndex = pBox[i];
                int val = GetBit(input, srcBitIndex, direction, indexingBase);

                if (val == 1)
                {
                    int dstBitIndex = (indexingBase == BitIndexingBase.OneBased) ? i + 1 : i;
                    SetBit(result, dstBitIndex, val, direction, indexingBase);
                }
            }

            return result;
        }
    }    
}
