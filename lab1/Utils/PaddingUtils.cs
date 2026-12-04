using System;
using lab1.Enums;

namespace lab1.Utils
{
    public static class PaddingUtils
    {
        private static readonly Random _rng = new Random();

        public static byte[] AddPadding(byte[] input, int blockSize, PaddingMode mode)
        {
            int remainder = input.Length % blockSize;
            int paddingLength = blockSize - remainder;

            if (remainder == 0 && mode == PaddingMode.Zeros)
            {
                return input;
            }

            byte[] padded = new byte[input.Length + paddingLength];
            Array.Copy(input, 0, padded, 0, input.Length);

            switch (mode)
            {
                case PaddingMode.Zeros:
                        break;
                    
                case PaddingMode.AnsiX923:
                    padded[padded.Length - 1] = (byte)paddingLength;
                    break;

                case PaddingMode.Pkcs7:
                    for (int i = input.Length; i < padded.Length; i++)
                    {
                        padded[i] = (byte)paddingLength;
                    }
                    break;

                case PaddingMode.Iso10126:
                    byte[] randomBytes = new byte[paddingLength - 1];
                    
                    _rng.NextBytes(randomBytes);
                    
                    Array.Copy(randomBytes, 0, padded, input.Length, randomBytes.Length);
                    padded[padded.Length - 1] = (byte)paddingLength;
                    break; 
            }

            return padded;
        }

        public static byte[] RemovePadding(byte[] input, int blockSize, PaddingMode mode)
        {
            if (input == null || input.Length == 0) return Array.Empty<byte>();
            
            int paddingLength = 0;

            switch (mode)
            {
                case PaddingMode.Zeros:
                {
                    int lastNonZeroIndex = input.Length - 1;

                    while (lastNonZeroIndex >= 0 && input[lastNonZeroIndex] == 0)
                    {
                        lastNonZeroIndex--;
                    }

                    int unpaddedLength = lastNonZeroIndex + 1;
                    byte[] result = new byte[unpaddedLength];
                    Array.Copy(input, 0, result, 0, unpaddedLength);

                    return result;
                }

                case PaddingMode.AnsiX923:
                case PaddingMode.Pkcs7:
                case PaddingMode.Iso10126:
                    paddingLength = input[input.Length - 1]; 
                    
                    if (paddingLength <= 0 || paddingLength > blockSize || paddingLength > input.Length) 
                    {
                        throw new InvalidOperationException("Некорректная набивка блока.");
                    }
                    
                    break;
            }

            int finalLength = input.Length - paddingLength;
            byte[] reuslt = new byte[finalLength];
            Array.Copy(input, 0, reuslt, 0, finalLength);

            return reuslt;
        }
    }
}