using System;
using lab1.Ciphers.DES;
using lab1.Interfaces;

namespace lab1.Ciphers.DEAL
{
    public class DealBlockTransform : IBlockCipherTransform
    {
        public byte[] TransformBlock(byte[] block, byte[] roundKey)
        {
            if (block == null || block.Length != 8)
                throw new ArgumentException("Входной полублок для функции F DEAL должен быть размером 8 байт (64 бита).", nameof(block));

            if (roundKey == null || roundKey.Length != 8)
                throw new ArgumentException("Раундовый ключ для функции F DEAL должен быть размером 8 байт (64 бита).", nameof(roundKey));

            var des = new DesCipher();
            des.SetKey(roundKey);
            return des.EncryptBlock(block);
        }
    }
}
