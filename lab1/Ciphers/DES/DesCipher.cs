using System;
using lab1.Core;
using lab1.Interfaces;
using lab1.Utils;

namespace lab1.Ciphers.DES
{
    public class DesCipher : ISymmetricBlockCipher
    {
        private readonly FeistelNetwork _feistelNetwork;

        public int BlockSize => 8;

        public DesCipher()
        {
            _feistelNetwork = new FeistelNetwork(
                keyExpansion: new DesKeyExpansion(),
                roundTransform: new DesBlockTransform(),
                numRounds: 16,
                blockSize: 8
            );
        }

        public void SetKey(byte[] key)
        {
            _feistelNetwork.SetKey(key);
        }

        public byte[] EncryptBlock(byte[] block)
        {
            if (block == null || block.Length != 8)
                throw new ArgumentException("Размер блока DES должен быть ровно 8 байт");

            
            byte[] ipBlock = BitUtils.PermuteBits(block, DesConstants.IP);

            byte[] fnResult = _feistelNetwork.EncryptBlock(ipBlock);

            return BitUtils.PermuteBits(fnResult, DesConstants.IP_INV);
        }

        public byte[] DecryptBlock(byte[] block)
        {
            if (block == null || block.Length != 8)
                throw new ArgumentException("Размер зашифрованного блока DES должен быть ровно 8 байт");

            byte[] ipBlock = BitUtils.PermuteBits(block, DesConstants.IP);

            byte[] fnResult = _feistelNetwork.DecryptBlock(ipBlock);

            return BitUtils.PermuteBits(fnResult, DesConstants.IP_INV);
        }
    }
}
