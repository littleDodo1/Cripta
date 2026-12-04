using System;
using lab1.Core;
using lab1.Interfaces;

namespace lab1.Ciphers.DEAL
{
    public class DealCipher : ISymmetricBlockCipher
    {
        private FeistelNetwork _feistelNetwork;
        private int _numRounds = 6;

        public int BlockSize => 16;

        public DealCipher()
        {
            InitFeistelNetwork(6);
        }

        public void SetKey(byte[] key)
        {
            if (key == null)
                throw new ArgumentNullException(nameof(key));

            if (key.Length == 16 || key.Length == 24)
            {
                _numRounds = 6;
            }
            else if (key.Length == 32)
            {
                _numRounds = 8;
            }
            else
            {
                throw new ArgumentException("Длина ключа DEAL должна составлять 128, 192 или 256 бит (16, 24 или 32 байт).", nameof(key));
            }

            InitFeistelNetwork(_numRounds);
            _feistelNetwork.SetKey(key);
        }

        public byte[] EncryptBlock(byte[] block)
        {
            if (_feistelNetwork == null)
                throw new InvalidOperationException("Перед шифрованием необходимо установить ключ вызовом.");

            return _feistelNetwork.EncryptBlock(block);
        }

        public byte[] DecryptBlock(byte[] block)
        {
            if (_feistelNetwork == null)
                throw new InvalidOperationException("Перед дешифрованием необходимо установить ключ вызовом.");

            return _feistelNetwork.DecryptBlock(block);
        }

        private void InitFeistelNetwork(int numRounds)
        {
            _feistelNetwork = new FeistelNetwork(
                keyExpansion: new DealKeyExpansion(),
                roundTransform: new DealBlockTransform(),
                numRounds: numRounds,
                blockSize: 16
            );
        }
    }
}
