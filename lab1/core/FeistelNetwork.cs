using System;
using lab1.Interfaces;

namespace lab1.Core
{

    public class FeistelNetwork : ISymmetricBlockCipher
    {
        private readonly IKeyExpansion _keyExpansion; 
        private readonly IBlockCipherTransform _roundTransform;
        private readonly int _numRounds; 
        private readonly int _blockSize; 
        private byte[][] _roundKeys;

        public int BlockSize => _blockSize;

        public FeistelNetwork(
            IKeyExpansion keyExpansion,
            IBlockCipherTransform roundTransform,
            int numRounds = 16,
            int blockSize = 8)
        {
            _keyExpansion = keyExpansion ?? throw new ArgumentNullException(nameof(keyExpansion));
            _roundTransform = roundTransform ?? throw new ArgumentNullException(nameof(roundTransform));

            if (numRounds <= 0)
                throw new ArgumentException("Количество раундов должно быть больше 0");

            if (blockSize <= 0 || blockSize % 2 != 0)
                throw new ArgumentException("Размер блока должен быть четным и больше 0");

            _numRounds = numRounds;
            _blockSize = blockSize;
        }

        public void SetKey(byte[] key)
        {
            if (key == null || key.Length == 0)
                throw new ArgumentNullException("Ключ шифрования не может быть пустым");

            _roundKeys = _keyExpansion.ExpandKey(key);

            if (_roundKeys == null || _roundKeys.Length < _numRounds)
            {
                throw new InvalidOperationException($"Процедура расширения ключа должна вернуть минимум {_numRounds} раундовых ключей.");
            }
        }

        public byte[] EncryptBlock(byte[] block)
        {
            ValidateBlock(block);
            EnsureKeySet();

            int halfSize = _blockSize / 2;
            byte[] L = new byte[halfSize]; 
            byte[] R = new byte[halfSize];

            Array.Copy(block, 0, L, 0, halfSize);
            Array.Copy(block, halfSize, R, 0, halfSize);

            for (int i = 0; i < _numRounds; i++)
            {
                
                byte[] fResult = _roundTransform.TransformBlock(R, _roundKeys[i]);
                
                byte[] nextR = XorBlocks(L, fResult);

                L = R;
                R = nextR;
            }

            byte[] result = new byte[_blockSize];
            Array.Copy(R, 0, result, 0, halfSize);
            Array.Copy(L, 0, result, halfSize, halfSize);

            return result;
        }

        public byte[] DecryptBlock(byte[] block)
        {
            ValidateBlock(block);
            EnsureKeySet();

            int halfSize = _blockSize / 2;
            byte[] L = new byte[halfSize];
            byte[] R = new byte[halfSize];

            Array.Copy(block, 0, L, 0, halfSize);
            Array.Copy(block, halfSize, R, 0, halfSize);

            for (int i = _numRounds - 1; i >= 0; i--)
            {
                byte[] fResult = _roundTransform.TransformBlock(R, _roundKeys[i]);
                
                byte[] nextR = XorBlocks(L, fResult);

                L = R;
                R = nextR;
            }

            byte[] result = new byte[_blockSize];
            Array.Copy(R, 0, result, 0, halfSize);
            Array.Copy(L, 0, result, halfSize, halfSize);

            return result;
        }

        private void ValidateBlock(byte[] block)
        {
            if (block == null)
                throw new ArgumentNullException(nameof(block));

            if (block.Length != _blockSize)
            {
                throw new ArgumentException(
                    $"Размер блока должен быть ровно {_blockSize} байт(а), получено: {block.Length}.", 
                    nameof(block));
            }
        }

        private void EnsureKeySet()
        {
            if (_roundKeys == null)
            {
                throw new InvalidOperationException(
                    "Перед вызовом шифрования/дешифрования необходимо установить ключ методом SetKey().");
            }
        }

        private static byte[] XorBlocks(byte[] a, byte[] b)
        {
            if (a.Length != b.Length)
            {
                throw new ArgumentException("Размеры полублоков для операции XOR должны совпадать.");
            }

            byte[] result = new byte[a.Length];
            for (int i = 0; i < a.Length; i++)
            {
                result[i] = (byte)(a[i] ^ b[i]);
            }
            return result;
        }
    }
}