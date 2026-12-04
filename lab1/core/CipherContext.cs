using System;
using System.IO; 
using System.Threading.Tasks; 
using lab1.Enums; 
using lab1.Interfaces; 
using lab1.Utils; 

namespace lab1.Core 
{

    public class CipherContext 
    {
        private readonly ISymmetricBlockCipher _cipher; 
        private readonly CipherMode _cipherMode; 
        private readonly PaddingMode _paddingMode; 
        private readonly byte[] _iv;
        private readonly ulong _delta = 1;

        public CipherContext( 
            ISymmetricBlockCipher cipher, 
            byte[] key, 
            CipherMode cipherMode, 
            PaddingMode paddingMode, 
            byte[]? iv = null, 
            params object[] extraParams) 
        {
            _cipher = cipher ?? throw new ArgumentNullException(nameof(cipher)); 
            if (key == null || key.Length == 0) 
            {
                throw new ArgumentException("Ключ пуст");
            }

            _cipherMode = cipherMode; 
            _paddingMode = paddingMode; 

            _cipher.SetKey(key);

            _iv = new byte[_cipher.BlockSize]; 
            if (iv != null) 
            {
                Array.Copy(iv, _iv, Math.Min(iv.Length, _cipher.BlockSize));
            }

            if (extraParams != null && extraParams.Length > 0) 
            {
                foreach (var param in extraParams) 
                {
                    if (param is ulong d) _delta = d; 
                    else if (param is int dInt) _delta = (ulong)dInt; 
                    else if (param is long dLong) _delta = (ulong)dLong; 
                }
            }
        }

        public void Encrypt(byte[] input, out byte[] output) 
        {
            if (input == null) throw new ArgumentNullException(nameof(input)); 
            output = EncryptInternal(input); 
        }

        public void Decrypt(byte[] input, out byte[] output) 
        {
            if (input == null) throw new ArgumentNullException(nameof(input)); 
            output = DecryptInternal(input);
        }

        public void Encrypt(string inputFilePath, string outputFilePath) 
        {
            byte[] inputData = File.ReadAllBytes(inputFilePath); 
            Encrypt(inputData, out byte[] encryptedData); 
            File.WriteAllBytes(outputFilePath, encryptedData); 
        }

        public void Decrypt(string inputFilePath, string outputFilePath)
        {
            byte[] inputData = File.ReadAllBytes(inputFilePath); 
            Decrypt(inputData, out byte[] decryptedData); 
            File.WriteAllBytes(outputFilePath, decryptedData);
        }

        public Task<byte[]> EncryptAsync(byte[] input) 
        {
            if (input == null) throw new ArgumentNullException(nameof(input)); 
            return Task.Run(() => EncryptInternal(input)); 
        }

        public Task<byte[]> DecryptAsync(byte[] input) 
        {
            if (input == null) throw new ArgumentNullException(nameof(input)); 
            return Task.Run(() => DecryptInternal(input));
        }

        public async Task EncryptAsync(string inputFilePath, string outputFilePath)
        {
            byte[] inputData = await File.ReadAllBytesAsync(inputFilePath);
            byte[] encryptedData = await Task.Run(() => EncryptInternal(inputData)); 
            await File.WriteAllBytesAsync(outputFilePath, encryptedData);
        }

        public async Task DecryptAsync(string inputFilePath, string outputFilePath)
        {
            byte[] inputData = await File.ReadAllBytesAsync(inputFilePath);
            byte[] decryptedData = await Task.Run(() => DecryptInternal(inputData));
            await File.WriteAllBytesAsync(outputFilePath, decryptedData);
        }

        private byte[] EncryptInternal(byte[] data) 
        {
            byte[] paddedData = PaddingUtils.AddPadding(data, _cipher.BlockSize, _paddingMode);
            int blockSize = _cipher.BlockSize; 
            int blockCount = paddedData.Length / blockSize; 
            byte[] result = new byte[paddedData.Length]; 


            if (_cipherMode == CipherMode.Ecb || _cipherMode == CipherMode.Ctr || _cipherMode == CipherMode.RandomDelta) 
            {
                Parallel.For(0, blockCount, i => 
                {
                    byte[] block = new byte[blockSize]; 
                    Array.Copy(paddedData, i * blockSize, block, 0, blockSize);
                    byte[] processed = new byte[blockSize]; 

                    if (_cipherMode == CipherMode.Ecb)
                    {
                        processed = _cipher.EncryptBlock(block);
                    }
                    else if (_cipherMode == CipherMode.Ctr) 
                    {
                        byte[] counterBlock = GetCounterBlock(_iv, (ulong)i);
                        byte[] gamma = _cipher.EncryptBlock(counterBlock); 
                        processed = XorBlocksCopy(block, gamma);
                    }
                    else if (_cipherMode == CipherMode.RandomDelta)
                    {
                        byte[] rdCounterBlock = GetCounterBlock(_iv, (ulong)i * _delta);
                        byte[] gamma = _cipher.EncryptBlock(rdCounterBlock); 
                        processed = XorBlocksCopy(block, gamma);
                    }

                    Array.Copy(processed, 0, result, i * blockSize, blockSize);
                });

                return result; 
            }

            byte[] prevCipher = (byte[])_iv.Clone(); 
            byte[] prevPlain = new byte[blockSize]; 
            byte[] ofbGamma = (byte[])_iv.Clone();

            for (int i = 0; i < blockCount; i++) 
            {
                byte[] currentBlock = new byte[blockSize]; 
                Array.Copy(paddedData, i * blockSize, currentBlock, 0, blockSize); 
                byte[] processedBlock = new byte[blockSize];

                switch (_cipherMode) 
                {
                    case CipherMode.Cbc: 
                        XorBlocksInPlace(currentBlock, prevCipher); 
                        processedBlock = _cipher.EncryptBlock(currentBlock); 
                        Array.Copy(processedBlock, prevCipher, blockSize); 
                        break;

                    case CipherMode.Pcbc: 
                        byte[] tempPlain = (byte[])currentBlock.Clone(); 
                        XorBlocksInPlace(currentBlock, prevPlain); 
                        XorBlocksInPlace(currentBlock, prevCipher); 
                        processedBlock = _cipher.EncryptBlock(currentBlock); 
                        Array.Copy(tempPlain, prevPlain, blockSize); 
                        Array.Copy(processedBlock, prevCipher, blockSize);
                        break;

                    case CipherMode.Cfb: 
                        byte[] cfbEncrypted = _cipher.EncryptBlock(prevCipher); 
                        processedBlock = XorBlocksCopy(currentBlock, cfbEncrypted);
                        Array.Copy(processedBlock, prevCipher, blockSize);
                        break;

                    case CipherMode.Ofb: 
                        ofbGamma = _cipher.EncryptBlock(ofbGamma); 
                        processedBlock = XorBlocksCopy(currentBlock, ofbGamma);
                        break;
                }

                Array.Copy(processedBlock, 0, result, i * blockSize, blockSize); 
            }

            return result;
        }

        private byte[] DecryptInternal(byte[] data)
        {
            int blockSize = _cipher.BlockSize; 
            if (data.Length % blockSize != 0) 
            {
                throw new ArgumentException("Длина входных данных для расшифрования должна быть кратна размеру блока");
            }

            int blockCount = data.Length / blockSize;
            byte[] resultPadded = new byte[data.Length];

            if (_cipherMode == CipherMode.Ecb || _cipherMode == CipherMode.Ctr ||
                _cipherMode == CipherMode.RandomDelta || _cipherMode == CipherMode.Cbc) 
            {
                Parallel.For(0, blockCount, i => 
                {
                    byte[] block = new byte[blockSize]; 
                    Array.Copy(data, i * blockSize, block, 0, blockSize); 
                    byte[] processed = new byte[blockSize];

                    if (_cipherMode == CipherMode.Ecb) 
                    {
                        processed = _cipher.DecryptBlock(block);
                    }
                    else if (_cipherMode == CipherMode.Cbc) 
                    {
                        byte[] decrypted = _cipher.DecryptBlock(block); 
                        byte[] prevC = new byte[blockSize];

                        if (i == 0) 
                        {
                            Array.Copy(_iv, prevC, blockSize); 
                        }
                        else 
                        {
                            Array.Copy(data, (i - 1) * blockSize, prevC, 0, blockSize); 
                        }

                        processed = XorBlocksCopy(decrypted, prevC);
                    }
                    else if (_cipherMode == CipherMode.Ctr) 
                    {
                        byte[] counterBlock = GetCounterBlock(_iv, (ulong)i);
                        byte[] gamma = _cipher.EncryptBlock(counterBlock);
                        processed = XorBlocksCopy(block, gamma); 
                    }
                    else if (_cipherMode == CipherMode.RandomDelta) 
                    {
                        byte[] rdCounterBlock = GetCounterBlock(_iv, (ulong)i * _delta); 
                        byte[] gamma = _cipher.EncryptBlock(rdCounterBlock); 
                        processed = XorBlocksCopy(block, gamma); 
                    }

                    Array.Copy(processed, 0, resultPadded, i * blockSize, blockSize); 
                });

                return PaddingUtils.RemovePadding(resultPadded, blockSize, _paddingMode);
            }

            byte[] prevCipher = (byte[])_iv.Clone(); 
            byte[] prevPlain = new byte[blockSize]; 
            byte[] ofbGamma = (byte[])_iv.Clone(); 

            for (int i = 0; i < blockCount; i++)
            {
                byte[] currentBlock = new byte[blockSize]; 
                Array.Copy(data, i * blockSize, currentBlock, 0, blockSize); 
                byte[] processedBlock = new byte[blockSize]; 

                switch (_cipherMode)
                {
                    case CipherMode.Pcbc: 
                        byte[] decryptedPcbc = _cipher.DecryptBlock(currentBlock); 
                        XorBlocksInPlace(decryptedPcbc, prevPlain);
                        XorBlocksInPlace(decryptedPcbc, prevCipher); 
                        processedBlock = decryptedPcbc;
                        Array.Copy(processedBlock, prevPlain, blockSize); 
                        Array.Copy(currentBlock, prevCipher, blockSize); 
                        break;

                    case CipherMode.Cfb: 
                        byte[] cfbEncrypted = _cipher.EncryptBlock(prevCipher); 
                        processedBlock = XorBlocksCopy(currentBlock, cfbEncrypted); 
                        Array.Copy(currentBlock, prevCipher, blockSize);
                        break;

                    case CipherMode.Ofb: 
                        ofbGamma = _cipher.EncryptBlock(ofbGamma); 
                        processedBlock = XorBlocksCopy(currentBlock, ofbGamma); 
                        break;
                }

                Array.Copy(processedBlock, 0, resultPadded, i * blockSize, blockSize); 
            }

            return PaddingUtils.RemovePadding(resultPadded, blockSize, _paddingMode); 
        }

        private static void XorBlocksInPlace(byte[] target, byte[] source) 
        {
            for (int i = 0; i < target.Length; i++)
            {
                target[i] ^= source[i]; 
            }
        }

        private static byte[] XorBlocksCopy(byte[] block1, byte[] block2) 
        {
            byte[] result = new byte[block1.Length];
            for (int i = 0; i < block1.Length; i++) 
            {
                result[i] = (byte)(block1[i] ^ block2[i]); 
            }
            return result;
        }

        private static byte[] GetCounterBlock(byte[] baseIv, ulong offset) 
        {
            byte[] block = (byte[])baseIv.Clone(); 
            ulong carry = offset;
            for (int i = block.Length - 1; i >= 0 && carry > 0; i--)
            {
                ulong sum = (ulong)block[i] + (carry & 255);
                block[i] = (byte)sum;
                carry = (carry >> 8) + (sum >> 8);
            }
            return block;
        }

    }
}