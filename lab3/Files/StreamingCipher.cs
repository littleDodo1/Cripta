using System.Buffers.Binary;
using lab1.Enums;
using lab1.Interfaces;

namespace Lab3.Files;

public sealed class StreamingCipher
{
    public const int BlocksPerChunk = 1024;
    private readonly ISymmetricBlockCipher cipher;
    private readonly CipherMode mode;
    private readonly PaddingMode padding;
    private readonly byte[] iv;
    private readonly ulong delta;

    public StreamingCipher(ISymmetricBlockCipher cipher, CipherMode mode, PaddingMode padding, byte[] iv, ulong delta = 1)
    {
        ArgumentNullException.ThrowIfNull(cipher);
        ArgumentNullException.ThrowIfNull(iv);
        if (!Enum.IsDefined(mode) || !Enum.IsDefined(padding))
            throw new ArgumentException("Неизвестный режим шифрования или набивки.");
        if (iv.Length != cipher.BlockSize) throw new ArgumentException("IV должен занимать ровно один блок.");
        if (mode == CipherMode.RandomDelta && delta == 0) throw new ArgumentOutOfRangeException(nameof(delta));
        this.cipher = cipher;
        this.mode = mode;
        this.padding = padding;
        this.iv = (byte[])iv.Clone();
        this.delta = delta;
    }

    public async Task EncryptAsync(Stream input, Stream output, long plainLength)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(plainLength);
        // Длина в заголовке позволяет отличить нули данных от набивки Zeros.
        byte[] header = new byte[sizeof(long)];
        BinaryPrimitives.WriteInt64LittleEndian(header, plainLength);
        await output.WriteAsync(header);
        await TransformAsync(input, output, plainLength, encrypt: true);
    }

    public async Task DecryptAsync(Stream input, Stream output)
    {
        byte[] header = new byte[sizeof(long)];
        await input.ReadExactlyAsync(header);
        long plainLength = BinaryPrimitives.ReadInt64LittleEndian(header);
        if (plainLength < 0) throw new InvalidDataException("Некорректная длина в заголовке.");
        await TransformAsync(input, output, plainLength, encrypt: false);
    }

    private async Task TransformAsync(Stream input, Stream output, long plainLength, bool encrypt)
    {
        var chain = new BlockMode(cipher, mode, iv, delta);
        int blockSize = cipher.BlockSize;
        byte[] buffer = new byte[blockSize * BlocksPerChunk];
        long fullBlocks = plainLength / blockSize;

        while (fullBlocks > 0)
        {
            int blocks = (int)Math.Min(fullBlocks, BlocksPerChunk);
            int bytes = blocks * blockSize;
            await input.ReadExactlyAsync(buffer.AsMemory(0, bytes));
            for (int offset = 0; offset < bytes; offset += blockSize)
            {
                byte[] block = buffer.AsSpan(offset, blockSize).ToArray();
                chain.Transform(block, encrypt).CopyTo(buffer, offset);
            }
            await output.WriteAsync(buffer.AsMemory(0, bytes));
            fullBlocks -= blocks;
        }

        int tailSize = (int)(plainLength % blockSize);
        if (tailSize > 0 || padding != PaddingMode.Zeros)
        {
            byte[] last = new byte[blockSize];
            if (encrypt)
            {
                await input.ReadExactlyAsync(last.AsMemory(0, tailSize));
                FinalBlock.Pad(last, tailSize, padding);
                await output.WriteAsync(chain.Transform(last, encrypt: true));
            }
            else
            {
                await input.ReadExactlyAsync(last);
                last = chain.Transform(last, encrypt: false);
                FinalBlock.Validate(last, tailSize, padding);
                // tailSize берём из исходной длины. Если последние байты данных равны нулю, они тоже записываются.
                await output.WriteAsync(last.AsMemory(0, tailSize));
            }
        }
        if (await input.ReadAsync(buffer.AsMemory(0, 1)) != 0)
            throw new InvalidDataException("После ожидаемого конца потока остались данные.");
    }

    public async Task TransformFileAsync(string source, string destination, bool encrypt)
    {
        // Публикуем результат лишь после успешной обработки последнего блока.
        // File.Move также защищает существующий файл от случайной перезаписи.
        string target = Path.GetFullPath(destination);
        string temp = Path.Combine(Path.GetDirectoryName(target)!, Path.GetRandomFileName());
        await using var input = File.OpenRead(source);
        var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        try
        {
            await using (output)
            {
                if (encrypt) await EncryptAsync(input, output, input.Length);
                else await DecryptAsync(input, output);
            }
            File.Move(temp, target);
        }
        finally
        {
            File.Delete(temp);
        }
    }
}
