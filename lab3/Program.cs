using System.Security.Cryptography;
using System.Text;
using Lab3.Cipher;
using Lab3.Field;
using Lab3.Files;
using CipherMode = lab1.Enums.CipherMode;
using PaddingMode = lab1.Enums.PaddingMode;

if (args.Length > 0 && args[0] != "demo" && args[0] != "test")
{
    Console.Error.WriteLine("Запуск: demo [пути к файлам] или test.");
    return 2;
}

try
{
    var field = new GaloisField();
    byte[] moduli = field.GetIrreducibleModuli();
    Console.WriteLine("1. Двоичные полиномы и поле GF(2⁸)");
    Check(moduli.Length == 30 && field.IsIrreducible(0x1B) && !field.IsIrreducible(0), "Неприводимые модули");
    Console.WriteLine(string.Join(" ", moduli.Select(m => $"{0x100 | m:X3}")));
    Check(field.Add(0x57, 0x83) == 0xD4, "57 + 83 = D4");
    Check(field.Multiply(0x57, 0x83, 0x1B) == 0xC1, "57 × 83 = C1");
    Check(field.Inverse(0x53, 0x1B) == 0xCA, "Обратный к 53 равен CA");
    var factors = field.Factor(0x15);
    Check(factors.Count == 2 && factors[0] == 7 && factors[1] == 7, "Разложение 0x15 = 0x7 × 0x7");
    CheckReducibleModulus(() => field.Multiply(1, 2, 0), "умножение");
    CheckReducibleModulus(() => field.Inverse(2, 0), "обращение");

    Console.WriteLine("\n2. Rijndael и случайные байты");
    var cipher = new RijndaelCipher(16);
    cipher.SetKey(Convert.FromHexString("000102030405060708090A0B0C0D0E0F"));
    byte[] plain = Convert.FromHexString("00112233445566778899AABBCCDDEEFF");
    byte[] expected = Convert.FromHexString("69C4E0D86A7B0430D8CDB78070B4C55A");
    Check(cipher.EncryptBlock(plain).SequenceEqual(expected), "Контрольный шифротекст AES-128");
    Check(cipher.DecryptBlock(expected).SequenceEqual(plain), "Контрольное расшифрование AES-128");

    int[] sizes = [16, 24, 32];
    foreach (byte modulus in moduli)
    foreach (int blockSize in sizes)
    {
        var rijndael = new RijndaelCipher(blockSize, modulus);
        foreach (int keySize in sizes)
        {
            rijndael.SetKey(RandomNumberGenerator.GetBytes(keySize));
            for (int block = 0; block < 2; block++)
            {
                byte[] original = RandomNumberGenerator.GetBytes(blockSize);
                byte[] restored = rijndael.DecryptBlock(rijndael.EncryptBlock(original));
                if (!original.SequenceEqual(restored))
                    throw new InvalidDataException($"Rijndael: блок {blockSize}, ключ {keySize}, модуль {modulus:X2}.");
            }
        }
    }
    Console.WriteLine("OK — 270 сочетаний блока, ключа и модуля, по два блока на ключ.");

    var modes = Enum.GetValues<CipherMode>();
    var paddings = Enum.GetValues<PaddingMode>();
    for (int i = 0; i < modes.Length; i++)
    {
        foreach (PaddingMode padding in paddings)
        {
            var context = CreateContext(i, modes[i], padding, moduli[i]);
            byte[] sample = RandomNumberGenerator.GetBytes(137);
            sample[^1] = 0;
            foreach (byte[] original in new byte[][] { [], new byte[16], sample })
            {
                using var source = new MemoryStream(original);
                using var encrypted = new MemoryStream();
                using var restored = new MemoryStream();
                await context.EncryptAsync(source, encrypted, source.Length);
                encrypted.Position = 0;
                await context.DecryptAsync(encrypted, restored);
                if (!original.SequenceEqual(restored.ToArray()))
                    throw new InvalidDataException($"{modes[i]}, {padding}: отличаются исходные и восстановленные байты.");
            }
        }
        Console.WriteLine($"OK — {modes[i]}, все четыре вида набивки.");
    }

    Console.WriteLine("\n3. Шифрование файлов по частям");
    string project = FindProject(Environment.CurrentDirectory) ?? FindProject(AppContext.BaseDirectory)
        ?? throw new DirectoryNotFoundException("Не найдена папка проекта lab3.");
    string directory = Path.Combine(project, "test-files");
    string encryptedDirectory = Directory.CreateDirectory(Path.Combine(directory, "encrypted")).FullName;
    string decryptedDirectory = Directory.CreateDirectory(Path.Combine(directory, "decrypted")).FullName;
    string[] paths = args.Length > 1 && args[0] == "demo" ? args[1..] : await GetExampleFilesAsync(directory);
    for (int i = 0; i < paths.Length; i++)
    {
        string source = paths[i];
        string name = Path.GetFileName(source);
        string encrypted = Path.Combine(encryptedDirectory, name + ".enc");
        string restored = Path.Combine(decryptedDirectory, name);
        // При повторном запуске сохраняем предыдущие результаты.
        for (int copy = 2; File.Exists(encrypted) || File.Exists(restored); copy++)
        {
            string copyName = $"{Path.GetFileNameWithoutExtension(name)}-{copy}{Path.GetExtension(name)}";
            encrypted = Path.Combine(encryptedDirectory, copyName + ".enc");
            restored = Path.Combine(decryptedDirectory, copyName);
        }
        var context = CreateContext(i, modes[(i + 1) % modes.Length], paddings[i % paddings.Length],
            moduli[i % moduli.Length], showSettings: true);
        await context.TransformFileAsync(source, encrypted, encrypt: true);
        await context.TransformFileAsync(encrypted, restored, encrypt: false);
        await CompareFilesAsync(source, restored);
        Console.WriteLine($"OK — {name}, {new FileInfo(source).Length} байт совпали.");
    }
    Console.WriteLine($"Каталог результатов — {directory}");
    return 0;
}
catch (Exception error)
{
    Console.Error.WriteLine(error.Message);
    return 1;
}

static void Check(bool passed, string description)
{
    if (!passed) throw new InvalidDataException(description);
    Console.WriteLine($"OK — {description}.");
}

static void CheckReducibleModulus(Action operation, string name)
{
    try
    {
        operation();
    }
    catch (ArgumentException error)
    {
        Console.WriteLine($"OK — {name} с приводимым модулем: {error.Message}");
        return;
    }
    throw new InvalidDataException($"Ожидалась ошибка для операции «{name}».");
}

static StreamingCipher CreateContext(int i, CipherMode mode, PaddingMode padding, byte modulus, bool showSettings = false)
{
    int[] sizes = [16, 24, 32];
    int blockSize = sizes[i % 3];
    int keySize = sizes[(i + 1) % 3];
    var cipher = new RijndaelCipher(blockSize, modulus);
    cipher.SetKey(RandomNumberGenerator.GetBytes(keySize));
    byte[] iv = RandomNumberGenerator.GetBytes(blockSize);
    ulong delta = BitConverter.ToUInt64(RandomNumberGenerator.GetBytes(8)) | 1UL;
    if (showSettings) Console.WriteLine($"{mode}, {padding}, блок {blockSize * 8}, ключ {keySize * 8}, модуль 0x{0x100 | modulus:X3}");
    return new StreamingCipher(cipher, mode, padding, iv, delta);
}

static string? FindProject(string start)
{
    for (var dir = new DirectoryInfo(start); dir != null; dir = dir.Parent)
    {
        if (File.Exists(Path.Combine(dir.FullName, "lab3.csproj"))) return dir.FullName;
        string lab3 = Path.Combine(dir.FullName, "lab3");
        if (File.Exists(Path.Combine(lab3, "lab3.csproj"))) return lab3;
    }
    return null;
}

static async Task<string[]> GetExampleFilesAsync(string directory)
{
    string text = Path.Combine(directory, "пример.txt");
    if (!File.Exists(text))
        await File.WriteAllTextAsync(text, "Лабораторная №3. Проверка потока и текста UTF-8.\n");
    // Два кадра 4×2 пикселя, один байт яркости на пиксель (формат YUV4MPEG2).
    string video = Path.Combine(directory, "пример.y4m");
    if (!File.Exists(video))
        await File.WriteAllTextAsync(video, "YUV4MPEG2 W4 H2 F1:1 Ip A1:1 Cmono\nFRAME\n12345678FRAME\n87654321", Encoding.ASCII);

    // Размер на байт больше порции при 128-битном блоке. Последние два байта — нули данных.
    string withZeros = Path.Combine(directory, "нули-в-конце.bin");
    if (!File.Exists(withZeros))
    {
        byte[] data = new byte[16 * StreamingCipher.BlocksPerChunk + 1];
        data[^3] = 0x2A;
        await File.WriteAllBytesAsync(withZeros, data);
    }

    string media = Path.GetFullPath(Path.Combine(directory, "..", "..", "lab2", "files"));
    if (Directory.Exists(media))
    {
        foreach (string source in Directory.GetFiles(media, "*.jpg").Concat(Directory.GetFiles(media, "*.mp3")))
        {
            string copy = Path.Combine(directory, Path.GetFileName(source));
            if (!File.Exists(copy)) File.Copy(source, copy);
        }
    }
    // Файл с нулями идёт первым, чтобы для него использовалась набивка Zeros.
    return [withZeros, .. Directory.GetFiles(directory).Where(file => file != withZeros).Order()];
}

static async Task CompareFilesAsync(string first, string second)
{
    await using var a = File.OpenRead(first);
    await using var b = File.OpenRead(second);
    if (a.Length != b.Length) throw new InvalidDataException("Длины файлов различаются.");
    byte[] left = new byte[16384], right = new byte[16384];
    int count;
    while ((count = await a.ReadAsync(left)) != 0)
    {
        await b.ReadExactlyAsync(right.AsMemory(0, count));
        if (!left.AsSpan(0, count).SequenceEqual(right.AsSpan(0, count)))
            throw new InvalidDataException("Содержимое файлов различается.");
    }
}
