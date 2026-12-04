using System.Diagnostics;
using System.Security.Cryptography;
using lab1.Ciphers.DES;
using Lab3.Cipher;

namespace Lab4;

internal static class KeyExchangeDemo
{
    // Родитель только пересылает строки между stdin и stdout двух процессов.
    public static async Task RunAsync()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        using var alice = CreatePeer("alice");
        using var bob = CreatePeer("bob");
        bool aliceStarted = false, bobStarted = false;
        try
        {
            aliceStarted = alice.Start();
            bobStarted = bob.Start();
            if (!aliceStarted || !bobStarted) throw new InvalidOperationException("Не удалось запустить оба процесса.");
            Console.WriteLine($"Алиса PID {alice.Id}, Боб PID {bob.Id}. Группа ffdhe2048.");

            string publicA = await ReadLineAsync(alice.StandardOutput, timeout.Token);
            string publicB = await ReadLineAsync(bob.StandardOutput, timeout.Token);
            await SendLineAsync(alice.StandardInput, publicB, timeout.Token);
            await SendLineAsync(bob.StandardInput, publicA, timeout.Token);
            Console.WriteLine("Открытые значения A и B переданы обоим процессам.");

            foreach (string algorithm in new[] { "DES", "Rijndael-128" })
            {
                string encrypted = await ReadLineAsync(alice.StandardOutput, timeout.Token);
                await SendLineAsync(bob.StandardInput, encrypted, timeout.Token);
                string response = await ReadLineAsync(bob.StandardOutput, timeout.Token);
                await SendLineAsync(alice.StandardInput, response, timeout.Token);
                string result = await ReadLineAsync(alice.StandardOutput, timeout.Token);
                if (result != "OK") throw new InvalidDataException($"Ключи {algorithm} не совпали.");
                Console.WriteLine($"OK — {algorithm}, шифроблок {encrypted}, ответ {response} проверен.");
            }

            await Task.WhenAll(alice.WaitForExitAsync(timeout.Token), bob.WaitForExitAsync(timeout.Token));
            if (alice.ExitCode != 0 || bob.ExitCode != 0)
                throw new InvalidOperationException("Один из процессов завершился с ошибкой.");
        }
        finally
        {
            if (aliceStarted && !alice.HasExited) alice.Kill();
            if (bobStarted && !bob.HasExited) bob.Kill();
        }
    }

    public static async Task RunPeerAsync(bool isAlice)
    {
        var exchange = new DiffieHellman();
        Console.WriteLine(exchange.CreatePublicValue());
        string peerPublic = await ReadLineAsync(Console.In);
        var (desKey, rijndaelKey) = exchange.DeriveKeys(peerPublic);

        var des = new DesCipher();
        des.SetKey(desKey);
        var rijndael = new RijndaelCipher(16);
        rijndael.SetKey(rijndaelKey);

        await ExchangeBlockAsync(isAlice, des.BlockSize, des.EncryptBlock, des.DecryptBlock);
        await ExchangeBlockAsync(isAlice, rijndael.BlockSize, rijndael.EncryptBlock, rijndael.DecryptBlock);
    }

    private static async Task ExchangeBlockAsync(bool isAlice, int size, Func<byte[], byte[]> encrypt, Func<byte[], byte[]> decrypt)
    {
        if (isAlice)
        {
            byte[] challenge = RandomNumberGenerator.GetBytes(size);
            Console.WriteLine(Convert.ToHexString(encrypt(challenge)));

            byte[] response = decrypt(Convert.FromHexString(await ReadLineAsync(Console.In)));
            challenge[0] ^= 1;
            if (!response.SequenceEqual(challenge)) throw new InvalidDataException("Ответ Боба не совпал с ожидаемым блоком.");
            Console.WriteLine("OK");
        }
        else
        {
            byte[] challenge = decrypt(Convert.FromHexString(await ReadLineAsync(Console.In)));
            // Боб меняет один бит и шифрует ответ тем же локально вычисленным ключом.
            challenge[0] ^= 1;
            Console.WriteLine(Convert.ToHexString(encrypt(challenge)));
        }
    }

    private static Process CreatePeer(string role)
    {
        string host = Environment.ProcessPath ?? throw new InvalidOperationException("Не найден путь текущего процесса.");
        var startInfo = new ProcessStartInfo(host)
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true
        };
        // Поддерживаем и ./lab4, и dotnet lab4.dll.
        if (Path.GetFileNameWithoutExtension(host).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
            startInfo.ArgumentList.Add(typeof(KeyExchangeDemo).Assembly.Location);
        startInfo.ArgumentList.Add("peer");
        startInfo.ArgumentList.Add(role);
        return new Process { StartInfo = startInfo };
    }

    private static async Task SendLineAsync(StreamWriter stream, string line, CancellationToken token)
    {
        await stream.WriteLineAsync(line.AsMemory(), token);
        await stream.FlushAsync(token);
    }

    private static async Task<string> ReadLineAsync(TextReader reader, CancellationToken token = default) =>
        await reader.ReadLineAsync(token) ?? throw new EndOfStreamException("Процесс закрыл канал обмена.");
}
