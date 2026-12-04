using System;
using System.IO;
using System.Linq;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using lab2.MathService;
using lab2.PrimalityTests;
using lab2.Rsa;
using lab2.Rsa.Models;

namespace lab2;

internal static class Program
{
    private static async Task Main()
    {
        Console.OutputEncoding = Encoding.UTF8;

        IMathService mathService = new CryptoMathService();

        RunTask1Demo(mathService);
        RunTask2Demo(mathService);
        await RunTask3DemoAsync();
        RunTask4Demo();
    }

    private static void RunTask1Demo(IMathService math)
    {
        Console.WriteLine("==================================================================");
        Console.WriteLine("ЗАДАНИЕ 1: Демонстрация математического stateless-сервиса");
        Console.WriteLine("==================================================================");

        BigInteger a = 240, b = 46;
        BigInteger gcd = math.GcdEuclidean(a, b);
        var (extGcd, x, y) = math.ExtendedEuclidean(a, b);

        Console.WriteLine($"[Алгоритм Евклида]           gcd({a}, {b}) = {gcd}");
        Console.WriteLine($"[Соотношение Безу]           {a}*({x}) + {b}*({y}) = {extGcd}");
        Console.WriteLine($"[Возведение в степень mod]   7^560 mod 561 = {math.ModPow(7, 560, 561)}");
        Console.WriteLine($"[Символ Лежандра]            (2 / 7) = {math.LegendreSymbol(2, 7)}, (3 / 7) = {math.LegendreSymbol(3, 7)}");
        Console.WriteLine($"[Символ Якоби]               (1001 / 9907) = {math.JacobiSymbol(1001, 9907)}");

        BigInteger n = 36;
        Console.WriteLine($"[Функция Эйлера φ({n})]:");
        Console.WriteLine($"  - По определению:          {math.EulerTotientByDefinition(n)}");
        Console.WriteLine($"  - Через факторизацию:      {math.EulerTotientByFactorization(n)}");
        Console.WriteLine($"  - Через ДПФ (Фурье):       {math.EulerTotientByDft(n)}");
        Console.WriteLine($"[Функция Кармайкла λ({n})]:   {math.CarmichaelFunction(n)}\n");
    }

    private static void RunTask2Demo(IMathService math)
    {
        Console.WriteLine("==================================================================");
        Console.WriteLine("ЗАДАНИЕ 2: Вероятностные тесты простоты (Шаблонный метод)");
        Console.WriteLine("==================================================================");

        IPrimalityTest fermat = new FermatPrimalityTest(math);
        IPrimalityTest solovayStrassen = new SolovayStrassenPrimalityTest(math);
        IPrimalityTest millerRabin = new MillerRabinPrimalityTest(math);

        double probability = 0.9999;
        BigInteger[] numbers = { 104729, 561, 104723 * 13 };

        foreach (BigInteger n in numbers)
        {
            Console.WriteLine($"Число n = {n} (minProbability = {probability}):");
            Console.WriteLine($"  - Ферма:             {fermat.IsPrime(n, probability)}");
            Console.WriteLine($"  - Соловей-Штрассен:  {solovayStrassen.IsPrime(n, probability)}");
            Console.WriteLine($"  - Миллер-Рабин:      {millerRabin.IsPrime(n, probability)}");
        }
        Console.WriteLine();
    }

    private static async Task RunTask3DemoAsync()
    {
        Console.WriteLine("==================================================================");
        Console.WriteLine("ЗАДАНИЕ 3: Шифрование и дешифрование данных алгоритмом RSA");
        Console.WriteLine("==================================================================");

        IRsaEncryptionService rsaService = new RsaService(
            testType: RsaService.PrimalityTestType.MillerRabin,
            minProbability: 0.9999,
            primeBitLength: 256
        );

        Console.WriteLine($"[Ключевая пара #1] Модуль N ({rsaService.CurrentKeyPair.PublicKey.N.GetBitLength()} бит), e = {rsaService.CurrentKeyPair.PublicKey.E}");

        RsaKeyPair keyPair2 = rsaService.GenerateNewKeyPair();
        Console.WriteLine($"[Ключевая пара #2] Модуль N ({keyPair2.PublicKey.N.GetBitLength()} бит), e = {keyPair2.PublicKey.E}");

        string message = "Демонстрация шифрования и дешифрования данных алгоритмом RSA для лабораторной работы №2!";
        byte[] plainBytes = Encoding.UTF8.GetBytes(message);
        byte[] encryptedBytes = rsaService.EncryptBytes(plainBytes);
        byte[] decryptedBytes = rsaService.DecryptBytes(encryptedBytes);
        string restoredMessage = Encoding.UTF8.GetString(decryptedBytes);

        Console.WriteLine($"\n[Шифрование строки]:");
        Console.WriteLine($"  Исходный текст:    {message}");
        Console.WriteLine($"  Расшифрованный:    {restoredMessage}");
        Console.WriteLine($"  Совпадение:        {message == restoredMessage}");

        string filesDir = FindFilesDirectory("files");
        Console.WriteLine($"\n[Поблочное шифрование файлов из папки]: {filesDir}");

        string[] sourceFiles = Directory.GetFiles(filesDir)
            .Where(f => !Path.GetFileName(f).StartsWith('.')) // Игнорируем скрытые системные файлы (.DS_Store и т.п.)
            .ToArray();

        if (sourceFiles.Length == 0)
        {
            Console.WriteLine("  В папке 'files' не найдено файлов для шифрования. Поместите туда картинку и mp3.");
            return;
        }

        string encryptedDir = Path.Combine(filesDir, "encrypted");
        string decryptedDir = Path.Combine(filesDir, "decrypted");
        Directory.CreateDirectory(encryptedDir);
        Directory.CreateDirectory(decryptedDir);

        foreach (string sourcePath in sourceFiles)
        {
            string fileName = Path.GetFileName(sourcePath);
            string encryptedPath = Path.Combine(encryptedDir, fileName + ".rsa");
            string decryptedPath = Path.Combine(decryptedDir, "decrypted_" + fileName);

            Console.WriteLine($"\n  -> Обработка файла: {fileName} ({new FileInfo(sourcePath).Length:N0} байт)");

            var sw = System.Diagnostics.Stopwatch.StartNew();
            await rsaService.EncryptFileAsync(sourcePath, encryptedPath);
            sw.Stop();
            Console.WriteLine($"     Зашифровано за {sw.ElapsedMilliseconds} мс -> {Path.GetRelativePath(filesDir, encryptedPath)} ({new FileInfo(encryptedPath).Length:N0} байт)");

            sw.Restart();
            await rsaService.DecryptFileAsync(encryptedPath, decryptedPath);
            sw.Stop();
            Console.WriteLine($"     Расшифровано за {sw.ElapsedMilliseconds} мс -> {Path.GetRelativePath(filesDir, decryptedPath)} ({new FileInfo(decryptedPath).Length:N0} байт)");

            bool isIdentical = await AreFilesIdenticalAsync(sourcePath, decryptedPath);
            Console.WriteLine($"     Побайтовое совпадение: {isIdentical}");
        }

        Console.WriteLine();
    }

    private static string FindFilesDirectory(string folderName)
    {
        string currentDir = Directory.GetCurrentDirectory();
        string directPath = Path.Combine(currentDir, folderName);
        if (Directory.Exists(directPath))
            return directPath;

        DirectoryInfo? dirInfo = new DirectoryInfo(AppContext.BaseDirectory);
        while (dirInfo != null)
        {
            string candidate = Path.Combine(dirInfo.FullName, folderName);
            if (Directory.Exists(candidate))
                return candidate;
            dirInfo = dirInfo.Parent;
        }

        // Если папка еще не создана, создаем её в текущей рабочей директории
        Directory.CreateDirectory(directPath);
        return directPath;
    }

    private static async Task<bool> AreFilesIdenticalAsync(string filePath1, string filePath2)
    {
        var info1 = new FileInfo(filePath1);
        var info2 = new FileInfo(filePath2);
        if (info1.Length != info2.Length)
            return false;

        await using var stream1 = File.OpenRead(filePath1);
        await using var stream2 = File.OpenRead(filePath2);

        byte[] hash1 = await SHA256.HashDataAsync(stream1);
        byte[] hash2 = await SHA256.HashDataAsync(stream2);

        return hash1.AsSpan().SequenceEqual(hash2);
    }

    private static void RunTask4Demo()
    {
        Console.WriteLine("==================================================================");
        Console.WriteLine("ЗАДАНИЕ 4: Атака Винера на открытый ключ алгоритма RSA");
        Console.WriteLine("==================================================================");

        var wienerService = new WienerAttackService();

        RsaKeyPair vulnerableKeyPair = wienerService.GenerateVulnerableKeyPair(
            testType: RsaService.PrimalityTestType.MillerRabin,
            minProbability: 0.9999,
            primeBitLength: 256
        );

        Console.WriteLine("[Уязвимая ключевая пара]:");
        Console.WriteLine($"  Модуль N ({vulnerableKeyPair.PublicKey.N.GetBitLength()} бит) = {vulnerableKeyPair.PublicKey.N.ToString()[..32]}...");
        Console.WriteLine($"  Открытая экспонента e  = {vulnerableKeyPair.PublicKey.E.ToString()[..32]}...");
        Console.WriteLine($"  Секретная экспонента d = {vulnerableKeyPair.PrivateKey.D}");

        WienerAttackResult result = wienerService.Attack(vulnerableKeyPair.PublicKey);

        Console.WriteLine("\n[Результат выполнения атаки Винера]:");
        Console.WriteLine($"  Атака успешна:          {result.IsSuccessful}");
        Console.WriteLine($"  Найденная экспонента d: {result.FoundD}");
        Console.WriteLine($"  Совпадение с истинной:  {result.FoundD == vulnerableKeyPair.PrivateKey.D}");
        Console.WriteLine($"  Найденная φ(N):         {result.FoundPhi?.ToString()[..32]}...");
        Console.WriteLine($"  Подходящие дроби (всего {result.Convergents.Count}):");

        foreach (var (convergent, idx) in result.Convergents.Select((c, i) => (c, i)))
        {
            string hit = convergent.Denominator == result.FoundD ? " <-- [НАЙДЕНА d]" : string.Empty;
            Console.WriteLine($"    [{idx + 1,2}] k/d = {convergent}{hit}");
        }
    }
}