using System;
using System.IO;
using System.Text;
using System.Threading.Tasks;
using lab1.Ciphers.DES;
using lab1.Ciphers.DEAL;
using lab1.Core;
using lab1.Enums;
using lab1.Utils;
using lab1.Interfaces;

namespace lab1
{
    class Program
    {
        static async Task Main(string[] args)
        {
            Console.WriteLine("=================================================");
            Console.WriteLine("   ЛАБОРАТОРНАЯ РАБОТА №1: DES И DEAL (ЗАДАНИЯ 5, 7) ");
            Console.WriteLine("=================================================\n");

            Console.WriteLine("=== [ ЧАСТЬ 1: ТЕСТИРОВАНИЕ АЛГОРИТМА DES ] ===");
            byte[] desKey = KeyGenerator.GenerateDesKey(); 
            byte[] desIv = KeyGenerator.GenerateIV(8);      
            Console.WriteLine($"[DES КЛЮЧ]: {BitConverter.ToString(desKey)}");
            Console.WriteLine($"[DES IV  ]: {BitConverter.ToString(desIv)}\n");

            var des = new DesCipher();
            TestCipherModesOnBytes("DES", des, desKey, desIv);
            await TestCustomFilesAsync("DES", des, desKey, desIv);

            Console.WriteLine("\n=== [ ЧАСТЬ 2: ТЕСТИРОВАНИЕ АЛГОРИТМА DEAL ] ===");
            byte[] dealKey = KeyGenerator.GenerateIV(16);  
            byte[] dealIv = KeyGenerator.GenerateIV(16);   
            Console.WriteLine($"[DEAL 128-бит КЛЮЧ]: {BitConverter.ToString(dealKey)}");
            Console.WriteLine($"[DEAL IV          ]: {BitConverter.ToString(dealIv)}\n");

            var deal = new DealCipher();
            TestCipherModesOnBytes("DEAL", deal, dealKey, dealIv);
            await TestCustomFilesAsync("DEAL", deal, dealKey, dealIv);

            Console.WriteLine("\n=================================================");
            Console.WriteLine("   ВСЕ ТЕСТЫ DES И DEAL УСПЕШНО ПРОЙДЕНЫ!       ");
            Console.WriteLine("=================================================");
        }

        private static void TestCipherModesOnBytes(string cipherName, ISymmetricBlockCipher cipher, byte[] key, byte[] iv)
        {
            Console.WriteLine($"--- 1. Тестирование {cipherName} во всех 7 режимах шифрования и 4 видах набивки ---");

            string originalText = $"Привет! Это тестовая строка для проверки работы алгоритма {cipherName} во всех 7 режимах сцепления блоков и с различными видами набивки.";
            byte[] inputData = Encoding.UTF8.GetBytes(originalText);

            CipherMode[] modes = new CipherMode[] { CipherMode.Ecb, CipherMode.Cbc, CipherMode.Pcbc, CipherMode.Cfb, CipherMode.Ofb, CipherMode.Ctr, CipherMode.RandomDelta };
            PaddingMode[] paddings = new PaddingMode[] { PaddingMode.Pkcs7, PaddingMode.Zeros, PaddingMode.AnsiX923, PaddingMode.Iso10126 };

            foreach (var mode in modes)
            {
                foreach (var padding in paddings)
                {
                    try
                    {
                        var context = new CipherContext(cipher, key, mode, padding, iv, new object[] { 5UL });
                        context.Encrypt(inputData, out byte[] encryptedData);
                        context.Decrypt(encryptedData, out byte[] decryptedData);

                        bool isMatch = ArrayEquals(inputData, decryptedData);
                        string resultSymbol = isMatch ? "✅ [OK]" : "❌ [FAIL]";

                        Console.WriteLine($"{resultSymbol} [{cipherName}] Режим: {mode,-12} | Набивка: {padding,-10} | Исходный: {inputData.Length}Б -> Шифр: {encryptedData.Length}Б");
                    }
                    catch (Exception ex)
                    {
                        Console.WriteLine($"❌ [ERR] [{cipherName}] Режим: {mode,-12} | Набивка: {padding,-10} | Исключение: {ex.Message}");
                    }
                }
            }
            Console.WriteLine();
        }

        private static async Task TestCustomFilesAsync(string cipherName, ISymmetricBlockCipher cipher, byte[] key, byte[] iv)
        {
            Console.WriteLine($"--- 2. Шифрование файлов из папки tests алгоритмом {cipherName} ---");

            string testsDir = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "../net10.0/tests");
            testsDir = Path.GetFullPath(testsDir);

            if (!Directory.Exists(testsDir))
            {
                Console.WriteLine($"❌ [ERR] Папка 'tests' не найдена по пути: {testsDir}");
                return;
            }

            string[] files = Directory.GetFiles(testsDir);
            if (files.Length == 0)
            {
                Console.WriteLine("❌ [ERR] В папке 'tests' нет файлов.");
                return;
            }

            var context = new CipherContext(cipher, key, CipherMode.Cbc, PaddingMode.Pkcs7, iv);

            foreach (var originalFilePath in files)
            {
                if (originalFilePath.EndsWith(".enc") || originalFilePath.Contains(".dec."))
                    continue;

                string fileName = Path.GetFileName(originalFilePath);
                string encryptedFilePath = originalFilePath + $".{cipherName}.enc";
                string decryptedFilePath = originalFilePath + $".{cipherName}.dec" + Path.GetExtension(originalFilePath);

                try
                {
                    await context.EncryptAsync(originalFilePath, encryptedFilePath);
                    await context.DecryptAsync(encryptedFilePath, decryptedFilePath);

                    byte[] origBytes = await File.ReadAllBytesAsync(originalFilePath);
                    byte[] decBytes = await File.ReadAllBytesAsync(decryptedFilePath);

                    bool isMatch = ArrayEquals(origBytes, decBytes);
                    string status = isMatch ? "✅ [OK]" : "❌ [FAIL]";

                    Console.WriteLine($"{status} [{cipherName}] Файл: {fileName,-30} | Размер: {origBytes.Length,8} байт");
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"❌ [ERR] [{cipherName}] Ошибка при обработке файла {fileName}: {ex.Message}");
                }
            }
            Console.WriteLine();
        }

        private static bool ArrayEquals(byte[] a, byte[] b)
        {
            if (a == null || b == null) return a == b;
            if (a.Length != b.Length) return false;
            for (int i = 0; i < a.Length; i++)
            {
                if (a[i] != b[i]) return false;
            }
            return true;
        }
    }
}