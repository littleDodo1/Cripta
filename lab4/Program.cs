using Lab4;

try
{
    switch (args)
    {
        case []:
        case ["test"]:
            CheckSmallModuli();
            RunRootDemo();
            Console.WriteLine("\n2. Обмен ключами Диффи–Хеллмана");
            await KeyExchangeDemo.RunAsync();
            break;
        case ["roots", var value] when int.TryParse(value, out int modulus) && modulus >= 2:
            PrintRoots(modulus);
            break;
        case ["dh"]:
            await KeyExchangeDemo.RunAsync();
            break;
        case ["peer", "alice"]:
        case ["peer", "bob"]:
            await KeyExchangeDemo.RunPeerAsync(args[1] == "alice");
            break;
        default:
            Console.Error.WriteLine("Команды: test, roots N (N ≥ 2), dh.");
            return 2;
    }
    return 0;
}
catch (Exception error)
{
    Console.Error.WriteLine(error.Message);
    return 1;
}

static void PrintRoots(int modulus)
{
    Console.Write($"n = {modulus}: ");
    bool first = true;
    foreach (int root in PrimitiveRoots.FindAll(modulus))
    {
        if (!first) Console.Write(", ");
        Console.Write(root);
        first = false;
    }
    Console.WriteLine(first ? "корней нет" : "");
}

static void RunRootDemo()
{
    const int limit = 100_000;
    Console.WriteLine("\n1. Первообразные корни для n от 2 до 100 000");
    for (int n = 2; n <= 20; n++) PrintRoots(n);

    int[] expectedCounts = ExpectedRootCounts(limit);
    long totalRoots = 0;
    int cyclicModuli = 0;
    string directory = Directory.CreateDirectory(Path.Combine(FindProject(), "results")).FullName;
    string reportPath = Path.Combine(directory, "primitive-roots.csv");
    string workingPath = Path.Combine(directory, Path.GetRandomFileName());

    try
    {
        using (var report = new StreamWriter(workingPath))
        {
            report.WriteLine("n,count,first_root,sum_of_roots");
            for (int n = 2; n <= limit; n++)
            {
                int count = 0;
                int first = 0;
                long sum = 0;
                foreach (int root in PrimitiveRoots.FindAll(n))
                {
                    if (count == 0) first = root;
                    count++;
                    sum += root;
                }
                if (count != expectedCounts[n])
                    throw new InvalidDataException($"Для n = {n} ожидалось {expectedCounts[n]} корней, получено {count}.");
                if (count > 0) cyclicModuli++;
                totalRoots += count;
                report.WriteLine($"{n},{count},{(count > 0 ? first.ToString() : "")},{sum}");
            }
        }
        File.Move(workingPath, reportPath, overwrite: true);
    }
    finally
    {
        File.Delete(workingPath);
    }

    Console.WriteLine($"OK — модулей с корнями: {cyclicModuli}, всего корней: {totalRoots}.");
    Console.WriteLine($"Таблица по всем модулям — {reportPath}");
}

static int[] ExpectedRootCounts(int limit)
{
    // Независимая сверка числа корней: функция Эйлера решетом и явный перебор p^k.
    int[] phi = Enumerable.Range(0, limit + 1).ToArray();
    for (int prime = 2; prime <= limit; prime++)
    {
        if (phi[prime] != prime) continue;
        for (int multiple = prime; multiple <= limit; multiple += prime)
            phi[multiple] -= phi[multiple] / prime;
    }

    var expected = new int[limit + 1];
    expected[2] = expected[4] = 1;
    for (int prime = 3; prime <= limit; prime += 2)
    {
        if (phi[prime] != prime - 1) continue;
        for (long power = prime; power <= limit; power *= prime)
        {
            expected[(int)power] = phi[phi[(int)power]];
            if (2 * power <= limit) expected[(int)(2 * power)] = phi[phi[(int)(2 * power)]];
        }
    }
    return expected;
}

static void CheckSmallModuli()
{
    // Для малых n находим порядок каждого обратимого элемента напрямую.
    for (int n = 2; n <= 200; n++)
    {
        int[] units = Enumerable.Range(1, n - 1)
            .Where(value => System.Numerics.BigInteger.GreatestCommonDivisor(value, n) == 1)
            .ToArray();
        var expected = new List<int>();
        foreach (int value in units)
        {
            int power = value;
            int order = 1;
            while (power != 1)
            {
                power = power * value % n;
                order++;
            }
            if (order == units.Length) expected.Add(value);
        }

        if (!PrimitiveRoots.FindAll(n).Order().SequenceEqual(expected))
            throw new InvalidDataException($"Список корней для n = {n} не совпал с прямым перебором.");
    }
    Console.WriteLine("OK — списки для n от 2 до 200 проверены прямым перебором порядков.");
}

static string FindProject()
{
    foreach (string start in new[] { AppContext.BaseDirectory, Environment.CurrentDirectory })
    {
        for (var dir = new DirectoryInfo(start); dir != null; dir = dir.Parent)
        {
            if (File.Exists(Path.Combine(dir.FullName, "lab4.csproj"))) return dir.FullName;
            string child = Path.Combine(dir.FullName, "lab4");
            if (File.Exists(Path.Combine(child, "lab4.csproj"))) return child;
        }
    }
    throw new DirectoryNotFoundException("Не найдена папка проекта lab4.");
}
