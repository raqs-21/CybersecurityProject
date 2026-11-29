using System.Security.Cryptography;
using System.Text;
using Konscious.Security.Cryptography;

namespace SalaGuard.Services;

public interface IPasswordHasherService
{
    string HashPassword(string password);
    bool VerifyPassword(string password, string storedHash);
    void VerifyDummy(string password);
}

/// <summary>
/// Hashowanie haseł algorytmem Argon2id z losową 128-bitową solą.
/// Zapis w standardowym formacie PHC: $argon2id$v=19$m=...,t=...,p=...$salt$hash
/// Parametry zgodne z OWASP Password Storage Cheat Sheet (m=19 MiB, t=2, p=1).
/// </summary>
public sealed class Argon2PasswordHasher : IPasswordHasherService
{
    private const int SaltSize = 16;
    private const int HashSize = 32;
    private const int DefaultMemoryKb = 19456; // 19 MiB
    private const int DefaultIterations = 2;
    private const int DefaultParallelism = 1;

    private static readonly string DummyHash =
        "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    public string HashPassword(string password)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);
        byte[] hash = ComputeHash(password, salt, DefaultMemoryKb, DefaultIterations, DefaultParallelism);
        return $"$argon2id$v=19$m={DefaultMemoryKb},t={DefaultIterations},p={DefaultParallelism}${Convert.ToBase64String(salt)}${Convert.ToBase64String(hash)}";
    }

    public bool VerifyPassword(string password, string storedHash)
    {
        if (string.IsNullOrWhiteSpace(storedHash))
            return false;

        // Format: $argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>
        var parts = storedHash.Split('$', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length != 5 || !parts[0].Equals("argon2id", StringComparison.Ordinal))
            return false;

        int memory = DefaultMemoryKb;
        int iterations = DefaultIterations;
        int parallelism = DefaultParallelism;

        foreach (var param in parts[2].Split(','))
        {
            var kv = param.Split('=');
            if (kv.Length != 2 || !int.TryParse(kv[1], out var val))
                return false;

            switch (kv[0])
            {
                case "m": memory = val; break;
                case "t": iterations = val; break;
                case "p": parallelism = val; break;
            }
        }

        byte[] salt;
        byte[] expectedHash;
        try
        {
            salt = Convert.FromBase64String(parts[3]);
            expectedHash = Convert.FromBase64String(parts[4]);
        }
        catch (FormatException)
        {
            return false;
        }

        byte[] actualHash = ComputeHash(password, salt, memory, iterations, parallelism, expectedHash.Length);
        return CryptographicOperations.FixedTimeEquals(actualHash, expectedHash);
    }

    public void VerifyDummy(string password)
    {
        // Wyrównanie czasu odpowiedzi przy nieistniejącym loginie (ochrona przed user enumeration timing attack)
        VerifyPassword(password, DummyHash);
    }

    private static byte[] ComputeHash(
        string password,
        byte[] salt,
        int memoryKb,
        int iterations,
        int parallelism,
        int hashSize = HashSize)
    {
        using var argon2 = new Argon2id(Encoding.UTF8.GetBytes(password))
        {
            Salt = salt,
            MemorySize = memoryKb,
            Iterations = iterations,
            DegreeOfParallelism = parallelism
        };
        return argon2.GetBytes(hashSize);
    }
}
