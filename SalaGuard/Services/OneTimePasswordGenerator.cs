using System.Security.Cryptography;

namespace SalaGuard.Services;

public interface IOneTimePasswordGenerator
{
    string Generate();
    DateTime GetExpirationUtc();
}

/// <summary>
/// Wariant 5: hasło jednorazowe = 14 znaków alfanumerycznych, ważne 24 h.
/// Generowane wyłącznie z użyciem CSPRNG (RandomNumberGenerator).
/// </summary>
public sealed class OneTimePasswordGenerator : IOneTimePasswordGenerator
{
    private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    public const int Length = 14;
    public const int ValidityHours = 24;

    public string Generate()
    {
        var chars = new char[Length];
        for (int i = 0; i < Length; i++)
        {
            chars[i] = Alphabet[RandomNumberGenerator.GetInt32(Alphabet.Length)];
        }
        return new string(chars);
    }

    public DateTime GetExpirationUtc() => DateTime.UtcNow.AddHours(ValidityHours);
}
