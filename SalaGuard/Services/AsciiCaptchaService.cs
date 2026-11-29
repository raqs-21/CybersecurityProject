using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using SalaGuard.Data;
using SalaGuard.Models;

namespace SalaGuard.Services;

public sealed record AsciiCaptchaView(string ChallengeId, string AsciiArt, DateTime ExpiresUtc, int TtlSeconds);
public sealed record CaptchaValidationResult(bool IsValid, string? ErrorMessage);

public interface IAsciiCaptchaService
{
    Task<AsciiCaptchaView> CreateChallengeAsync(string? ipAddress, int ttlSeconds = 180);
    Task<CaptchaValidationResult> ValidateAndConsumeAsync(string? challengeId, string? userAnswer);
}

/// <summary>
/// Moduł 2 — Wariant 5: własna CAPTCHA typu ASCII Art.
/// Każde wyzwanie jest generowane przy użyciu CSPRNG, zapisywane w bazie z ograniczonym TTL
/// i natychmiast unieważniane (jednorazowe) przy pierwszej próbie weryfikacji.
/// </summary>
public sealed class AsciiCaptchaService : IAsciiCaptchaService
{
    private const int CodeLength = 5;
    // Zestaw jednoznacznych cyfr i liter (bez mylących 0/O, 1/I/L)
    private static readonly char[] Alphabet = "23456789ABCDEFHKMNPQRSTUVWXYZ".ToCharArray();

    private static readonly Dictionary<char, string[]> GlyphMap = new()
    {
        ['2'] = [" ### ", "#   #", "  ## ", " #   ", "#####"],
        ['3'] = ["#### ", "    #", " ### ", "    #", "#### "],
        ['4'] = ["#   #", "#   #", "#####", "    #", "    #"],
        ['5'] = ["#####", "#    ", "#### ", "    #", "#### "],
        ['6'] = [" ### ", "#    ", "#### ", "#   #", " ### "],
        ['7'] = ["#####", "   # ", "  #  ", " #   ", " #   "],
        ['8'] = [" ### ", "#   #", " ### ", "#   #", " ### "],
        ['9'] = [" ### ", "#   #", " ####", "    #", " ### "],
        ['A'] = [" ### ", "#   #", "#####", "#   #", "#   #"],
        ['B'] = ["#### ", "#   #", "#### ", "#   #", "#### "],
        ['C'] = [" ####", "#    ", "#    ", "#    ", " ####"],
        ['D'] = ["#### ", "#   #", "#   #", "#   #", "#### "],
        ['E'] = ["#####", "#    ", "#### ", "#    ", "#####"],
        ['F'] = ["#####", "#    ", "#### ", "#    ", "#    "],
        ['H'] = ["#   #", "#   #", "#####", "#   #", "#   #"],
        ['K'] = ["#   #", "#  # ", "###  ", "#  # ", "#   #"],
        ['M'] = ["#   #", "## ##", "# # #", "#   #", "#   #"],
        ['N'] = ["#   #", "##  #", "# # #", "#  ##", "#   #"],
        ['P'] = ["#### ", "#   #", "#### ", "#    ", "#    "],
        ['Q'] = [" ### ", "#   #", "#   #", "#  ##", " ####"],
        ['R'] = ["#### ", "#   #", "#### ", "#  # ", "#   #"],
        ['S'] = [" ####", "#    ", " ### ", "    #", "#### "],
        ['T'] = ["#####", "  #  ", "  #  ", "  #  ", "  #  "],
        ['U'] = ["#   #", "#   #", "#   #", "#   #", " ### "],
        ['V'] = ["#   #", "#   #", "#   #", " # # ", "  #  "],
        ['W'] = ["#   #", "#   #", "# # #", "## ##", "#   #"],
        ['X'] = ["#   #", " # # ", "  #  ", " # # ", "#   #"],
        ['Y'] = ["#   #", " # # ", "  #  ", "  #  ", "  #  "],
        ['Z'] = ["#####", "   # ", "  #  ", " #   ", "#####"]
    };

    private readonly AppDbContext _db;

    public AsciiCaptchaService(AppDbContext db)
    {
        _db = db;
    }

    public async Task<AsciiCaptchaView> CreateChallengeAsync(string? ipAddress, int ttlSeconds = 180)
    {
        if (ttlSeconds < 30) ttlSeconds = 30;

        // Sprzątanie starych wyzwań (> 1 h)
        var cleanupThreshold = DateTime.UtcNow.AddHours(-1);
        var stale = await _db.CaptchaChallenges
            .Where(c => c.ExpiresUtc < cleanupThreshold)
            .ToListAsync();
        if (stale.Count > 0)
        {
            _db.CaptchaChallenges.RemoveRange(stale);
        }

        var chars = new char[CodeLength];
        for (int i = 0; i < CodeLength; i++)
        {
            chars[i] = Alphabet[RandomNumberGenerator.GetInt32(Alphabet.Length)];
        }
        string code = new(chars);

        var now = DateTime.UtcNow;
        var challenge = new CaptchaChallenge
        {
            Id = Convert.ToHexString(RandomNumberGenerator.GetBytes(24)),
            ExpectedAnswer = code,
            CreatedUtc = now,
            ExpiresUtc = now.AddSeconds(ttlSeconds),
            IsUsed = false,
            IpAddress = ipAddress
        };

        _db.CaptchaChallenges.Add(challenge);
        await _db.SaveChangesAsync();

        string asciiArt = RenderAsciiArt(code);
        return new AsciiCaptchaView(challenge.Id, asciiArt, challenge.ExpiresUtc, ttlSeconds);
    }

    public async Task<CaptchaValidationResult> ValidateAndConsumeAsync(string? challengeId, string? userAnswer)
    {
        if (string.IsNullOrWhiteSpace(challengeId))
        {
            return new CaptchaValidationResult(false, "Brak identyfikatora wyzwania CAPTCHA.");
        }

        var challenge = await _db.CaptchaChallenges.FirstOrDefaultAsync(c => c.Id == challengeId);
        if (challenge is null)
        {
            return new CaptchaValidationResult(false, "Wyzwanie CAPTCHA jest nieprawidłowe.");
        }

        if (challenge.IsUsed)
        {
            return new CaptchaValidationResult(false, "To wyzwanie CAPTCHA zostało już zużyte (wyzwanie jednorazowe). Wpisz nowy kod.");
        }

        // Natychmiastowe oznaczenie jako zużyte (jednorazowość niezależnie od wyniku)
        challenge.IsUsed = true;
        await _db.SaveChangesAsync();

        if (DateTime.UtcNow > challenge.ExpiresUtc)
        {
            return new CaptchaValidationResult(false, "Wyzwanie CAPTCHA wygasło. Wpisz nowy kod.");
        }

        var normalized = (userAnswer ?? string.Empty).Replace(" ", "").Trim().ToUpperInvariant();
        if (!string.Equals(normalized, challenge.ExpectedAnswer, StringComparison.Ordinal))
        {
            return new CaptchaValidationResult(false, "Niepoprawny kod z obrazka ASCII CAPTCHA.");
        }

        return new CaptchaValidationResult(true, null);
    }

    private static string RenderAsciiArt(string code)
    {
        var sb = new StringBuilder();
        const int rows = 5;

        for (int r = 0; r < rows; r++)
        {
            for (int i = 0; i < code.Length; i++)
            {
                if (i > 0) sb.Append("  ");
                sb.Append(GlyphMap[code[i]][r]);
            }
            if (r < rows - 1) sb.AppendLine();
        }
        return sb.ToString();
    }
}
