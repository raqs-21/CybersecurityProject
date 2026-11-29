using System.Security.Cryptography;
using System.Text;

namespace SalaGuard.Services;

public sealed record HibpCheckResult(bool IsPwned, int BreachCount, bool ApiUnavailable);

public interface IHibpService
{
    Task<HibpCheckResult> CheckPasswordAsync(string password, CancellationToken ct = default);
}

/// <summary>
/// Wariant 5: weryfikacja hasła w Have I Been Pwned (Pwned Passwords) z k-anonimowością.
/// Do API wysyłane jest WYŁĄCZNIE pierwszych 5 znaków skrótu SHA-1 (hex).
/// </summary>
public sealed class HibpService : IHibpService
{
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly ILogger<HibpService> _logger;

    public HibpService(IHttpClientFactory httpClientFactory, ILogger<HibpService> logger)
    {
        _httpClientFactory = httpClientFactory;
        _logger = logger;
    }

    public async Task<HibpCheckResult> CheckPasswordAsync(string password, CancellationToken ct = default)
    {
        // SHA-1 używane wyłącznie jako identyfikator do protokołu k-anonimowości HIBP (NIGDY do zapisu hasła!)
        byte[] sha1Bytes = SHA1.HashData(Encoding.UTF8.GetBytes(password));
        string sha1Hex = Convert.ToHexString(sha1Bytes); // wielkie litery
        string prefix = sha1Hex[..5];
        string suffix = sha1Hex[5..];

        try
        {
            var client = _httpClientFactory.CreateClient("Hibp");
            using var request = new HttpRequestMessage(HttpMethod.Get, $"range/{prefix}");
            request.Headers.Add("Add-Padding", "true");

            using var response = await client.SendAsync(request, ct);
            if (!response.IsSuccessStatusCode)
            {
                _logger.LogWarning("HIBP API zwróciło kod {StatusCode}", response.StatusCode);
                return new HibpCheckResult(false, 0, true);
            }

            string body = await response.Content.ReadAsStringAsync(ct);
            foreach (var rawLine in body.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                var line = rawLine.Trim();
                var parts = line.Split(':');
                if (parts.Length != 2) continue;

                if (parts[0].Equals(suffix, StringComparison.OrdinalIgnoreCase)
                    && int.TryParse(parts[1], out int count)
                    && count > 0)
                {
                    return new HibpCheckResult(true, count, false);
                }
            }

            return new HibpCheckResult(false, 0, false);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Błąd połączenia z API Have I Been Pwned.");
            return new HibpCheckResult(false, 0, true);
        }
    }
}
