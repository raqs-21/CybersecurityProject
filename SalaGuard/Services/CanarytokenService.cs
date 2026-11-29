using Microsoft.EntityFrameworkCore;
using SalaGuard.Data;

namespace SalaGuard.Services;

public sealed record CanaryTriggerResult(bool AlertDispatched, string StatusMessage);

public interface ICanarytokenService
{
    Task<CanaryTriggerResult> TriggerHoneytokenAccountAlertAsync(
        string username,
        string? ipAddress,
        string? userAgent,
        CancellationToken ct = default);
}

/// <summary>
/// Moduł 2: obsługa konta-pułapki (honeytoken).
/// Każda próba użycia konta-pułapki zapisuje incydent w AuditLogs i wywołuje adres URL
/// wygenerowany w usłudze Canarytokens (Web Bug / URL token), co natychmiast wysyła alert e-mail.
/// </summary>
public sealed class CanarytokenService : ICanarytokenService
{
    private readonly AppDbContext _db;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly IAuditService _audit;
    private readonly ILogger<CanarytokenService> _logger;

    public CanarytokenService(
        AppDbContext db,
        IHttpClientFactory httpClientFactory,
        IAuditService audit,
        ILogger<CanarytokenService> logger)
    {
        _db = db;
        _httpClientFactory = httpClientFactory;
        _audit = audit;
        _logger = logger;
    }

    public async Task<CanaryTriggerResult> TriggerHoneytokenAccountAlertAsync(
        string username,
        string? ipAddress,
        string? userAgent,
        CancellationToken ct = default)
    {
        await _audit.LogAsync(
            username,
            "HONEYTOKEN_ACCOUNT_USED",
            $"ALARM KRYTYCZNY: próba logowania na konto-pułapkę '{username}'. UA: {userAgent}",
            success: false,
            ipAddress: ipAddress);

        var alertUrl = await _db.SecurityPolicies
            .AsNoTracking()
            .Select(p => p.HoneytokenAlertUrl)
            .FirstOrDefaultAsync(ct);

        if (string.IsNullOrWhiteSpace(alertUrl)
            || !Uri.TryCreate(alertUrl.Trim(), UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            await _audit.LogAsync(
                username,
                "CANARYTOKEN_NOT_CONFIGURED",
                "Incydent konta-pułapki wykryty lokalnie, ale brak skonfigurowanego URL Canarytokens w panelu Polityka.",
                success: false,
                ipAddress: ipAddress);

            return new CanaryTriggerResult(false, "Brak skonfigurowanego adresu URL Canarytokena w panelu Polityka.");
        }

        try
        {
            var client = _httpClientFactory.CreateClient("Canarytoken");
            using var req = new HttpRequestMessage(HttpMethod.Get, uri);
            req.Headers.UserAgent.Clear();
            req.Headers.TryAddWithoutValidation("User-Agent", $"SalaGuard-Honeytoken/1.0 (Account={username}; SourceIP={ipAddress ?? "unknown"})");

            using var resp = await client.SendAsync(req, ct);
            await _audit.LogAsync(
                username,
                "CANARYTOKEN_ALERT_SENT",
                $"Wyzwolono alert Canarytokens dla konta-pułapki '{username}' (HTTP {(int)resp.StatusCode}).",
                success: true,
                ipAddress: ipAddress);

            return new CanaryTriggerResult(true, $"Alert Canarytoken został wysłany (HTTP {(int)resp.StatusCode}).");
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Nie udało się wywołać URL Canarytokena.");
            await _audit.LogAsync(
                username,
                "CANARYTOKEN_ALERT_ERROR",
                $"Błąd wysyłki alertu Canarytoken: {ex.Message}",
                success: false,
                ipAddress: ipAddress);
            return new CanaryTriggerResult(false, $"Błąd wywołania URL Canarytokena: {ex.Message}");
        }
    }
}
