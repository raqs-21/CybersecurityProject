using System.Text.Json;
using System.Text.Json.Serialization;

namespace SalaGuard.Services;

public sealed record ExternalCaptchaClientConfig(
    string Provider,
    string SiteKey,
    string ScriptUrl,
    string WidgetClass,
    string ResponseFieldName,
    bool IsUsingTestKeys);

public sealed record ExternalCaptchaVerifyResult(bool Success, string? ErrorMessage);

public interface IExternalCaptchaService
{
    ExternalCaptchaClientConfig GetClientConfig();
    Task<ExternalCaptchaVerifyResult> VerifyTokenAsync(string? token, string? remoteIp, CancellationToken ct = default);
}

/// <summary>
/// Weryfikacja zewnętrznej CAPTCHA (Cloudflare Turnstile lub Google reCAPTCHA v2) przy zmianie hasła.
/// Formularz bez poprawnego tokenu lub przy nieudanej weryfikacji po stronie serwera jest odrzucany.
/// </summary>
public sealed class ExternalCaptchaService : IExternalCaptchaService
{
    private readonly IConfiguration _config;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly ILogger<ExternalCaptchaService> _logger;

    public ExternalCaptchaService(
        IConfiguration config,
        IHttpClientFactory httpClientFactory,
        ILogger<ExternalCaptchaService> logger)
    {
        _config = config;
        _httpClientFactory = httpClientFactory;
        _logger = logger;
    }

    public ExternalCaptchaClientConfig GetClientConfig()
    {
        string provider = _config["ExternalCaptcha:Provider"]?.Trim() ?? "Turnstile";
        string siteKey = _config["ExternalCaptcha:SiteKey"]?.Trim() ?? string.Empty;

        if (provider.Equals("RecaptchaV2", StringComparison.OrdinalIgnoreCase))
        {
            bool isTest = siteKey == "6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI";
            return new ExternalCaptchaClientConfig(
                Provider: "Google reCAPTCHA v2",
                SiteKey: siteKey,
                ScriptUrl: "https://www.google.com/recaptcha/api.js",
                WidgetClass: "g-recaptcha",
                ResponseFieldName: "g-recaptcha-response",
                IsUsingTestKeys: isTest);
        }

        bool isTurnstileTest = siteKey.StartsWith("1x00000000000000000000", StringComparison.Ordinal);
        return new ExternalCaptchaClientConfig(
            Provider: "Cloudflare Turnstile",
            SiteKey: siteKey,
            ScriptUrl: "https://challenges.cloudflare.com/turnstile/v0/api.js",
            WidgetClass: "cf-turnstile",
            ResponseFieldName: "cf-turnstile-response",
            IsUsingTestKeys: isTurnstileTest);
    }

    public async Task<ExternalCaptchaVerifyResult> VerifyTokenAsync(
        string? token,
        string? remoteIp,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(token))
        {
            return new ExternalCaptchaVerifyResult(false, "Brak tokenu weryfikacyjnego CAPTCHA — żądanie odrzucone.");
        }

        string provider = _config["ExternalCaptcha:Provider"]?.Trim() ?? "Turnstile";
        string secretKey = _config["ExternalCaptcha:SecretKey"]?.Trim() ?? string.Empty;

        if (string.IsNullOrWhiteSpace(secretKey))
        {
            _logger.LogError("Brak klucza SecretKey dla ExternalCaptcha.");
            return new ExternalCaptchaVerifyResult(false, "Błąd konfiguracji CAPTCHA po stronie serwera.");
        }

        string verifyEndpoint = provider.Equals("RecaptchaV2", StringComparison.OrdinalIgnoreCase)
            ? "https://www.google.com/recaptcha/api/siteverify"
            : "https://challenges.cloudflare.com/turnstile/v0/siteverify";

        try
        {
            var client = _httpClientFactory.CreateClient("ExternalCaptcha");
            var form = new Dictionary<string, string>
            {
                ["secret"] = secretKey,
                ["response"] = token
            };
            if (!string.IsNullOrWhiteSpace(remoteIp))
            {
                form["remoteip"] = remoteIp;
            }

            using var content = new FormUrlEncodedContent(form);
            using var response = await client.PostAsync(verifyEndpoint, content, ct);
            if (!response.IsSuccessStatusCode)
            {
                _logger.LogWarning("ExternalCaptcha API zwróciło HTTP {StatusCode}", response.StatusCode);
                return new ExternalCaptchaVerifyResult(false, "Nie udało się zweryfikować tokenu CAPTCHA (błąd usługi zewnętrznej).");
            }

            string json = await response.Content.ReadAsStringAsync(ct);
            var parsed = JsonSerializer.Deserialize<SiteVerifyResponse>(json);

            if (parsed?.Success == true)
            {
                return new ExternalCaptchaVerifyResult(true, null);
            }

            string codes = parsed?.ErrorCodes is { Length: > 0 }
                ? string.Join(", ", parsed.ErrorCodes)
                : "invalid-token";

            _logger.LogWarning("Weryfikacja ExternalCaptcha nieudana: {Codes}", codes);
            return new ExternalCaptchaVerifyResult(false, $"Weryfikacja CAPTCHA nie powiodła się ({codes}). Potwierdź, że nie jesteś robotem.");
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Błąd podczas połączenia z usługą weryfikacji CAPTCHA.");
            return new ExternalCaptchaVerifyResult(false, "Błąd połączenia z serwerem weryfikacji CAPTCHA — żądanie odrzucone.");
        }
    }

    private sealed class SiteVerifyResponse
    {
        [JsonPropertyName("success")]
        public bool Success { get; set; }

        [JsonPropertyName("error-codes")]
        public string[]? ErrorCodes { get; set; }
    }
}
