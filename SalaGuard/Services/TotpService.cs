using Microsoft.AspNetCore.DataProtection;
using OtpNet;
using QRCoder;

namespace SalaGuard.Services;

public interface ITotpService
{
    string GenerateBase32Secret();
    string ProtectSecret(string plainBase32Secret);
    string UnprotectSecret(string protectedSecret);
    string BuildOtpAuthUri(string username, string base32Secret);
    string GenerateQrCodeDataUri(string otpAuthUri);
    bool VerifyCode(string plainBase32Secret, string code, long? lastUsedTimeStep, out long matchedTimeStep);
}

public sealed class TotpService : ITotpService
{
    private const string Issuer = "SalaGuard";
    private readonly IDataProtector _protector;

    public TotpService(IDataProtectionProvider dataProtectionProvider)
    {
        _protector = dataProtectionProvider.CreateProtector("SalaGuard.TotpSecrets.v1");
    }

    public string GenerateBase32Secret()
    {
        byte[] key = KeyGeneration.GenerateRandomKey(20); // 160 bitów zgodnie z RFC 4226/6238
        return Base32Encoding.ToString(key);
    }

    public string ProtectSecret(string plainBase32Secret) => _protector.Protect(plainBase32Secret);

    public string UnprotectSecret(string protectedSecret) => _protector.Unprotect(protectedSecret);

    public string BuildOtpAuthUri(string username, string base32Secret)
    {
        string encodedIssuer = Uri.EscapeDataString(Issuer);
        string encodedUser = Uri.EscapeDataString(username);
        return $"otpauth://totp/{encodedIssuer}:{encodedUser}?secret={base32Secret}&issuer={encodedIssuer}&digits=6&period=30";
    }

    public string GenerateQrCodeDataUri(string otpAuthUri)
    {
        using var generator = new QRCodeGenerator();
        using var data = generator.CreateQrCode(otpAuthUri, QRCodeGenerator.ECCLevel.Q);
        using var qrCode = new PngByteQRCode(data);
        byte[] pngBytes = qrCode.GetGraphic(6);
        return $"data:image/png;base64,{Convert.ToBase64String(pngBytes)}";
    }

    public bool VerifyCode(string plainBase32Secret, string code, long? lastUsedTimeStep, out long matchedTimeStep)
    {
        matchedTimeStep = 0;
        if (string.IsNullOrWhiteSpace(code)) return false;

        string normalizedCode = code.Replace(" ", "").Replace("-", "").Trim();
        if (normalizedCode.Length != 6 || !normalizedCode.All(char.IsDigit))
            return false;

        var totp = new Totp(Base32Encoding.ToBytes(plainBase32Secret));
        bool valid = totp.VerifyTotp(normalizedCode, out matchedTimeStep, VerificationWindow.RfcSpecifiedNetworkDelay);

        // Ochrona przed powtórnym użyciem tego samego kodu (replay attack)
        if (valid && lastUsedTimeStep.HasValue && matchedTimeStep <= lastUsedTimeStep.Value)
        {
            return false;
        }

        return valid;
    }
}
