using Microsoft.EntityFrameworkCore;
using SalaGuard.Data;
using SalaGuard.Models;

namespace SalaGuard.Services;

public sealed record PasswordValidationResult(bool IsValid, List<string> Errors);

public interface IPasswordPolicyService
{
    Task<SecurityPolicy> GetPolicyAsync(CancellationToken ct = default);
    Task<PasswordValidationResult> ValidateNewPasswordAsync(int userId, string newPassword, CancellationToken ct = default);
}

public sealed class PasswordPolicyService : IPasswordPolicyService
{
    private const int MaxPasswordLength = 128;

    private readonly AppDbContext _db;
    private readonly IPasswordHasherService _hasher;
    private readonly IHibpService _hibp;

    public PasswordPolicyService(
        AppDbContext db,
        IPasswordHasherService hasher,
        IHibpService hibp)
    {
        _db = db;
        _hasher = hasher;
        _hibp = hibp;
    }

    public async Task<SecurityPolicy> GetPolicyAsync(CancellationToken ct = default)
    {
        var policy = await _db.SecurityPolicies.FirstOrDefaultAsync(ct);
        if (policy is null)
        {
            policy = new SecurityPolicy
            {
                MinPasswordLength = 12,
                EnableHibpCheck = true,
                PasswordExpirationDays = 0,
                SessionIdleTimeoutMinutes = 15,
                UpdatedUtc = DateTime.UtcNow
            };
            _db.SecurityPolicies.Add(policy);
            await _db.SaveChangesAsync(ct);
        }
        return policy;
    }

    public async Task<PasswordValidationResult> ValidateNewPasswordAsync(
        int userId,
        string newPassword,
        CancellationToken ct = default)
    {
        var errors = new List<string>();
        var policy = await GetPolicyAsync(ct);

        if (string.IsNullOrEmpty(newPassword))
        {
            errors.Add("Hasło nie może być puste.");
            return new PasswordValidationResult(false, errors);
        }

        // NIST SP 800-63B-4: liczy się długość, brak wymuszonych reguł złożoności
        if (newPassword.Length < policy.MinPasswordLength)
        {
            errors.Add($"Hasło musi mieć co najmniej {policy.MinPasswordLength} znaków.");
        }

        if (newPassword.Length > MaxPasswordLength)
        {
            errors.Add($"Hasło nie może przekraczać {MaxPasswordLength} znaków.");
        }

        // Sprawdzenie z historią haseł (nowe musi różnić się od poprzednich)
        var user = await _db.Users
            .Include(u => u.PasswordHistories)
            .FirstOrDefaultAsync(u => u.Id == userId, ct);

        if (user is not null)
        {
            bool reused = _hasher.VerifyPassword(newPassword, user.PasswordHash)
                || user.PasswordHistories.Any(h => _hasher.VerifyPassword(newPassword, h.PasswordHash));

            if (reused)
            {
                errors.Add("Nowe hasło musi różnić się od bieżącego oraz wszystkich poprzednich haseł.");
            }
        }

        // Wariant 5: sprawdzenie w bazie wycieków HIBP (jeśli włączone przez administratora)
        if (errors.Count == 0 && policy.EnableHibpCheck)
        {
            var hibpResult = await _hibp.CheckPasswordAsync(newPassword, ct);
            if (hibpResult.ApiUnavailable)
            {
                errors.Add("Nie udało się zweryfikować hasła w bazie Have I Been Pwned (brak połączenia z API). Spróbuj ponownie.");
            }
            else if (hibpResult.IsPwned)
            {
                errors.Add($"To hasło zostało ujawnione w publicznych wyciekach danych ({hibpResult.BreachCount:N0} wystąpień w bazie HIBP). Wybierz inne hasło.");
            }
        }

        return new PasswordValidationResult(errors.Count == 0, errors);
    }
}
