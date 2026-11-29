using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace SalaGuard.Pages;

[AllowAnonymous]
[IgnoreAntiforgeryToken]
public class ErrorModel : PageModel
{
    public int StatusCodeValue { get; private set; }
    public string TitleText { get; private set; } = "Błąd";
    public string DescriptionText { get; private set; } = "Wystąpił nieoczekiwany błąd.";

    public void OnGet(int code = 500) => Populate(code);
    public void OnPost(int code = 500) => Populate(code);

    private void Populate(int code)
    {
        StatusCodeValue = code;
        Response.StatusCode = code;

        switch (code)
        {
            case 403:
                TitleText = "403 Forbidden — Brak uprawnień";
                DescriptionText = "Twoje konto nie posiada wymaganych uprawnień do wykonania tej operacji lub wyświetlenia tego zasobu (kontrola dostępu RBAC po stronie serwera).";
                break;
            case 404:
                TitleText = "404 Not Found — Nie znaleziono strony";
                DescriptionText = "Żądany zasób nie istnieje.";
                break;
            default:
                TitleText = $"Błąd HTTP {code}";
                DescriptionText = "Wystąpił błąd podczas przetwarzania żądania.";
                break;
        }
    }
}
