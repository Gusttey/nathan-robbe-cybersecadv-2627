using System.ComponentModel.DataAnnotations;

namespace Unbreakable.Models;

// Koppelt het id uit Keycloak (claim sub) aan een leesbare naam (claim preferred_username).
// Dit is geen autorisatie: de naam dient enkel om te tonen en om een ontvanger te kiezen.
public class AppUser
{
    [Key]
    [StringLength(64)]
    public string Sub { get; set; }

    [Required]
    [StringLength(255)]
    public string Username { get; set; }
}
