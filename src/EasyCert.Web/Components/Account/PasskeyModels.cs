namespace EasyCert.Web.Components.Account;

public enum PasskeyOperation
{
    Create = 0,
    Request = 1,
}

public class PasskeyInputModel
{
    public string? CredentialJson { get; set; }
    public string? Error { get; set; }
}
