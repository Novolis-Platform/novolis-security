# Novolis.Security.Authentication.Entra

ASP.NET Core helpers for interactive Microsoft Entra ID / Microsoft account sign-in.

The host registers OpenID Connect, maps `/auth/microsoft/login` (configurable), and implements
`INovolisEntraPrincipalAdmission` to decide which Entra principals become product sessions.
This package is not an identity provider.

## Install

```powershell
dotnet add package Novolis.Security.Authentication.Entra --version 2027.0.*
```

## Quick start

```csharp
builder.Services.AddNovolisEntraSignIn(options =>
{
    options.ClientId = builder.Configuration["Entra:ClientId"];
    options.TenantId = builder.Configuration["Entra:TenantId"];
});

app.MapNovolisEntraSignInEndpoints();
```

Register `INovolisEntraPrincipalAdmission` in the host to map Entra principals into your product session model.
